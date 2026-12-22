//! Settings: one `KEY=value` grammar for the config file and the environment.
//!
//! Precedence is environment over file over default. Both sources use the
//! same `ST_*` names and go through the same parsers, and every problem is
//! collected and reported together. An error names the setting and gives a
//! fixed reason; it never repeats a value, because a value may be a
//! credential that was put on the wrong line.

use std::{
    collections::HashMap,
    ffi::OsString,
    fmt,
    fs::File,
    io::{self, Read as _},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::RangeInclusive,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    time::Duration,
};

use crate::{
    limits::{Cidr, CidrError, MIN_UPLOAD_CHARGE, Resolved, TrustedProxies},
    store::{
        memory::{CHUNK_BYTES, quota_for},
        redis::{Refusal, Unusable},
    },
    telemetry::{self, ProxyMode, Startup, TlsFailure},
    tls,
    types::{ReadCount, Reads},
};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;

/// A config file is a few hundred bytes. The bound keeps a wrong path (a
/// device, a log file) from being read into memory whole.
const MAX_CONFIG_FILE_BYTES: u64 = MIB;

/// The smallest blob the format allows: the version byte, a 12-byte IV and a
/// 16-byte tag around an empty ciphertext.
pub const MIN_SECRET_BYTES: u64 = 29;

/// The largest `ST_MAX_SECRET_BYTES` that is supported.
pub const MAX_SECRET_BYTES_CEILING: u64 = 100 * MIB;

/// The shortest lifetime an item can have.
pub const MIN_TTL_SECS: u64 = 60;

/// The largest `ST_MAX_TTL_SECS`: 30 days.
pub const MAX_TTL_CEILING_SECS: u64 = 30 * 24 * 60 * 60;

/// What the allocator takes for one chunk of the memory store beyond the
/// chunk itself. It is a term of [`Config::worst_case_memory_bytes`].
///
/// A chunk has 2,024 bytes ([`CHUNK_BYTES`]) and lies in a block of 2,032 of
/// musl's allocator, which the released binary uses. The allocator makes
/// such blocks in groups: of 2, 4, 8 and 16 while few of them are in use,
/// and of 32 from then on. A group has 16 bytes of the allocator in front
/// and takes whole pages, which with pages of 4 KiB are 4, 8, 16, 32 and
/// 64 KiB: 2,048 bytes for each block, whatever the size of the group. The
/// allocator's record of a group is kept apart and has 40 bytes, which for
/// a group of 32 is little more than one for each block. So a chunk takes
/// 2,050 bytes in all, 26 more than it has, and 32 are counted.
///
/// The last group of all need not be full, and takes its pages all the
/// same. That is 31 blocks at the most, whatever the quota, and it is not
/// counted.
pub const MEMORY_CHUNK_ALLOCATOR_BYTES: u64 = 32;

// A chunk that was smaller would leave more of its 2,050 bytes to the
// allocator than is counted.
const _: () = assert!(CHUNK_BYTES + MEMORY_CHUNK_ALLOCATOR_BYTES >= 2050);

/// The most that the index of the memory store takes for one item. It is a
/// term of [`Config::worst_case_memory_bytes`], which counts it once for
/// every chunk: an item can be as small as one chunk, so a store can hold
/// as many items as it has chunks, and no more.
///
/// It is worked out for the standard library's B-tree as it is today, with
/// nodes for 11 entries (`store/memory.rs` says why the index is one):
///
/// - A leaf holds 11 keys of 32 bytes and 11 items of 48, the address of
///   its parent and two small numbers: 896 bytes. An inner node holds the
///   addresses of 12 children as well: 992 bytes.
/// - Every node but the root holds at least 5 entries, however the items
///   came and went. So a tree has no more than one node for every 5 items,
///   and one more while its root holds fewer. With every node counted as an
///   inner one, that is 992 / 5 bytes for each item, a little under 199.
/// - An allocator hands out more than it is asked for. The size classes of
///   musl's are a quarter apart at the most, and 992 / 5 with a quarter
///   more is 248. (What musl takes for a node of either size is a block of
///   1,008 bytes in 1,024 of memory, which comes to 205 for each item.)
///
/// A test in `store/memory.rs` fails when a key or an item grows beyond
/// these sizes.
pub const MEMORY_INDEX_BYTES_PER_ITEM: u64 = 248;

/// The least room that the buffer of a transfer is allocated with: the
/// buffer that an upload is read into, and the buffer that a reveal hands
/// its blob out in. A longer blob has a buffer of its own length.
///
/// A client chooses how long the blob of its transfer is, and by not
/// finishing the transfer it chooses for how long the buffer lives. musl's
/// allocator, which the released binary uses, keeps the blocks of one size
/// class in groups, for every size below 131,052 bytes. A group has up to
/// 1 MiB, and goes back to the system only when every block of it is free.
/// Buffers as long as their blobs would lie in such groups. Rounds of
/// transfers, each round of another size, with one transfer of each group
/// kept open, would then make the process hold a group for every open
/// connection, where the in-flight budget counts the one buffer.
///
/// A block of 131,052 bytes or more lies in no group. The allocator takes
/// it from the system by itself and gives it back when it is freed, and of
/// such a block only the pages that were written take memory: those of the
/// blob, and one at the end for a note of the allocator's. So every buffer
/// of a transfer is asked for with 128 KiB at the least, and none is cut
/// down to its blob afterwards: that would move a short one into a small
/// block again.
///
/// That is a reading of the allocator's source. It has not been measured
/// with the released binary.
pub const TRANSFER_BUFFER_MIN_BYTES: usize = 128 * 1024;

// A buffer that was smaller would lie in a group of the allocator's again.
const _: () = assert!(TRANSFER_BUFFER_MIN_BYTES >= 131_052);

/// How long a client has to send its request head.
pub const REQUEST_HEAD_TIMEOUT: Duration = Duration::from_secs(10);

/// What one open connection may take of this process's memory besides the
/// blob bytes that `ST_MAX_INFLIGHT_BYTES` counts. It is a term of
/// [`Config::worst_case_memory_bytes`].
///
/// One part is the buffers that the HTTP library reads a request into. The
/// accept loop (`server.rs`) lets such a buffer grow to the size of the
/// largest request head, 16 KiB, and a buffer can come out at just under
/// twice that, because it grows in steps. An allocator may round each up by
/// a quarter. A connection can hold four of them at once while a body
/// arrives: the one that is being filled, two whose last pieces are still
/// on their way to the handler, and the one that the request's headers
/// point into. With 32 KiB for the rest (the buffer for the response head,
/// the parsed headers, the futures of the request) that is 192 KiB. While a
/// response is sent the request is done with, and two are counted: the one
/// that the request arrived in, and one for what its client sends after
/// it. With the rest that is 112 KiB.
///
/// A connection that this process serves over TLS has the buffers of the
/// TLS library as well. The library bounds each of them itself, and none
/// of its bounds is raised here:
///
/// - 64 KiB for the records that have arrived. A record is 18,437 bytes at
///   the most and no more than one is waited for, in a buffer that has
///   doubled to 32 KiB by the time it holds one. But a message of the
///   handshake may come in pieces, and a client may send one at any time,
///   in the middle of an upload as well: while its pieces are put together
///   the buffer takes 64 KiB.
/// - 18,437 bytes for what is decrypted and not yet taken by the HTTP
///   library: what one read brought, because nothing more is read while
///   any of it is left.
/// - 64 KiB for what is encrypted and not yet sent, and 1 KiB for the
///   headers of its records. That much of a response body is encrypted
///   ahead and no more, however long the body is. So a blob on its way to
///   a client exists once, in the buffer that the in-flight budget counts,
///   and never a second time as a whole.
///
/// To each of these comes the allocator's quarter, and 16 KiB are counted
/// for the keys and the state of the connection.
///
/// No connection holds all of that at once. The four read buffers are
/// there while a body arrives and the 64 KiB that are encrypted ahead
/// while one is sent, and no request has both: an upload is answered in a
/// few bytes, and what is answered with a blob was asked for in a few. So
/// there are two cases, and the allowance has to cover the larger:
///
/// - a body arrives: 192 KiB, and for TLS the records that have arrived,
///   what is decrypted and the state, which is 311 KiB in all;
/// - a blob is sent: 112 KiB, and for TLS the same and what is encrypted
///   ahead, which is 312 KiB in all.
///
/// 384 KiB leaves 72 KiB beyond that. A test in `server.rs` holds the
/// numbers together, and one holds the TLS library to its two bounds on a
/// body.
///
/// During its handshake a connection has none of the HTTP library's
/// buffers yet. It then holds a handshake message that is still arriving,
/// of 64 KiB at the most, and the certificates on their way out, of 32 KiB
/// at the most (`tls::MAX_CHAIN_BYTES`).
///
/// Measured on Linux with musl and without TLS, a connection whose refused
/// upload was being read away took 45 to 80 KiB. Measured on macOS, whose
/// allocator rounds up further, such a connection took 73 KiB without TLS
/// and 100 KiB with it, and a connection whose client had asked for a blob
/// and did not read it took 34 KiB without TLS and 133 KiB with it.
pub const CONNECTION_MEMORY_BYTES: u64 = 384 * KIB;

/// More connections than a process usually has file descriptors is not a
/// limit, and the accept loop's semaphore must not be asked for it.
const MAX_CONNECTIONS_CEILING: u64 = 65_535;

/// How many connections the listener that redirects to HTTPS has open at
/// the most. It answers every request in a few bytes, at once.
pub const REDIRECT_CONNECTIONS: usize = 64;

/// The same for the listener that the metrics are read from: it is there
/// for one monitoring system, or for a few.
pub const METRICS_CONNECTIONS: usize = 16;

const MAX_CONTACT_CHARS: usize = 200;

/// The slowest transfer that is still served, for sizing deadlines.
const SLOWEST_CLIENT_BYTES_PER_SEC: u64 = 64 * KIB;

/// The slowest store that is still waited for, for sizing its timeout.
const SLOWEST_STORE_BYTES_PER_SEC: u64 = 4 * MIB;

const DEFAULT_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// Every setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Key {
    Listen,
    TlsCert,
    TlsKey,
    HttpRedirectListen,
    PublicOrigin,
    TrustedProxies,
    CreateAllowCidrs,
    MetricsListen,
    RedisUrl,
    RedisCaFile,
    MemoryMaxBytes,
    MaxSecretBytes,
    MaxInflightBytes,
    DefaultTtlSecs,
    MaxTtlSecs,
    DefaultReads,
    MaxReads,
    AllowUnlimitedReads,
    UploadBytesPerHour,
    RevealsPerMin,
    MaxConnections,
    LogClientIp,
    Contact,
}

impl Key {
    /// In the order `check` prints them.
    pub const ALL: [Key; 23] = [
        Key::Listen,
        Key::TlsCert,
        Key::TlsKey,
        Key::HttpRedirectListen,
        Key::PublicOrigin,
        Key::TrustedProxies,
        Key::CreateAllowCidrs,
        Key::MetricsListen,
        Key::RedisUrl,
        Key::RedisCaFile,
        Key::MemoryMaxBytes,
        Key::MaxSecretBytes,
        Key::MaxInflightBytes,
        Key::DefaultTtlSecs,
        Key::MaxTtlSecs,
        Key::DefaultReads,
        Key::MaxReads,
        Key::AllowUnlimitedReads,
        Key::UploadBytesPerHour,
        Key::RevealsPerMin,
        Key::MaxConnections,
        Key::LogClientIp,
        Key::Contact,
    ];

    /// The name used in the config file and in the environment.
    pub const fn name(self) -> &'static str {
        match self {
            Key::Listen => "ST_LISTEN",
            Key::TlsCert => "ST_TLS_CERT",
            Key::TlsKey => "ST_TLS_KEY",
            Key::HttpRedirectListen => "ST_HTTP_REDIRECT_LISTEN",
            Key::PublicOrigin => "ST_PUBLIC_ORIGIN",
            Key::TrustedProxies => "ST_TRUSTED_PROXIES",
            Key::CreateAllowCidrs => "ST_CREATE_ALLOW_CIDRS",
            Key::MetricsListen => "ST_METRICS_LISTEN",
            Key::RedisUrl => "ST_REDIS_URL",
            Key::RedisCaFile => "ST_REDIS_CA_FILE",
            Key::MemoryMaxBytes => "ST_MEMORY_MAX_BYTES",
            Key::MaxSecretBytes => "ST_MAX_SECRET_BYTES",
            Key::MaxInflightBytes => "ST_MAX_INFLIGHT_BYTES",
            Key::DefaultTtlSecs => "ST_DEFAULT_TTL_SECS",
            Key::MaxTtlSecs => "ST_MAX_TTL_SECS",
            Key::DefaultReads => "ST_DEFAULT_READS",
            Key::MaxReads => "ST_MAX_READS",
            Key::AllowUnlimitedReads => "ST_ALLOW_UNLIMITED_READS",
            Key::UploadBytesPerHour => "ST_UPLOAD_BYTES_PER_HOUR",
            Key::RevealsPerMin => "ST_REVEALS_PER_MIN",
            Key::MaxConnections => "ST_MAX_CONNECTIONS",
            Key::LogClientIp => "ST_LOG_CLIENT_IP",
            Key::Contact => "ST_CONTACT",
        }
    }

    fn from_name(name: &str) -> Option<Key> {
        Self::ALL.into_iter().find(|key| key.name() == name)
    }
}

/// Where a setting's effective value came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Default,
    File,
    Env,
}

impl Source {
    pub const fn label(self) -> &'static str {
        match self {
            Source::Default => "default",
            Source::File => "file",
            Source::Env => "env",
        }
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

mod reason {
    use crate::{
        store::redis::{Refusal, Step, Unusable},
        telemetry::TlsFailure,
    };

    pub const NOT_A_SETTING: &str = "expected ST_NAME=value";
    pub const UNKNOWN: &str = "unknown setting";
    pub const DUPLICATE: &str = "set more than once in the file";
    pub const MALFORMED_NAME: &str = "a variable whose name starts with ST_ is not a setting name";

    pub const EMPTY: &str = "must not be empty; remove the setting to leave it unset";
    pub const NOT_UTF8: &str = "is not valid UTF-8";
    pub const CONTROL: &str = "must not contain control characters";
    pub const PADDED: &str = "must not start or end with whitespace";
    pub const QUOTED: &str =
        "quotes, backslashes and $ are not supported: the value is taken literally";

    pub const ADDRESS: &str = "must be an IP address and port, for example 127.0.0.1:8080";
    pub const NUMBER: &str = "must be a whole number";
    pub const FLAG: &str = "must be true or false";
    pub const NETWORKS: &str =
        "must be a comma-separated list of networks, for example 10.0.0.0/8,2001:db8::/32";
    pub const PROXIES: &str =
        "must be none or a comma-separated list of networks, for example 10.0.0.0/8";
    pub const SLASH_ZERO: &str = "a /0 network is not allowed: it matches every address";
    pub const HOST_BITS: &str = "a network has bits set after its prefix; write the network address, for example 10.0.0.0/8";
    pub const IPV4_MAPPED: &str = "write IPv4 networks in IPv4 form, not as ::ffff:a.b.c.d";
    pub const ORIGIN: &str = "must be an https:// origin with no path, query or fragment, for example https://secrets.example.com";
    pub const REDIS_SCHEME: &str = "must start with redis:// or rediss://";
    pub const REDIS_ENCODING: &str =
        "must percent-encode @ / ? and # where they occur in the user name or password";
    pub const REDIS_HOST: &str =
        "must name a host, for example redis://user:password@valkey.internal:6379";
    pub const REDIS_NO_PASSWORD: &str = "names a user and no password: no login would be sent, and the service would be whoever the server takes a stranger for";
    pub const REDIS_FRAGMENT: &str = "must not contain a # fragment: turning certificate verification off with #insecure is not supported";
    pub const REDIS_QUERY: &str =
        "must not contain a ? query: no connection option can be set in the URL";
    pub const REDIS_DATABASE: &str = "may be followed by a database number and nothing else, for example redis://valkey.internal:6379/0";
    pub const CONTACT_LENGTH: &str = "must be at most 200 characters";

    pub const SECRET_BYTES: &str = "must be between 29 and 104857600 (100 MiB)";
    pub const MAX_TTL: &str = "must be between 60 and 2592000 (30 days)";
    pub const READS: &str = "must be between 1 and 254";
    pub const REVEALS: &str = "must be between 0 and 4294967295";
    pub const CONNECTIONS: &str = "must be between 1 and 65535";

    pub const TLS_PAIR: &str = "ST_TLS_CERT and ST_TLS_KEY must be set together";
    pub const REDIRECT_PAIR: &str =
        "ST_HTTP_REDIRECT_LISTEN and ST_PUBLIC_ORIGIN must be set together";
    pub const ADDRESS_SHARED: &str = "is the address of another listener: ST_LISTEN, ST_HTTP_REDIRECT_LISTEN and ST_METRICS_LISTEN each need an address of their own";
    pub const PROXIES_REQUIRED: &str = "is required to serve plain HTTP on a non-loopback address: list the proxies in front, or write none for a balancer that adds no header";
    pub const ALLOW_LIST_UNENFORCEABLE: &str =
        "cannot be enforced with ST_TRUSTED_PROXIES=none: no client address is known";
    pub const CA_NEEDS_TLS: &str = "requires an ST_REDIS_URL that starts with rediss://";
    pub const QUOTA_TOO_SMALL: &str = "must hold at least one item of ST_MAX_SECRET_BYTES: an item is kept in pieces of 2016 bytes and takes 2024 bytes for each piece";
    pub const INFLIGHT_TOO_SMALL: &str =
        "must be at least twice ST_MAX_SECRET_BYTES: uploads and reveals each get half";
    pub const DEFAULT_TTL: &str = "must be between 60 and ST_MAX_TTL_SECS";
    pub const DEFAULT_READS: &str = "must not exceed ST_MAX_READS";
    pub const UPLOAD_RATE: &str = "must be 0 (off) or at least one maximum-size upload: the larger of ST_MAX_SECRET_BYTES and 65536";
    pub const WORLD_READABLE: &str =
        "holds credentials in a config file that every local user can read; make the file mode 600";

    pub const FILE_MISSING: &str = "the config file does not exist";
    pub const FILE_UNREADABLE: &str =
        "the config file cannot be read; it must be a file that this user may read";
    pub const FILE_NOT_UTF8: &str = "the config file is not valid UTF-8 text";
    pub const FILE_TOO_LARGE: &str = "the config file is larger than 1 MiB";

    /// Why the file of `ST_TLS_CERT` or of `ST_TLS_KEY` cannot be served.
    /// Which of the two a sentence is about is for `tls::setting_at_fault`
    /// to say. Every sentence is fixed: of the file itself nothing is known
    /// here but which of these applies.
    pub const fn unloadable(failure: TlsFailure) -> &'static str {
        match failure {
            TlsFailure::CertUnreadable | TlsFailure::KeyUnreadable => {
                "the file cannot be read: it is missing, it is not a regular file (a directory, a pipe or a device), or this user may not read it"
            }
            TlsFailure::CertTooLarge => {
                "the file is larger than 1 MiB, or its certificates come to more than 32 KiB"
            }
            TlsFailure::KeyTooLarge => "the file is larger than 1 MiB",
            TlsFailure::CertMalformed => "the file is damaged: it is not valid PEM",
            TlsFailure::KeyMalformed => {
                "the file is damaged: it is not valid PEM (a key that is encrypted with a passphrase is not supported)"
            }
            TlsFailure::NoCertificate => "the file holds no certificate",
            TlsFailure::NoKey => {
                "the file holds no key that is not encrypted (PKCS#8, SEC1 or PKCS#1)"
            }
            TlsFailure::CertInvalid => {
                "the first certificate of the file cannot be used: it is damaged, or it is not an X.509 version 3 certificate"
            }
            TlsFailure::KeyInvalid => {
                "the key cannot be used: it is of a kind that is not supported, or it is not what its PEM label says"
            }
            TlsFailure::KeyMismatch => {
                "the key is not the key of the first certificate of ST_TLS_CERT"
            }
            TlsFailure::Stalled => {
                "the certificate and its key were not read in time: the file system does not answer"
            }
            TlsFailure::Internal => "the certificate and its key could not be loaded",
        }
    }

    /// Why the service does not start with the server of `ST_REDIS_URL`,
    /// or with the file of `ST_REDIS_CA_FILE`. What the checks at start-up
    /// find begins with the step that found it. Every sentence is fixed:
    /// nothing of the URL, of the file or of what the server said is known
    /// here but which of these applies.
    pub const fn refused(refusal: Refusal) -> &'static str {
        match refusal {
            Refusal::Settings(Unusable::CaUnreadable) => {
                "the file cannot be read: it is missing, it is not a regular file (a directory, a pipe or a device), or this user may not read it"
            }
            Refusal::Settings(Unusable::CaTooLarge) => "the file is larger than 1 MiB",
            Refusal::Settings(Unusable::CaMalformed) => "the file is damaged: it is not valid PEM",
            Refusal::Settings(Unusable::NoCertificate) => "the file holds no certificate",
            Refusal::Settings(Unusable::CaInvalid) => {
                "a certificate of the file cannot be used as an authority: it is damaged, or it is not an X.509 certificate"
            }
            Refusal::Settings(Unusable::Url) => {
                "the client library does not take this URL: the host must not be 0.0.0.0 or ::, and the user name and the password must be UTF-8 once their percent-encoding is undone"
            }
            Refusal::Denied(Step::Connect) => {
                "check at start-up (connect): the server refuses this service. Check the user name, the password and +ping. A server without a password takes none in the URL, and in protected mode nobody from another host. A database other than 0 needs a server that has it and +select, which the reference ACL lacks"
            }
            Refusal::Denied(Step::Limit) => {
                "check at start-up (INFO memory): the server's ACL refuses the command. Add +info: maxmemory and maxmemory-policy cannot be checked without it"
            }
            Refusal::NoLimit => {
                "check at start-up (INFO memory): the server has no maxmemory. A store without a limit can be filled until its host is out of memory: set maxmemory on the server"
            }
            Refusal::Evicts => {
                "check at start-up (INFO memory): the server's maxmemory-policy is not noeviction. At its limit it would delete secrets that nobody has read yet: set maxmemory-policy noeviction on the server"
            }
            Refusal::LimitUnknown => {
                "check at start-up (INFO memory): the server's answer does not say what its maxmemory and its maxmemory_policy are, so they cannot be checked. Such a server is not supported"
            }
            Refusal::Denied(Step::Put) => {
                "check at start-up (probe put): the server's ACL refuses to store a secret. The user needs +set on the keys ~st1:*"
            }
            Refusal::Denied(Step::Take) => {
                "check at start-up (probe take): the server's ACL refuses to hand a secret out. The user needs +eval, and +get +pttl +setrange +del for the script, on the keys ~st1:*"
            }
            Refusal::Denied(Step::Delete) => {
                "check at start-up (probe delete): the server's ACL refuses to destroy a secret. The user needs +del on the keys ~st1:*"
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// A line of the config file, counted from 1.
    File(u32),
    Env,
    /// The effective settings taken together.
    Combined,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Subject {
    Setting(Key),
    /// Text that is shaped like a setting name but is not one. It is shown to
    /// the operator by `Display` and never logged.
    Unknown(String),
    /// Text that is not shaped like a setting name. It may be anything,
    /// including a pasted credential, so it is not repeated at all.
    Nothing,
}

/// One configuration problem. It holds where, which setting, and a fixed
/// reason. There is no field a value could be stored in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    place: Place,
    subject: Subject,
    reason: &'static str,
}

impl ConfigError {
    fn setting(place: Place, key: Key, reason: &'static str) -> Self {
        Self {
            place,
            subject: Subject::Setting(key),
            reason,
        }
    }

    /// A problem with the config file as a whole.
    fn file(reason: &'static str) -> Self {
        Self {
            place: Place::Combined,
            subject: Subject::Nothing,
            reason,
        }
    }

    /// The certificate and key that the settings name do not load. That is
    /// an error of the settings like any other: the service does not start
    /// with it, and `check` reports it. It names the setting whose file is
    /// at fault and holds one fixed sentence, as every other error does,
    /// and nothing of either file.
    pub fn tls(failure: TlsFailure) -> Self {
        Self::setting(
            Place::Combined,
            tls::setting_at_fault(failure),
            reason::unloadable(failure),
        )
    }

    /// The service does not start with the store that the settings name:
    /// no store can be made of them, or the server is not set up as the
    /// service needs it. That is an error of the settings like any other,
    /// reported under the setting to look at: the file of the authorities
    /// where that is at fault, and the URL for everything else, which is
    /// what names the server and the user.
    pub fn store(refusal: Refusal) -> Self {
        let key = match refusal {
            Refusal::Settings(
                Unusable::CaUnreadable
                | Unusable::CaTooLarge
                | Unusable::CaMalformed
                | Unusable::NoCertificate
                | Unusable::CaInvalid,
            ) => Key::RedisCaFile,
            Refusal::Settings(Unusable::Url)
            | Refusal::Denied(_)
            | Refusal::NoLimit
            | Refusal::Evicts
            | Refusal::LimitUnknown => Key::RedisUrl,
        };
        Self::setting(Place::Combined, key, reason::refused(refusal))
    }

    /// The setting this error is about, if it names a real one.
    pub fn key(&self) -> Option<Key> {
        match self.subject {
            Subject::Setting(key) => Some(key),
            _ => None,
        }
    }

    /// The config file line, when the error comes from the file.
    pub fn line(&self) -> Option<u32> {
        match self.place {
            Place::File(line) => Some(line),
            _ => None,
        }
    }

    pub fn reason(&self) -> &'static str {
        self.reason
    }

    /// Writes this error as a `config_error` event: the setting if it is a
    /// known one, the line, and the reason. A name that is not a setting's
    /// stays out of the log.
    pub fn log(&self) {
        telemetry::config_error(self.key(), self.line(), Reason(self.reason));
    }
}

/// The fixed sentence of a [`ConfigError`], for its log line.
///
/// The field is private and [`ConfigError::log`] is the only place that
/// makes one, so a reason that is logged is one of the sentences in this
/// file and nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reason(&'static str);

impl Reason {
    pub fn text(self) -> &'static str {
        self.0
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.place {
            Place::File(line) => write!(f, "line {line}: ")?,
            Place::Env => f.write_str("environment: ")?,
            Place::Combined => {}
        }
        match &self.subject {
            Subject::Setting(key) => write!(f, "{}: ", key.name())?,
            Subject::Unknown(name) => write!(f, "{name}: ")?,
            Subject::Nothing => {}
        }
        f.write_str(self.reason)
    }
}

impl std::error::Error for ConfigError {}

/// Refuses a config file that holds credentials and is readable by every
/// local user. `mode` is the file's Unix permission bits.
pub fn check_file_mode(mode: u32, carries_credentials: bool) -> Result<(), ConfigError> {
    const WORLD_READABLE: u32 = 0o004;
    if carries_credentials && mode & WORLD_READABLE != 0 {
        return Err(ConfigError::setting(
            Place::Combined,
            Key::RedisUrl,
            reason::WORLD_READABLE,
        ));
    }
    Ok(())
}

/// The text of the config file and its Unix permission bits.
///
/// Only the kind of an I/O error is looked at. Its text is never formatted:
/// errors here are fixed strings.
fn read_file(path: &Path) -> Result<(String, u32), ConfigError> {
    let failed = |error: io::Error| {
        ConfigError::file(match error.kind() {
            io::ErrorKind::NotFound => reason::FILE_MISSING,
            _ => reason::FILE_UNREADABLE,
        })
    };
    let file = File::open(path).map_err(failed)?;
    // Asked of the open file, so the mode belongs to the bytes read below
    // and not to whatever the path names a moment later.
    let mode = file.metadata().map_err(failed)?.permissions().mode();
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    let within_limit = u64::try_from(bytes.len()).is_ok_and(|read| read <= MAX_CONFIG_FILE_BYTES);
    if !within_limit {
        return Err(ConfigError::file(reason::FILE_TOO_LARGE));
    }
    let text = String::from_utf8(bytes).map_err(|_| ConfigError::file(reason::FILE_NOT_UTF8))?;
    Ok((text, mode))
}

/// The process environment as plain data for [`Config::load`].
pub fn process_environment() -> impl Iterator<Item = (String, String)> {
    lossy(std::env::vars_os())
}

/// The conversion is lossy on purpose: `std::env::vars` panics on a variable
/// that is not Unicode, whichever program it was meant for. A setting damaged
/// by the conversion is rejected by the loader.
fn lossy(
    variables: impl Iterator<Item = (OsString, OsString)>,
) -> impl Iterator<Item = (String, String)> {
    variables.map(|(name, value)| {
        (
            name.to_string_lossy().into_owned(),
            value.to_string_lossy().into_owned(),
        )
    })
}

// ---------------------------------------------------------------------------
// Value types
// ---------------------------------------------------------------------------

/// `ST_TLS_CERT` and `ST_TLS_KEY`: always both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// `ST_HTTP_REDIRECT_LISTEN` and `ST_PUBLIC_ORIGIN`: always both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Redirect {
    pub listen: SocketAddr,
    /// `https://host[:port]`, with nothing after it.
    pub origin: String,
}

/// `ST_REDIS_URL` and `ST_REDIS_CA_FILE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedisConfig {
    pub url: RedisUrl,
    /// A private CA; only with `rediss://`.
    pub ca_file: Option<PathBuf>,
}

/// The Redis URL. It usually contains a password, so `Debug` shows the
/// redacted form and the full text has one deliberately named way out.
#[derive(Clone, PartialEq, Eq)]
pub struct RedisUrl {
    url: String,
    tls: bool,
    /// `host` or `host:port`, checked to contain nothing else.
    endpoint: String,
    credentials: bool,
}

impl RedisUrl {
    /// The complete URL, password included. For the Redis client only.
    pub fn expose(&self) -> &str {
        &self.url
    }

    pub fn is_tls(&self) -> bool {
        self.tls
    }

    pub fn has_credentials(&self) -> bool {
        self.credentials
    }

    /// The scheme and `host:port`, without user name, password, path or query.
    pub fn redacted(&self) -> String {
        let scheme = if self.tls { "rediss" } else { "redis" };
        format!("{scheme}://{}", self.endpoint)
    }
}

impl fmt::Debug for RedisUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RedisUrl({})", self.redacted())
    }
}

/// Which store holds the secrets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Memory,
    Redis,
}

impl Backend {
    pub const fn label(self) -> &'static str {
        match self {
            Backend::Memory => "memory",
            Backend::Redis => "redis",
        }
    }
}

/// A client address as a log line may carry it: absent when
/// `ST_LOG_CLIENT_IP` is false.
///
/// The logging functions take this type and not an address. Its field is
/// private, and the settings are the only way to make one: through
/// [`Config::loggable_client`], or through the [`ClientLogging`] that the
/// settings hand out. So no caller can log an address the operator chose
/// not to record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoggableClient(Option<IpAddr>);

impl LoggableClient {
    pub fn address(self) -> Option<IpAddr> {
        self.0
    }
}

/// `ST_LOG_CLIENT_IP`, for what has addresses to log and no settings at
/// hand: an accept loop, which says whose connection it let go of. It is
/// made by [`Config::client_logging`] and by nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientLogging(bool);

impl ClientLogging {
    /// `address` as a log line may carry it: absent when the operator chose
    /// not to record addresses.
    pub fn loggable(self, address: IpAddr) -> LoggableClient {
        LoggableClient(self.0.then_some(address))
    }
}

/// One line of the redacted rendering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setting {
    pub key: &'static str,
    /// The effective value with credentials removed; `None` when unset.
    pub value: Option<String>,
    pub source: Source,
}

impl fmt::Display for Setting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.value {
            Some(value) => write!(f, "{}={value} ({})", self.key, self.source.label()),
            None => write!(f, "{} is unset ({})", self.key, self.source.label()),
        }
    }
}

// ---------------------------------------------------------------------------
// Parsers: one per kind of value, shared by both sources
// ---------------------------------------------------------------------------

type Parsed<T> = Result<T, &'static str>;

/// The rules every value obeys, whatever its type. They make a value read the
/// same under systemd, Docker and a shell: nothing here needs, or survives,
/// quoting or expansion.
fn check_text(value: &str) -> Parsed<()> {
    if value.is_empty() {
        Err(reason::EMPTY)
    } else if value.contains(char::REPLACEMENT_CHARACTER) {
        Err(reason::NOT_UTF8)
    } else if value.contains(char::is_control) {
        Err(reason::CONTROL)
    } else if value.starts_with(char::is_whitespace) || value.ends_with(char::is_whitespace) {
        Err(reason::PADDED)
    } else if value.contains(['"', '\'', '\\', '$']) {
        Err(reason::QUOTED)
    } else {
        Ok(())
    }
}

fn socket_addr(value: &str) -> Parsed<SocketAddr> {
    value.parse().map_err(|_| reason::ADDRESS)
}

fn number(value: &str) -> Parsed<u64> {
    // `u64::from_str` alone would also accept a leading `+`.
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(reason::NUMBER);
    }
    value.parse().map_err(|_| reason::NUMBER)
}

fn number_in(range: RangeInclusive<u64>, reason: &'static str) -> impl Fn(&str) -> Parsed<u64> {
    move |value| {
        let value = number(value)?;
        if range.contains(&value) {
            Ok(value)
        } else {
            Err(reason)
        }
    }
}

fn flag(value: &str) -> Parsed<bool> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(reason::FLAG),
    }
}

fn path(value: &str) -> Parsed<PathBuf> {
    Ok(PathBuf::from(value))
}

fn read_count(value: &str) -> Parsed<ReadCount> {
    let count = number(value)?;
    u8::try_from(count)
        .ok()
        .and_then(ReadCount::new)
        .ok_or(reason::READS)
}

fn networks(value: &str, syntax: &'static str) -> Parsed<Vec<Cidr>> {
    value
        .split(',')
        .map(|network| {
            Cidr::parse(network.trim_matches(' ')).map_err(|error| match error {
                CidrError::Syntax => syntax,
                CidrError::MatchesEverything => reason::SLASH_ZERO,
                CidrError::HostBits => reason::HOST_BITS,
                CidrError::Ipv4Mapped => reason::IPV4_MAPPED,
            })
        })
        .collect()
}

fn allow_list(value: &str) -> Parsed<Vec<Cidr>> {
    networks(value, reason::NETWORKS)
}

fn trusted_proxies(value: &str) -> Parsed<TrustedProxies> {
    if value == "none" {
        return Ok(TrustedProxies::None);
    }
    networks(value, reason::PROXIES).map(TrustedProxies::List)
}

/// `host` or `host:port`, where the host is a name, an IPv4 address or a
/// bracketed IPv6 address. The character set is closed, so text that passes
/// can be shown without showing anything else.
fn is_endpoint(text: &str) -> bool {
    let (host, port) = match text.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => (host, Some(port)),
        _ => (text, None),
    };
    let host_ok = match host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
    {
        Some(address) => address.parse::<Ipv6Addr>().is_ok(),
        None => {
            !host.is_empty()
                && host
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
        }
    };
    let port_ok = port.is_none_or(|port| {
        !port.is_empty()
            && port.bytes().all(|byte| byte.is_ascii_digit())
            && port.parse::<u16>().is_ok()
    });
    host_ok && port_ok
}

fn origin(value: &str) -> Parsed<String> {
    match value.strip_prefix("https://") {
        Some(authority) if is_endpoint(authority) => Ok(value.to_owned()),
        _ => Err(reason::ORIGIN),
    }
}

fn redis_url(value: &str) -> Parsed<RedisUrl> {
    let (tls, rest) = if let Some(rest) = value.strip_prefix("rediss://") {
        (true, rest)
    } else if let Some(rest) = value.strip_prefix("redis://") {
        (false, rest)
    } else {
        return Err(reason::REDIS_SCHEME);
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let after_authority = rest.get(authority.len()..).unwrap_or("");
    // An `@` after the authority means the user name or password contains a
    // raw delimiter. What would then be taken for the host is really part of
    // the credentials, so the URL is refused instead of being cut up wrongly.
    if after_authority.contains('@') {
        return Err(reason::REDIS_ENCODING);
    }
    let (userinfo, endpoint) = authority.rsplit_once('@').unwrap_or(("", authority));
    if !is_endpoint(endpoint) {
        return Err(reason::REDIS_HOST);
    }
    // A login is sent for a password, with the user name if there is one. A
    // user name alone is sent to nobody: the service would run as the
    // server's default user, which is not the user that the URL names.
    let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
    if !user.is_empty() && password.is_empty() {
        return Err(reason::REDIS_NO_PASSWORD);
    }
    let credentials = !userinfo.is_empty();
    // The client library reads more out of a URL than the redacted form
    // shows: a `#insecure` fragment turns certificate verification off, and
    // a query selects the wire protocol. Neither is a setting here, so
    // nothing but a database number may follow the host.
    if after_authority.contains('#') {
        return Err(reason::REDIS_FRAGMENT);
    }
    if after_authority.contains('?') {
        return Err(reason::REDIS_QUERY);
    }
    let database = after_authority.strip_prefix('/').unwrap_or(after_authority);
    // The client library parses the number as an `i64`.
    let database_ok = number(database).is_ok_and(|database| i64::try_from(database).is_ok());
    if !database.is_empty() && !database_ok {
        return Err(reason::REDIS_DATABASE);
    }
    Ok(RedisUrl {
        url: value.to_owned(),
        tls,
        endpoint: endpoint.to_owned(),
        credentials,
    })
}

fn contact(value: &str) -> Parsed<String> {
    if value.chars().count() > MAX_CONTACT_CHARS {
        return Err(reason::CONTACT_LENGTH);
    }
    Ok(value.to_owned())
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

enum Name {
    Setting(Key),
    Unknown(String),
    Malformed,
}

/// Only text shaped like one of our names is ever repeated in an error.
/// Anything else on the left of an `=` could be a credential, for example a
/// base64 string that ends in padding.
fn classify(name: &str) -> Name {
    if let Some(key) = Key::from_name(name) {
        return Name::Setting(key);
    }
    let shaped = name.strip_prefix("ST_").is_some_and(|rest| {
        (1..=60).contains(&rest.len())
            && rest
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    });
    if shaped {
        Name::Unknown(name.to_owned())
    } else {
        Name::Malformed
    }
}

/// What both sources said about one setting, already parsed.
struct Candidates<T> {
    file: Option<T>,
    env: Option<T>,
}

impl<T> Candidates<T> {
    fn effective(self) -> Option<T> {
        self.env.or(self.file)
    }
}

#[derive(Default)]
struct Loader {
    file: HashMap<Key, (u32, String)>,
    env: HashMap<Key, String>,
    sources: HashMap<Key, Source>,
    /// Settings whose effective value did not parse. Rules that involve one
    /// of them are skipped: they would only report the same mistake twice.
    invalid: Vec<Key>,
    errors: Vec<ConfigError>,
}

impl Loader {
    fn error(&mut self, place: Place, subject: Subject, reason: &'static str) {
        self.errors.push(ConfigError {
            place,
            subject,
            reason,
        });
    }

    /// The file grammar: one `KEY=value` per line, blank lines, and `#` for a
    /// whole-line comment. The value is everything after the first `=`.
    fn read_file(&mut self, text: &str) {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        for (index, line) in text.lines().enumerate() {
            let number = u32::try_from(index.saturating_add(1)).unwrap_or(u32::MAX);
            let place = Place::File(number);
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            let Some((name, value)) = line.split_once('=') else {
                self.error(place, Subject::Nothing, reason::NOT_A_SETTING);
                continue;
            };
            match classify(name) {
                Name::Setting(key) if self.file.contains_key(&key) => {
                    self.error(place, Subject::Setting(key), reason::DUPLICATE);
                }
                Name::Setting(key) => {
                    self.file.insert(key, (number, value.to_owned()));
                }
                Name::Unknown(name) => self.error(place, Subject::Unknown(name), reason::UNKNOWN),
                Name::Malformed => self.error(place, Subject::Nothing, reason::NOT_A_SETTING),
            }
        }
    }

    /// Only names in the `ST_` namespace are ours; everything else in the
    /// environment belongs to someone else.
    fn read_env<I, K, V>(&mut self, env: I)
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        for (name, value) in env {
            let name = name.as_ref();
            if !name.starts_with("ST_") {
                continue;
            }
            match classify(name) {
                Name::Setting(key) => {
                    self.env.insert(key, value.as_ref().to_owned());
                }
                Name::Unknown(name) => {
                    self.error(Place::Env, Subject::Unknown(name), reason::UNKNOWN);
                }
                Name::Malformed => {
                    self.error(Place::Env, Subject::Nothing, reason::MALFORMED_NAME);
                }
            }
        }
    }

    /// Parses what each source says about `key`. A file value is checked even
    /// when the environment overrides it: a broken line should not lie in
    /// wait for the day the override is removed.
    fn candidates<T>(&mut self, key: Key, parse: impl Fn(&str) -> Parsed<T>) -> Candidates<T> {
        let mut parse_from = |place: Place, source: Source, value: Option<String>| {
            let value = value?;
            self.sources.insert(key, source);
            self.invalid.retain(|invalid| *invalid != key);
            match check_text(&value).and_then(|()| parse(&value)) {
                Ok(parsed) => Some(parsed),
                Err(reason) => {
                    self.invalid.push(key);
                    self.errors.push(ConfigError::setting(place, key, reason));
                    None
                }
            }
        };
        let (line, file) = self.file.remove(&key).unzip();
        let env = self.env.remove(&key);
        Candidates {
            file: parse_from(Place::File(line.unwrap_or(0)), Source::File, file),
            env: parse_from(Place::Env, Source::Env, env),
        }
    }

    fn optional<T>(&mut self, key: Key, parse: impl Fn(&str) -> Parsed<T>) -> Option<T> {
        self.candidates(key, parse).effective()
    }

    fn get<T>(&mut self, key: Key, default: T, parse: impl Fn(&str) -> Parsed<T>) -> T {
        self.optional(key, parse).unwrap_or(default)
    }

    /// A rule about how settings fit together; `key` is the one to change.
    fn require(&mut self, involved: &[Key], holds: bool, key: Key, reason: &'static str) {
        let already_reported = involved.iter().any(|key| self.invalid.contains(key));
        if !holds && !already_reported {
            self.errors
                .push(ConfigError::setting(Place::Combined, key, reason));
        }
    }
}

/// Four maximum-size uploads an hour. An upload costs at least
/// [`MIN_UPLOAD_CHARGE`], so that is what "maximum-size" means for a small cap.
fn default_upload_bytes_per_hour(max_secret_bytes: u64) -> u64 {
    max_secret_bytes.max(MIN_UPLOAD_CHARGE).saturating_mul(4)
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// The validated settings. The only way to get one is [`Config::load`].
#[derive(Clone, Debug)]
pub struct Config {
    pub listen: SocketAddr,
    pub tls: Option<TlsFiles>,
    pub redirect: Option<Redirect>,
    pub trusted_proxies: TrustedProxies,
    /// `ST_CREATE_ALLOW_CIDRS`; `None` lets anyone create.
    pub create_allow: Option<Vec<Cidr>>,
    pub metrics_listen: Option<SocketAddr>,
    /// `None` selects the memory store.
    pub redis: Option<RedisConfig>,
    pub memory_max_bytes: u64,
    pub max_secret_bytes: u64,
    pub max_inflight_bytes: u64,
    pub default_ttl_secs: u64,
    pub max_ttl_secs: u64,
    pub default_reads: ReadCount,
    pub max_reads: ReadCount,
    pub allow_unlimited_reads: bool,
    /// 0 turns the limit off.
    pub upload_bytes_per_hour: u64,
    /// 0 turns the limit off.
    pub reveals_per_min: u32,
    pub max_connections: usize,
    pub log_client_ip: bool,
    pub contact: Option<String>,
    sources: HashMap<Key, Source>,
    file_credentials: bool,
}

impl Config {
    /// Builds the settings from the config file at `path`, if one is named,
    /// and from the environment. This is [`Config::load`] for a real file. A
    /// file that is missing, unreadable or not UTF-8 text is an error like
    /// any other, and so is a world-readable file that holds credentials
    /// (see [`check_file_mode`]).
    pub fn from_file<I, K, V>(path: Option<&Path>, env: I) -> Result<Self, Vec<ConfigError>>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let Some(path) = path else {
            return Self::load(None, env);
        };
        let (text, mode) = read_file(path).map_err(|error| vec![error])?;
        let config = Self::load(Some(&text), env)?;
        check_file_mode(mode, config.file_carries_credentials()).map_err(|error| vec![error])?;
        Ok(config)
    }

    /// Builds the settings from the config file's text, if there is a file,
    /// and from the environment given as name/value pairs. Names outside the
    /// `ST_` namespace are ignored in the environment and refused in the file.
    pub fn load<I, K, V>(file: Option<&str>, env: I) -> Result<Self, Vec<ConfigError>>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut loader = Loader::default();
        if let Some(text) = file {
            loader.read_file(text);
        }
        loader.read_env(env);

        let listen = loader.get(Key::Listen, DEFAULT_LISTEN, socket_addr);
        let tls_cert = loader.optional(Key::TlsCert, path);
        let tls_key = loader.optional(Key::TlsKey, path);
        let redirect_listen = loader.optional(Key::HttpRedirectListen, socket_addr);
        let public_origin = loader.optional(Key::PublicOrigin, origin);
        let proxies = loader.get(Key::TrustedProxies, TrustedProxies::Unset, trusted_proxies);
        let create_allow = loader.optional(Key::CreateAllowCidrs, allow_list);
        let metrics_listen = loader.optional(Key::MetricsListen, socket_addr);
        let redis_urls = loader.candidates(Key::RedisUrl, redis_url);
        let file_credentials = redis_urls
            .file
            .as_ref()
            .is_some_and(RedisUrl::has_credentials);
        let redis_url = redis_urls.effective();
        let redis_ca_file = loader.optional(Key::RedisCaFile, path);
        let memory_max_bytes = loader.get(Key::MemoryMaxBytes, 256 * MIB, number);
        let max_secret_bytes = loader.get(
            Key::MaxSecretBytes,
            10 * MIB,
            number_in(
                MIN_SECRET_BYTES..=MAX_SECRET_BYTES_CEILING,
                reason::SECRET_BYTES,
            ),
        );
        let max_inflight_bytes = loader.get(Key::MaxInflightBytes, 128 * MIB, number);
        let default_ttl_secs = loader.get(Key::DefaultTtlSecs, 86_400, number);
        let max_ttl_secs = loader.get(
            Key::MaxTtlSecs,
            604_800,
            number_in(MIN_TTL_SECS..=MAX_TTL_CEILING_SECS, reason::MAX_TTL),
        );
        let one_read = ReadCount::ONE;
        let default_reads = loader.get(Key::DefaultReads, one_read, read_count);
        let hundred_reads = ReadCount::new(100).unwrap_or(one_read);
        let max_reads = loader.get(Key::MaxReads, hundred_reads, read_count);
        let allow_unlimited_reads = loader.get(Key::AllowUnlimitedReads, true, flag);
        let upload_bytes_per_hour = loader.get(
            Key::UploadBytesPerHour,
            default_upload_bytes_per_hour(max_secret_bytes),
            number,
        );
        let reveals_per_min = loader.get(
            Key::RevealsPerMin,
            60,
            number_in(0..=u64::from(u32::MAX), reason::REVEALS),
        );
        let max_connections = loader.get(
            Key::MaxConnections,
            512,
            number_in(1..=MAX_CONNECTIONS_CEILING, reason::CONNECTIONS),
        );
        let log_client_ip = loader.get(Key::LogClientIp, true, flag);
        let contact = loader.optional(Key::Contact, contact);

        loader.require(
            &[Key::TlsCert, Key::TlsKey],
            tls_cert.is_some() == tls_key.is_some(),
            if tls_cert.is_some() {
                Key::TlsKey
            } else {
                Key::TlsCert
            },
            reason::TLS_PAIR,
        );
        loader.require(
            &[Key::HttpRedirectListen, Key::PublicOrigin],
            redirect_listen.is_some() == public_origin.is_some(),
            if redirect_listen.is_some() {
                Key::PublicOrigin
            } else {
                Key::HttpRedirectListen
            },
            reason::REDIRECT_PAIR,
        );
        // Two listeners cannot have one address: the second of them could
        // not be bound, and that would show only when the service starts.
        // Port 0 is no address yet. The system picks one for each listener
        // that asks for it.
        let shared = |one: Option<SocketAddr>, other: Option<SocketAddr>| {
            one == other && one.is_some_and(|address| address.port() != 0)
        };
        loader.require(
            &[Key::Listen, Key::HttpRedirectListen],
            !shared(redirect_listen, Some(listen)),
            Key::HttpRedirectListen,
            reason::ADDRESS_SHARED,
        );
        loader.require(
            &[Key::Listen, Key::HttpRedirectListen, Key::MetricsListen],
            !(shared(metrics_listen, Some(listen)) || shared(metrics_listen, redirect_listen)),
            Key::MetricsListen,
            reason::ADDRESS_SHARED,
        );
        // Plain HTTP beyond loopback only makes sense behind something that
        // terminates TLS, and then the operator has to say what that is:
        // otherwise every client would share the proxy's address and limits.
        let plain_http = tls_cert.is_none() && tls_key.is_none();
        let exposed = !listen.ip().to_canonical().is_loopback();
        loader.require(
            &[Key::Listen, Key::TlsCert, Key::TlsKey, Key::TrustedProxies],
            !(plain_http && exposed && proxies == TrustedProxies::Unset),
            Key::TrustedProxies,
            reason::PROXIES_REQUIRED,
        );
        loader.require(
            &[Key::CreateAllowCidrs, Key::TrustedProxies],
            !(create_allow.is_some() && proxies == TrustedProxies::None),
            Key::CreateAllowCidrs,
            reason::ALLOW_LIST_UNENFORCEABLE,
        );
        loader.require(
            &[Key::RedisUrl, Key::RedisCaFile],
            redis_ca_file.is_none() || redis_url.as_ref().is_some_and(RedisUrl::is_tls),
            Key::RedisCaFile,
            reason::CA_NEEDS_TLS,
        );
        // The quota is the memory store's. Where a server is the store,
        // nothing reads it: it has to be a number, and need not hold an item.
        loader.require(
            &[Key::RedisUrl, Key::MemoryMaxBytes, Key::MaxSecretBytes],
            redis_url.is_some() || memory_max_bytes >= quota_for(max_secret_bytes),
            Key::MemoryMaxBytes,
            reason::QUOTA_TOO_SMALL,
        );
        loader.require(
            &[Key::MaxInflightBytes, Key::MaxSecretBytes],
            max_inflight_bytes / 2 >= max_secret_bytes,
            Key::MaxInflightBytes,
            reason::INFLIGHT_TOO_SMALL,
        );
        loader.require(
            &[Key::DefaultTtlSecs, Key::MaxTtlSecs],
            (MIN_TTL_SECS..=max_ttl_secs).contains(&default_ttl_secs),
            Key::DefaultTtlSecs,
            reason::DEFAULT_TTL,
        );
        loader.require(
            &[Key::DefaultReads, Key::MaxReads],
            default_reads <= max_reads,
            Key::DefaultReads,
            reason::DEFAULT_READS,
        );
        loader.require(
            &[Key::UploadBytesPerHour, Key::MaxSecretBytes],
            upload_bytes_per_hour == 0
                || upload_bytes_per_hour >= max_secret_bytes.max(MIN_UPLOAD_CHARGE),
            Key::UploadBytesPerHour,
            reason::UPLOAD_RATE,
        );

        if !loader.errors.is_empty() {
            // In reading order: the file top to bottom, then the environment,
            // then the rules about how settings fit together.
            loader.errors.sort_by_key(|error| match error.place {
                Place::File(line) => (0, line),
                Place::Env => (1, 0),
                Place::Combined => (2, 0),
            });
            return Err(loader.errors);
        }
        Ok(Self {
            listen,
            tls: tls_cert
                .zip(tls_key)
                .map(|(cert, key)| TlsFiles { cert, key }),
            redirect: redirect_listen
                .zip(public_origin)
                .map(|(listen, origin)| Redirect { listen, origin }),
            trusted_proxies: proxies,
            create_allow,
            metrics_listen,
            redis: redis_url.map(|url| RedisConfig {
                url,
                ca_file: redis_ca_file,
            }),
            memory_max_bytes,
            max_secret_bytes,
            max_inflight_bytes,
            default_ttl_secs,
            max_ttl_secs,
            default_reads,
            max_reads,
            allow_unlimited_reads,
            upload_bytes_per_hour,
            reveals_per_min: u32::try_from(reveals_per_min).unwrap_or(u32::MAX),
            max_connections: usize::try_from(max_connections).unwrap_or(usize::MAX),
            log_client_ip,
            contact,
            sources: loader.sources,
            file_credentials,
        })
    }

    /// Where `key`'s effective value came from.
    pub fn source(&self, key: Key) -> Source {
        self.sources.get(&key).copied().unwrap_or(Source::Default)
    }

    /// Whether the config file itself holds credentials, even if the
    /// environment overrides them. See [`check_file_mode`].
    pub fn file_carries_credentials(&self) -> bool {
        self.file_credentials
    }

    pub fn backend(&self) -> Backend {
        match self.redis {
            Some(_) => Backend::Redis,
            None => Backend::Memory,
        }
    }

    /// Whether a sender may ask for this many reads.
    pub fn allows_reads(&self, reads: Reads) -> bool {
        match reads {
            Reads::Limited(count) => count <= self.max_reads,
            Reads::Unlimited => self.allow_unlimited_reads,
        }
    }

    /// Whether a sender may ask for this lifetime.
    pub fn allows_ttl(&self, ttl_secs: u64) -> bool {
        (MIN_TTL_SECS..=self.max_ttl_secs).contains(&ttl_secs)
    }

    /// Whether `client` may create secrets (`ST_CREATE_ALLOW_CIDRS`). Without
    /// an allow-list anyone may; with one, only an identified client inside it.
    pub fn may_create(&self, client: &Resolved) -> bool {
        self.create_allow
            .as_deref()
            .is_none_or(|allowed| client.admitted_by(allowed))
    }

    /// The client address as a log line may carry it: absent when
    /// `ST_LOG_CLIENT_IP` is false.
    pub fn loggable_client(&self, address: IpAddr) -> LoggableClient {
        self.client_logging().loggable(address)
    }

    /// What decides that, for the accept loops: they are handed this, and
    /// not the settings.
    pub fn client_logging(&self) -> ClientLogging {
        ClientLogging(self.log_client_ip)
    }

    /// False when clients cannot be told apart (`ST_TRUSTED_PROXIES=none`),
    /// so only the global caps apply.
    pub fn per_client_limits(&self) -> bool {
        self.trusted_proxies != TrustedProxies::None
    }

    /// Whether to send `Strict-Transport-Security`: when this process serves
    /// TLS itself, or when the operator has declared what stands in front.
    /// Never on the zero-configuration loopback default.
    pub fn hsts(&self) -> bool {
        self.tls.is_some() || self.trusted_proxies != TrustedProxies::Unset
    }

    /// How long one store operation may take once it is its turn: 5 s plus
    /// the largest blob at 4 MiB/s.
    pub fn store_timeout(&self) -> Duration {
        Duration::from_secs(5).saturating_add(transfer_time(
            self.max_secret_bytes,
            SLOWEST_STORE_BYTES_PER_SEC,
        ))
    }

    /// How long a request waits for its store operation in all: twice
    /// [`Config::store_timeout`]. A store on a server takes one operation
    /// at a time, and an operation waits for its turn for as long as it may
    /// then take itself.
    pub fn store_wait(&self) -> Duration {
        self.store_timeout().saturating_mul(2)
    }

    /// How long a request may take once its head has arrived, not counting
    /// an upload's body: 15 s, or 5 s more than its store operation may
    /// take in all where that is longer. A request that was cut before its
    /// store operation is over would leave a read used up and nobody to
    /// hand the secret to.
    pub fn request_deadline(&self) -> Duration {
        let store = self.store_wait().saturating_add(Duration::from_secs(5));
        store.max(Duration::from_secs(15))
    }

    /// The deadline of an upload that declared `declared_len` bytes: the
    /// request deadline, 30 s of grace, and the body at 64 KiB/s.
    pub fn upload_deadline(&self, declared_len: u64) -> Duration {
        self.request_deadline()
            .saturating_add(Duration::from_secs(30))
            .saturating_add(self.client_transfer_time(declared_len))
    }

    /// How long writing a response body of `size` bytes may take: 30 s plus
    /// the body at 64 KiB/s.
    pub fn response_budget(&self, size: u64) -> Duration {
        Duration::from_secs(30).saturating_add(self.client_transfer_time(size))
    }

    /// The hard bound on one connection: the request head, then the slowest
    /// exchange that is permitted.
    ///
    /// A connection carries one request, so it never has both a large body
    /// to receive and a large body to send. The slowest exchange is either
    /// the largest upload, answered with a few bytes, or a small request
    /// answered with the largest blob. Adding the two up would let a stalled
    /// peer hold its connection and its in-flight bytes for longer than any
    /// request needs.
    pub fn connection_deadline(&self) -> Duration {
        let largest_upload = self
            .upload_deadline(self.max_secret_bytes)
            .saturating_add(self.response_budget(0));
        let largest_reveal = self
            .request_deadline()
            .saturating_add(self.response_budget(self.max_secret_bytes));
        REQUEST_HEAD_TIMEOUT.saturating_add(largest_upload.max(largest_reveal))
    }

    /// No transfer is larger than the size cap, so no deadline is longer
    /// than the cap's, whatever length a client declares.
    fn client_transfer_time(&self, bytes: u64) -> Duration {
        transfer_time(
            bytes.min(self.max_secret_bytes),
            SLOWEST_CLIENT_BYTES_PER_SEC,
        )
    }

    /// The share of `ST_MAX_INFLIGHT_BYTES` for upload bodies.
    pub fn inflight_upload_bytes(&self) -> u64 {
        self.max_inflight_bytes / 2
    }

    /// The share of `ST_MAX_INFLIGHT_BYTES` for reveal responses.
    pub fn inflight_reveal_bytes(&self) -> u64 {
        self.max_inflight_bytes / 2
    }

    /// An upper estimate of the memory this process needs: what the store
    /// takes in this process, every in-flight byte times the copies that
    /// exist of it at the worst moment, and what the connections take
    /// besides.
    ///
    /// The memory store is counted by its chunks: as many as the quota
    /// holds at [`CHUNK_BYTES`] each, and for every one of them the chunk,
    /// what the allocator takes for it ([`MEMORY_CHUNK_ALLOCATOR_BYTES`])
    /// and the most that the index takes for an item
    /// ([`MEMORY_INDEX_BYTES_PER_ITEM`]), because an item can be as small as
    /// one chunk. The store never has more chunks than that, whatever was
    /// stored and for how long, but for the moment in which it gives them
    /// back (see `store/memory.rs`). It gives them back only when it holds
    /// no item, so this is also what a store takes that was full once and
    /// has held a single item ever since.
    ///
    /// An upload is counted twice, on either backend. It is held as
    /// received frames and as the one buffer that is handed to the store.
    /// The memory backend copies that buffer into chunks while the buffer
    /// still exists, and gives it back then: the chunks are the store's
    /// and are counted with it, whether they hold a blob or nothing. The
    /// Redis backend copies the buffer into the command that stores it, and
    /// gives it back then: two while the command is built, and one while
    /// the command waits for its turn.
    ///
    /// A reveal is counted once: its blob is the one buffer that the store
    /// hands out. The memory backend makes that buffer for every read, as a
    /// copy of the blob out of its chunks, so each reveal that is on its way
    /// has a buffer of its own and no reveal holds a chunk. The Redis
    /// backend hands out the value that its server replied with, or a copy
    /// of a short one (see below).
    ///
    /// These two terms count the bytes of the blobs, and the buffers of the
    /// transfers take little more than that. The buffer of an upload and
    /// the buffer of a reveal have room for [`TRANSFER_BUFFER_MIN_BYTES`]
    /// at the least, however short the blob, so that the allocator of the
    /// released binary takes each from the system by itself and gives it
    /// back when its transfer is over: the constant says why. So no such
    /// buffer lies in a group of blocks, where one buffer that a client
    /// keeps alive would hold the memory of the others long after they are
    /// gone. Of the room that a short blob leaves, the pages that nothing
    /// is written to take no memory. What a buffer does take beyond its
    /// blob is the rest of the pages that the blob only partly fills, the
    /// allocator's few bytes in front of it, and one page at the end of
    /// the block, where the allocator keeps a note: less than three pages
    /// for each transfer, and a connection has one transfer. That is not
    /// counted here.
    ///
    /// That holds for these two buffers and for nothing else of a request.
    /// A request has other blocks whose sizes its client chooses and that
    /// live for as long as it does: a header name that is no standard one
    /// is copied into a block of its own length, up to 100 of them in a
    /// head of 16 KiB, and the buffers that a connection is read into have
    /// 8 KiB to just under 32 KiB each. Those lie in the allocator's
    /// groups. [`CONNECTION_MEMORY_BYTES`] counts their bytes, and nothing
    /// here counts what the allocator holds because of them.
    ///
    /// The Redis backend holds no item. What it takes in this process is
    /// what its one connection takes, and that is counted with seven times
    /// the largest blob, once: one command at a time is on that connection,
    /// so the copies that the client library makes exist of one item at a
    /// time, however many operations wait. A command or a reply that
    /// carries a blob is that blob and less than 200 bytes around it, which
    /// are not counted. Neither are the 8 KiB that each of the library's
    /// two buffers begins with, nor what the TLS library holds where the
    /// connection to the server is encrypted: it bounds that itself,
    /// whatever the size of a blob, as it does for a client's connection
    /// ([`CONNECTION_MEMORY_BYTES`]). The seven are:
    ///
    /// - One for the command as it goes to the socket. The library writes a
    ///   command out into one buffer of its length, copies that into its
    ///   buffer for what is sent, and lets go of it.
    /// - Two for the buffer for what is sent. A command is put behind what
    ///   was sent before it, or at the start of the buffer where it only
    ///   has room there. The buffer grows only for a command that is longer
    ///   than the buffer itself: to twice its size, or to what it holds of
    ///   what was sent before and the command behind that, whichever is
    ///   more. Either is less than twice the command.
    /// - Four for the buffer for what is read. A reply has to lie in it
    ///   whole before the library makes a value of it, and it arrives
    ///   behind the replies that were read before it. When the buffer is
    ///   full, what has arrived of the reply is moved to the start, unless
    ///   that is more than what lies in front of it. Then the buffer
    ///   doubles: so only while more than half of it is one reply that is
    ///   still arriving. It was less than twice that reply then, and is
    ///   less than four times it afterwards.
    ///
    /// A probe with the library's own connection, and one with this
    /// backend, came to all of that: a buffer for what is sent of twice the
    /// largest command less one byte; a buffer for what is read of 3.2
    /// times the largest reply with the default size cap, and of as good as
    /// four times with a cap of one byte more than 8 MiB; and with that
    /// cap, the two buffers and a command on its way at seven times the cap
    /// and 385 bytes.
    ///
    /// Neither buffer is made smaller or emptied while the connection
    /// lives. So six of the seven are also what a process can hold that has
    /// carried blobs of the largest size and now does nothing. The seventh
    /// is there while a put is sent. While a reply is read no put is on its
    /// way, and that is the room in which a value of less than
    /// [`TRANSFER_BUFFER_MIN_BYTES`] exists a second time for a moment: the
    /// backend copies it into a buffer of that size, and lets go of the
    /// value at once.
    ///
    /// Every connection that a listener of this process can have open is
    /// counted with [`CONNECTION_MEMORY_BYTES`]: those that
    /// `ST_MAX_CONNECTIONS` allows, and those of the listeners for redirects
    /// and for metrics where the settings ask for them. These two speak
    /// plain HTTP and carry no blob, so they take less than they are
    /// counted with.
    pub fn worst_case_memory_bytes(&self) -> u64 {
        let store = match self.backend() {
            Backend::Memory => (self.memory_max_bytes / CHUNK_BYTES).saturating_mul(
                CHUNK_BYTES + MEMORY_CHUNK_ALLOCATOR_BYTES + MEMORY_INDEX_BYTES_PER_ITEM,
            ),
            // The command on its way, the buffer for what is sent and the
            // buffer for what is read.
            Backend::Redis => self.max_secret_bytes.saturating_mul(1 + 2 + 4),
        };
        let redirect = self.redirect.as_ref().map_or(0, |_| REDIRECT_CONNECTIONS);
        let metrics = self.metrics_listen.map_or(0, |_| METRICS_CONNECTIONS);
        let connections = self
            .max_connections
            .saturating_add(redirect)
            .saturating_add(metrics);
        let connections = u64::try_from(connections)
            .unwrap_or(u64::MAX)
            .saturating_mul(CONNECTION_MEMORY_BYTES);
        store
            .saturating_add(self.inflight_upload_bytes().saturating_mul(2))
            .saturating_add(self.inflight_reveal_bytes())
            .saturating_add(connections)
    }

    /// Every setting with its effective value and where that came from, for
    /// `secrets-transfer check`. Credentials are removed: of the Redis URL
    /// only the scheme and `host:port` remain.
    pub fn redacted(&self) -> Vec<Setting> {
        Key::ALL
            .into_iter()
            .map(|key| Setting {
                key: key.name(),
                value: self.shown(key),
                source: self.source(key),
            })
            .collect()
    }

    fn shown(&self, key: Key) -> Option<String> {
        let networks = |networks: &[Cidr]| {
            let networks: Vec<String> = networks.iter().map(Cidr::to_string).collect();
            networks.join(",")
        };
        let path = |path: &PathBuf| path.display().to_string();
        match key {
            Key::Listen => Some(self.listen.to_string()),
            Key::TlsCert => self.tls.as_ref().map(|tls| path(&tls.cert)),
            Key::TlsKey => self.tls.as_ref().map(|tls| path(&tls.key)),
            Key::HttpRedirectListen => self.redirect.as_ref().map(|to| to.listen.to_string()),
            Key::PublicOrigin => self.redirect.as_ref().map(|to| to.origin.clone()),
            Key::TrustedProxies => match &self.trusted_proxies {
                TrustedProxies::Unset => None,
                TrustedProxies::None => Some("none".to_owned()),
                TrustedProxies::List(proxies) => Some(networks(proxies)),
            },
            Key::CreateAllowCidrs => self.create_allow.as_deref().map(networks),
            Key::MetricsListen => self.metrics_listen.map(|listen| listen.to_string()),
            Key::RedisUrl => self.redis.as_ref().map(|redis| redis.url.redacted()),
            Key::RedisCaFile => self.redis.as_ref()?.ca_file.as_ref().map(path),
            Key::MemoryMaxBytes => Some(self.memory_max_bytes.to_string()),
            Key::MaxSecretBytes => Some(self.max_secret_bytes.to_string()),
            Key::MaxInflightBytes => Some(self.max_inflight_bytes.to_string()),
            Key::DefaultTtlSecs => Some(self.default_ttl_secs.to_string()),
            Key::MaxTtlSecs => Some(self.max_ttl_secs.to_string()),
            Key::DefaultReads => Some(self.default_reads.get().to_string()),
            Key::MaxReads => Some(self.max_reads.get().to_string()),
            Key::AllowUnlimitedReads => Some(self.allow_unlimited_reads.to_string()),
            Key::UploadBytesPerHour => Some(self.upload_bytes_per_hour.to_string()),
            Key::RevealsPerMin => Some(self.reveals_per_min.to_string()),
            Key::MaxConnections => Some(self.max_connections.to_string()),
            Key::LogClientIp => Some(self.log_client_ip.to_string()),
            Key::Contact => self.contact.clone(),
        }
    }

    /// The settings as the `startup` event logs them: typed values only.
    /// `assets_sha256` is the manifest hash of the embedded front end.
    pub fn startup(&self, assets_sha256: [u8; 32]) -> Startup {
        Startup {
            assets_sha256,
            listen: self.listen,
            tls: self.tls.is_some(),
            redirect_listen: self.redirect.as_ref().map(|redirect| redirect.listen),
            metrics_listen: self.metrics_listen,
            trusted_proxies: match self.trusted_proxies {
                TrustedProxies::Unset => ProxyMode::Unset,
                TrustedProxies::None => ProxyMode::None,
                TrustedProxies::List(_) => ProxyMode::List,
            },
            per_client_limits: self.per_client_limits(),
            create_restricted: self.create_allow.is_some(),
            store: self.backend(),
            store_tls: self.redis.as_ref().is_some_and(|redis| redis.url.is_tls()),
            memory_max_bytes: self.memory_max_bytes,
            max_secret_bytes: self.max_secret_bytes,
            max_inflight_bytes: self.max_inflight_bytes,
            default_ttl_secs: self.default_ttl_secs,
            max_ttl_secs: self.max_ttl_secs,
            default_reads: self.default_reads.get(),
            max_reads: self.max_reads.get(),
            allow_unlimited_reads: self.allow_unlimited_reads,
            upload_bytes_per_hour: self.upload_bytes_per_hour,
            reveals_per_min: self.reveals_per_min,
            max_connections: self.max_connections,
            log_client_ip: self.log_client_ip,
            hsts: self.hsts(),
            memory_ceiling_bytes: self.worst_case_memory_bytes(),
        }
    }
}

/// How long `bytes` take at `bytes_per_second`, rounded up to a millisecond.
fn transfer_time(bytes: u64, bytes_per_second: u64) -> Duration {
    let millis = (u128::from(bytes) * 1000).div_ceil(u128::from(bytes_per_second.max(1)));
    Duration::from_millis(u64::try_from(millis).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::memory::CHUNK_DATA;

    const NO_ENV: [(&str, &str); 0] = [];

    /// A marker placed inside values; no error or rendering may contain it.
    const CANARY: &str = "CANARY";

    fn from_env(env: &[(&str, &str)]) -> Result<Config, Vec<ConfigError>> {
        Config::load(None, env.iter().copied())
    }

    fn from_file(text: &str) -> Result<Config, Vec<ConfigError>> {
        Config::load(Some(text), NO_ENV)
    }

    fn shown(result: Result<Config, Vec<ConfigError>>) -> Vec<String> {
        let errors = result.expect_err("the configuration should be refused");
        errors.iter().map(ConfigError::to_string).collect()
    }

    /// The one error a single wrong environment variable produces.
    fn env_error(key: &str, value: &str) -> String {
        let mut errors = shown(from_env(&[(key, value)]));
        assert_eq!(errors.len(), 1, "{key}: {errors:?}");
        errors.remove(0)
    }

    fn rendering(config: &Config) -> Vec<(&'static str, Option<String>, Source)> {
        config
            .redacted()
            .into_iter()
            .map(|setting| (setting.key, setting.value, setting.source))
            .collect()
    }

    /// A valid value for every setting, none of them the default.
    const FULL: [(&str, &str); 23] = [
        ("ST_LISTEN", "0.0.0.0:8443"),
        ("ST_TLS_CERT", "/etc/secrets-transfer/tls/fullchain.pem"),
        ("ST_TLS_KEY", "/etc/secrets-transfer/tls/privkey.pem"),
        ("ST_HTTP_REDIRECT_LISTEN", "[::]:8080"),
        ("ST_PUBLIC_ORIGIN", "https://secrets.example.com"),
        ("ST_TRUSTED_PROXIES", "10.0.0.0/8, 2001:db8::/32"),
        ("ST_CREATE_ALLOW_CIDRS", "192.0.2.0/24,198.51.100.7"),
        ("ST_METRICS_LISTEN", "127.0.0.1:9090"),
        (
            "ST_REDIS_URL",
            "rediss://app:CANARY-p%40ss@valkey.internal:6380/0",
        ),
        ("ST_REDIS_CA_FILE", "/etc/secrets-transfer/valkey-ca.pem"),
        ("ST_MEMORY_MAX_BYTES", "536870912"),
        ("ST_MAX_SECRET_BYTES", "1048576"),
        ("ST_MAX_INFLIGHT_BYTES", "16777216"),
        ("ST_DEFAULT_TTL_SECS", "3600"),
        ("ST_MAX_TTL_SECS", "86400"),
        ("ST_DEFAULT_READS", "2"),
        ("ST_MAX_READS", "10"),
        ("ST_ALLOW_UNLIMITED_READS", "false"),
        ("ST_UPLOAD_BYTES_PER_HOUR", "8388608"),
        ("ST_REVEALS_PER_MIN", "30"),
        ("ST_MAX_CONNECTIONS", "256"),
        ("ST_LOG_CLIENT_IP", "false"),
        ("ST_CONTACT", "Security team = security@example.com #1"),
    ];

    /// What [`FULL`] renders as: parsed, normalised and redacted.
    const FULL_RENDERED: [(&str, &str); 23] = [
        ("ST_LISTEN", "0.0.0.0:8443"),
        ("ST_TLS_CERT", "/etc/secrets-transfer/tls/fullchain.pem"),
        ("ST_TLS_KEY", "/etc/secrets-transfer/tls/privkey.pem"),
        ("ST_HTTP_REDIRECT_LISTEN", "[::]:8080"),
        ("ST_PUBLIC_ORIGIN", "https://secrets.example.com"),
        ("ST_TRUSTED_PROXIES", "10.0.0.0/8,2001:db8::/32"),
        ("ST_CREATE_ALLOW_CIDRS", "192.0.2.0/24,198.51.100.7/32"),
        ("ST_METRICS_LISTEN", "127.0.0.1:9090"),
        ("ST_REDIS_URL", "rediss://valkey.internal:6380"),
        ("ST_REDIS_CA_FILE", "/etc/secrets-transfer/valkey-ca.pem"),
        ("ST_MEMORY_MAX_BYTES", "536870912"),
        ("ST_MAX_SECRET_BYTES", "1048576"),
        ("ST_MAX_INFLIGHT_BYTES", "16777216"),
        ("ST_DEFAULT_TTL_SECS", "3600"),
        ("ST_MAX_TTL_SECS", "86400"),
        ("ST_DEFAULT_READS", "2"),
        ("ST_MAX_READS", "10"),
        ("ST_ALLOW_UNLIMITED_READS", "false"),
        ("ST_UPLOAD_BYTES_PER_HOUR", "8388608"),
        ("ST_REVEALS_PER_MIN", "30"),
        ("ST_MAX_CONNECTIONS", "256"),
        ("ST_LOG_CLIENT_IP", "false"),
        ("ST_CONTACT", "Security team = security@example.com #1"),
    ];

    fn full_file() -> String {
        FULL.iter()
            .map(|(key, value)| format!("{key}={value}\n"))
            .collect()
    }

    fn full_rendered(source: Source) -> Vec<(&'static str, Option<String>, Source)> {
        FULL_RENDERED
            .iter()
            .map(|(key, value)| (*key, Some((*value).to_owned()), source))
            .collect()
    }

    // ----- defaults -----

    #[test]
    fn zero_configuration_uses_the_documented_defaults() {
        let config = Config::load(None, NO_ENV).unwrap();
        assert_eq!(config.listen, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(config.tls, None);
        assert_eq!(config.redirect, None);
        assert_eq!(config.trusted_proxies, TrustedProxies::Unset);
        assert_eq!(config.create_allow, None);
        assert_eq!(config.metrics_listen, None);
        assert_eq!(config.redis, None);
        assert_eq!(config.memory_max_bytes, 268_435_456);
        assert_eq!(config.max_secret_bytes, 10_485_760);
        assert_eq!(config.max_inflight_bytes, 134_217_728);
        assert_eq!(config.default_ttl_secs, 86_400);
        assert_eq!(config.max_ttl_secs, 604_800);
        assert_eq!(config.default_reads.get(), 1);
        assert_eq!(config.max_reads.get(), 100);
        assert!(config.allow_unlimited_reads);
        assert_eq!(config.upload_bytes_per_hour, 4 * 10_485_760);
        assert_eq!(config.reveals_per_min, 60);
        assert_eq!(config.max_connections, 512);
        assert!(config.log_client_ip);
        assert_eq!(config.contact, None);

        assert_eq!(config.backend(), Backend::Memory);
        assert!(!config.file_carries_credentials());
        for key in Key::ALL {
            assert_eq!(config.source(key), Source::Default, "{}", key.name());
        }
        // An empty file and unrelated environment variables change nothing.
        let same = Config::load(Some(""), [("PATH", "/usr/bin"), ("HOME", "/root")]).unwrap();
        assert_eq!(rendering(&same), rendering(&config));
    }

    #[test]
    fn the_default_rendering_lists_every_setting_in_order() {
        let config = Config::load(None, NO_ENV).unwrap();
        let lines: Vec<String> = config.redacted().iter().map(Setting::to_string).collect();
        assert_eq!(
            lines,
            [
                "ST_LISTEN=127.0.0.1:8080 (default)",
                "ST_TLS_CERT is unset (default)",
                "ST_TLS_KEY is unset (default)",
                "ST_HTTP_REDIRECT_LISTEN is unset (default)",
                "ST_PUBLIC_ORIGIN is unset (default)",
                "ST_TRUSTED_PROXIES is unset (default)",
                "ST_CREATE_ALLOW_CIDRS is unset (default)",
                "ST_METRICS_LISTEN is unset (default)",
                "ST_REDIS_URL is unset (default)",
                "ST_REDIS_CA_FILE is unset (default)",
                "ST_MEMORY_MAX_BYTES=268435456 (default)",
                "ST_MAX_SECRET_BYTES=10485760 (default)",
                "ST_MAX_INFLIGHT_BYTES=134217728 (default)",
                "ST_DEFAULT_TTL_SECS=86400 (default)",
                "ST_MAX_TTL_SECS=604800 (default)",
                "ST_DEFAULT_READS=1 (default)",
                "ST_MAX_READS=100 (default)",
                "ST_ALLOW_UNLIMITED_READS=true (default)",
                "ST_UPLOAD_BYTES_PER_HOUR=41943040 (default)",
                "ST_REVEALS_PER_MIN=60 (default)",
                "ST_MAX_CONNECTIONS=512 (default)",
                "ST_LOG_CLIENT_IP=true (default)",
                "ST_CONTACT is unset (default)",
            ]
        );
        assert_eq!(Key::ALL.len(), 23);
        let names: Vec<&str> = Key::ALL.iter().map(|key| key.name()).collect();
        let rendered: Vec<&str> = config
            .redacted()
            .iter()
            .map(|setting| setting.key)
            .collect();
        assert_eq!(names, rendered);
    }

    #[test]
    fn the_upload_default_follows_the_size_cap() {
        let config = from_env(&[("ST_MAX_SECRET_BYTES", "2097152")]).unwrap();
        assert_eq!(config.upload_bytes_per_hour, 4 * 2_097_152);
        assert_eq!(config.source(Key::UploadBytesPerHour), Source::Default);
        // Below the 64 KiB minimum charge, four uploads still fit in an hour.
        let small = from_env(&[("ST_MAX_SECRET_BYTES", "4096")]).unwrap();
        assert_eq!(small.upload_bytes_per_hour, 4 * 65_536);
        // An explicit value is taken as written.
        let explicit = from_env(&[
            ("ST_MAX_SECRET_BYTES", "2097152"),
            ("ST_UPLOAD_BYTES_PER_HOUR", "2097152"),
        ])
        .unwrap();
        assert_eq!(explicit.upload_bytes_per_hour, 2_097_152);
        assert_eq!(explicit.source(Key::UploadBytesPerHour), Source::Env);
    }

    // ----- sources and precedence -----

    fn assert_full(config: &Config) {
        assert_eq!(config.listen, "0.0.0.0:8443".parse().unwrap());
        let tls = config.tls.as_ref().unwrap();
        assert_eq!(
            tls.cert,
            PathBuf::from("/etc/secrets-transfer/tls/fullchain.pem")
        );
        assert_eq!(
            tls.key,
            PathBuf::from("/etc/secrets-transfer/tls/privkey.pem")
        );
        let redirect = config.redirect.as_ref().unwrap();
        assert_eq!(redirect.listen, "[::]:8080".parse().unwrap());
        assert_eq!(redirect.origin, "https://secrets.example.com");
        assert_eq!(
            config.trusted_proxies,
            TrustedProxies::List(vec![
                Cidr::parse("10.0.0.0/8").unwrap(),
                Cidr::parse("2001:db8::/32").unwrap(),
            ])
        );
        assert_eq!(
            config.create_allow,
            Some(vec![
                Cidr::parse("192.0.2.0/24").unwrap(),
                Cidr::parse("198.51.100.7/32").unwrap(),
            ])
        );
        assert_eq!(
            config.metrics_listen,
            Some("127.0.0.1:9090".parse().unwrap())
        );
        let redis = config.redis.as_ref().unwrap();
        assert_eq!(
            redis.url.expose(),
            "rediss://app:CANARY-p%40ss@valkey.internal:6380/0"
        );
        assert!(redis.url.is_tls());
        assert!(redis.url.has_credentials());
        assert_eq!(
            redis.ca_file,
            Some(PathBuf::from("/etc/secrets-transfer/valkey-ca.pem"))
        );
        assert_eq!(config.memory_max_bytes, 536_870_912);
        assert_eq!(config.max_secret_bytes, 1_048_576);
        assert_eq!(config.max_inflight_bytes, 16_777_216);
        assert_eq!(config.default_ttl_secs, 3600);
        assert_eq!(config.max_ttl_secs, 86_400);
        assert_eq!(config.default_reads.get(), 2);
        assert_eq!(config.max_reads.get(), 10);
        assert!(!config.allow_unlimited_reads);
        assert_eq!(config.upload_bytes_per_hour, 8_388_608);
        assert_eq!(config.reveals_per_min, 30);
        assert_eq!(config.max_connections, 256);
        assert!(!config.log_client_ip);
        assert_eq!(
            config.contact.as_deref(),
            Some("Security team = security@example.com #1")
        );
        assert_eq!(config.backend(), Backend::Redis);
    }

    #[test]
    fn every_setting_can_come_from_the_environment() {
        let config = from_env(&FULL).unwrap();
        assert_full(&config);
        assert_eq!(rendering(&config), full_rendered(Source::Env));
        assert!(!config.file_carries_credentials());
    }

    #[test]
    fn every_setting_can_come_from_the_file() {
        let config = from_file(&full_file()).unwrap();
        assert_full(&config);
        assert_eq!(rendering(&config), full_rendered(Source::File));
        assert!(config.file_carries_credentials());
    }

    #[test]
    fn the_environment_overrides_the_file_and_the_file_overrides_the_default() {
        let file = "ST_MAX_READS=7\nST_REVEALS_PER_MIN=11\nST_CONTACT=from the file\n";
        let env = [
            ("ST_REVEALS_PER_MIN", "22"),
            ("ST_MAX_CONNECTIONS", "33"),
            ("ST_CONTACT", "from the environment"),
        ];
        let config = Config::load(Some(file), env).unwrap();
        assert_eq!(config.max_reads.get(), 7);
        assert_eq!(config.source(Key::MaxReads), Source::File);
        assert_eq!(config.reveals_per_min, 22);
        assert_eq!(config.source(Key::RevealsPerMin), Source::Env);
        assert_eq!(config.max_connections, 33);
        assert_eq!(config.source(Key::MaxConnections), Source::Env);
        assert_eq!(config.contact.as_deref(), Some("from the environment"));
        assert_eq!(config.source(Key::Contact), Source::Env);
        assert_eq!(config.default_reads.get(), 1);
        assert_eq!(config.source(Key::DefaultReads), Source::Default);

        // Every setting at once: the environment wins each of them.
        let overridden = Config::load(
            Some("ST_LISTEN=127.0.0.1:1\nST_MAX_READS=3\nST_LOG_CLIENT_IP=true\n"),
            FULL,
        )
        .unwrap();
        assert_full(&overridden);
        assert_eq!(rendering(&overridden), full_rendered(Source::Env));
    }

    #[test]
    fn an_overridden_file_value_is_still_checked() {
        let errors = shown(Config::load(
            Some("ST_MAX_READS=many\n"),
            [("ST_MAX_READS", "5")],
        ));
        assert_eq!(errors, ["line 1: ST_MAX_READS: must be a whole number"]);
        // And an environment value that is wrong is not rescued by the file.
        let errors = shown(Config::load(
            Some("ST_MAX_READS=5\n"),
            [("ST_MAX_READS", "many")],
        ));
        assert_eq!(
            errors,
            ["environment: ST_MAX_READS: must be a whole number"]
        );
    }

    // ----- file grammar -----

    #[test]
    fn the_file_grammar_accepts_blank_lines_comments_and_literal_values() {
        let file = "\u{feff}# SecretsTransfer\r\n\
                    \r\n\
                    \t  \n\
                    ST_MAX_READS=7\r\n\
                    \x20\x20# an indented comment\n\
                    #ST_MAX_READS=9\n\
                    ST_CONTACT=ops = a#b ; c # not a comment\n\
                    ST_TLS_CERT=/etc/tls/my cert=1.pem\n\
                    ST_TLS_KEY=/etc/tls/key.pem\n\
                    ST_REVEALS_PER_MIN=5";
        let config = from_file(file).unwrap();
        assert_eq!(config.max_reads.get(), 7);
        assert_eq!(
            config.contact.as_deref(),
            Some("ops = a#b ; c # not a comment")
        );
        assert_eq!(
            config.tls.as_ref().unwrap().cert,
            PathBuf::from("/etc/tls/my cert=1.pem")
        );
        assert_eq!(config.reveals_per_min, 5);
    }

    #[test]
    fn the_file_grammar_rejects_everything_else() {
        let cases: [(&str, &str); 24] = [
            ("ST_MAX_READS", "line 1: expected ST_NAME=value"),
            ("ST_MAX_READS 7", "line 1: expected ST_NAME=value"),
            ("ST_MAX_READS: 7", "line 1: expected ST_NAME=value"),
            ("=7", "line 1: expected ST_NAME=value"),
            ("st_max_reads=7", "line 1: expected ST_NAME=value"),
            (" ST_MAX_READS=7", "line 1: expected ST_NAME=value"),
            ("ST_MAX_READS =7", "line 1: expected ST_NAME=value"),
            ("export ST_MAX_READS=7", "line 1: expected ST_NAME=value"),
            ("PATH=/usr/bin", "line 1: expected ST_NAME=value"),
            ("MAX_READS=7", "line 1: expected ST_NAME=value"),
            ("; comment", "line 1: expected ST_NAME=value"),
            ("ST_MAX_READZ=7", "line 1: ST_MAX_READZ: unknown setting"),
            ("ST_=7", "line 1: expected ST_NAME=value"),
            (
                "ST_MAX_READS=",
                "line 1: ST_MAX_READS: must not be empty; remove the setting to leave it unset",
            ),
            (
                "ST_MAX_READS= 7",
                "line 1: ST_MAX_READS: must not start or end with whitespace",
            ),
            (
                "ST_MAX_READS=7 ",
                "line 1: ST_MAX_READS: must not start or end with whitespace",
            ),
            (
                "ST_MAX_READS=7\t",
                "line 1: ST_MAX_READS: must not contain control characters",
            ),
            (
                "ST_CONTACT=a\tb",
                "line 1: ST_CONTACT: must not contain control characters",
            ),
            (
                "ST_MAX_READS=\"7\"",
                "line 1: ST_MAX_READS: quotes, backslashes and $ are not supported: the value is taken literally",
            ),
            (
                "ST_CONTACT='ops'",
                "line 1: ST_CONTACT: quotes, backslashes and $ are not supported: the value is taken literally",
            ),
            (
                "ST_TLS_CERT=C:\\tls\\cert.pem",
                "line 1: ST_TLS_CERT: quotes, backslashes and $ are not supported: the value is taken literally",
            ),
            (
                "ST_CONTACT=${ADMIN}",
                "line 1: ST_CONTACT: quotes, backslashes and $ are not supported: the value is taken literally",
            ),
            // `#` starts a comment only at the start of a line.
            (
                "ST_MAX_READS=7 # seven",
                "line 1: ST_MAX_READS: must be a whole number",
            ),
            (
                "ST_MAX_READS=7;",
                "line 1: ST_MAX_READS: must be a whole number",
            ),
        ];
        for (line, expected) in cases {
            let errors = shown(from_file(line));
            assert!(
                errors.contains(&expected.to_owned()),
                "{line:?}: {errors:?}"
            );
        }
    }

    #[test]
    fn an_unknown_name_is_repeated_only_up_to_sixty_characters() {
        // An unknown name is shown back to the operator, so it is bounded:
        // anything longer is treated like any other text that is not a name.
        let longest = format!("ST_{}", "A".repeat(60));
        assert_eq!(
            shown(from_file(&format!("{longest}=1"))),
            [format!("line 1: {longest}: unknown setting")]
        );
        assert_eq!(
            shown(from_env(&[(longest.as_str(), "1")])),
            [format!("environment: {longest}: unknown setting")]
        );
        let too_long = format!("ST_{}", "A".repeat(61));
        assert_eq!(
            shown(from_file(&format!("{too_long}=1"))),
            ["line 1: expected ST_NAME=value"]
        );
        assert_eq!(
            shown(from_env(&[(too_long.as_str(), "1")])),
            ["environment: a variable whose name starts with ST_ is not a setting name"]
        );
    }

    #[test]
    fn duplicate_keys_in_the_file_are_errors() {
        let errors = shown(from_file(
            "ST_MAX_READS=7\n\nST_MAX_READS=7\nST_MAX_READS=8\n",
        ));
        assert_eq!(
            errors,
            [
                "line 3: ST_MAX_READS: set more than once in the file",
                "line 4: ST_MAX_READS: set more than once in the file",
            ]
        );
    }

    #[test]
    fn file_errors_cite_the_right_line() {
        let file =
            "# comment\n\nST_MAX_READS=7\nnonsense\n\n# another\nST_NOPE=1\nST_REVEALS_PER_MIN=x\n";
        assert_eq!(
            shown(from_file(file)),
            [
                "line 4: expected ST_NAME=value",
                "line 7: ST_NOPE: unknown setting",
                "line 8: ST_REVEALS_PER_MIN: must be a whole number",
            ]
        );
    }

    // ----- environment -----

    #[test]
    fn unknown_st_names_in_the_environment_are_errors() {
        assert_eq!(
            shown(from_env(&[
                ("ST_LISTN", "127.0.0.1:8080"),
                ("ST_DEBUG", "1")
            ])),
            [
                "environment: ST_LISTN: unknown setting",
                "environment: ST_DEBUG: unknown setting",
            ]
        );
        assert_eq!(
            shown(from_env(&[
                ("ST_", "1"),
                ("ST_lower", "1"),
                ("ST_A-B", "1")
            ])),
            vec!["environment: a variable whose name starts with ST_ is not a setting name"; 3]
        );
    }

    #[test]
    fn names_outside_the_st_namespace_are_ignored_in_the_environment() {
        let config = from_env(&[
            ("PATH", "/usr/bin"),
            ("st_listen", "nonsense"),
            ("TEST_REDIS_URL", "redis://127.0.0.1"),
            ("MY_ST_LISTEN", "nonsense"),
            ("STX", "1"),
            ("", ""),
        ])
        .unwrap();
        assert_eq!(config.source(Key::Listen), Source::Default);
    }

    #[test]
    fn environment_values_obey_the_same_text_rules() {
        assert_eq!(
            env_error("ST_CONTACT", ""),
            "environment: ST_CONTACT: must not be empty; remove the setting to leave it unset"
        );
        assert_eq!(
            env_error("ST_CONTACT", "\"ops\""),
            "environment: ST_CONTACT: quotes, backslashes and $ are not supported: the value is taken literally"
        );
        assert_eq!(
            env_error("ST_CONTACT", "ops\n"),
            "environment: ST_CONTACT: must not contain control characters"
        );
        for padded in [" ops", "ops ", "ops\u{a0}", "\u{2003}ops"] {
            assert_eq!(
                env_error("ST_CONTACT", padded),
                "environment: ST_CONTACT: must not start or end with whitespace",
                "{padded:?}"
            );
        }
        // What the lossy conversion leaves of a value that was not Unicode.
        assert_eq!(
            env_error("ST_CONTACT", "ops\u{fffd}"),
            "environment: ST_CONTACT: is not valid UTF-8"
        );
    }

    fn os(bytes: &[u8]) -> OsString {
        use std::os::unix::ffi::OsStringExt as _;
        OsString::from_vec(bytes.to_vec())
    }

    #[test]
    fn variables_that_are_not_unicode_are_converted_and_then_refused() {
        let variables = [
            (os(b"PATH"), os(b"/usr/bin")),
            (os(b"ST_MAX_READS"), os(b"7")),
            (os(b"ST_CONTACT"), os(b"ops\xff")),
            (os(b"ST_\xff"), os(b"1")),
            // Not ours, so not our business, whatever it holds.
            (os(b"LC_\xff"), os(b"\xff")),
        ];
        let converted: Vec<(String, String)> = lossy(variables.clone().into_iter()).collect();
        assert_eq!(converted.len(), 5);
        assert_eq!(converted[1], ("ST_MAX_READS".into(), "7".into()));
        assert_eq!(converted[2], ("ST_CONTACT".into(), "ops\u{fffd}".into()));
        assert_eq!(
            shown(Config::load(None, converted)),
            [
                "environment: a variable whose name starts with ST_ is not a setting name",
                "environment: ST_CONTACT: is not valid UTF-8",
            ]
        );

        // Without the two damaged settings the rest loads.
        let [path, max_reads, .., locale] = variables;
        let config = Config::load(None, lossy([path, max_reads, locale].into_iter())).unwrap();
        assert_eq!(config.max_reads.get(), 7);
        assert_eq!(config.source(Key::MaxReads), Source::Env);
    }

    /// `process_environment` reads the real environment, which a test cannot
    /// set for itself (`set_var` is unsafe). So the test starts this binary
    /// again, for this one test, with an environment of its choosing.
    #[test]
    fn the_process_environment_reaches_the_loader() {
        const IN_CHILD: &str = "SECRETS_TRANSFER_TEST_CHILD";
        if std::env::var_os(IN_CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "config::tests::the_process_environment_reaches_the_loader",
                ])
                .env_clear()
                .env(IN_CHILD, "1")
                .env("ST_MAX_READS", "7")
                .env("ST_CONTACT", os(b"ops\xff"))
                .env(os(b"ST_\xff"), "1")
                .env(os(b"LC_\xff"), os(b"\xff"))
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            // "1 passed" shows that the child ran this test: a name that
            // matches nothing runs nothing and still succeeds.
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "{stdout}"
            );
            return;
        }

        let variables: Vec<(String, String)> = process_environment().collect();
        for (name, value) in [
            ("ST_MAX_READS", "7"),
            ("ST_CONTACT", "ops\u{fffd}"),
            ("ST_\u{fffd}", "1"),
            ("LC_\u{fffd}", "\u{fffd}"),
        ] {
            assert!(
                variables.contains(&(name.to_owned(), value.to_owned())),
                "{name} is missing from {variables:?}"
            );
        }
        let mut errors = shown(Config::load(None, variables));
        errors.sort();
        assert_eq!(
            errors,
            [
                "environment: ST_CONTACT: is not valid UTF-8",
                "environment: a variable whose name starts with ST_ is not a setting name",
            ]
        );
    }

    // ----- values -----

    #[test]
    fn addresses_need_an_ip_and_a_port() {
        for key in ["ST_LISTEN", "ST_HTTP_REDIRECT_LISTEN", "ST_METRICS_LISTEN"] {
            for value in [
                "8080",
                ":8080",
                "localhost:8080",
                "127.0.0.1",
                "127.0.0.1:",
                "127.0.0.1:65536",
                "127.0.0.1:http",
                "::1:8080x",
                "[::1]",
                "http://127.0.0.1:8080",
                "0.0.0.0:8080/",
            ] {
                let errors = shown(from_env(&[(key, value)]));
                let expected = format!("environment: {key}: {}", reason::ADDRESS);
                assert!(errors.contains(&expected), "{key}={value}: {errors:?}");
            }
        }
        let config = from_env(&[
            ("ST_LISTEN", "[::1]:0"),
            ("ST_METRICS_LISTEN", "127.0.0.1:9100"),
        ])
        .unwrap();
        assert_eq!(config.listen, "[::1]:0".parse().unwrap());
    }

    #[test]
    fn numbers_are_plain_decimal() {
        for key in [
            "ST_MEMORY_MAX_BYTES",
            "ST_MAX_SECRET_BYTES",
            "ST_MAX_INFLIGHT_BYTES",
            "ST_DEFAULT_TTL_SECS",
            "ST_MAX_TTL_SECS",
            "ST_DEFAULT_READS",
            "ST_MAX_READS",
            "ST_UPLOAD_BYTES_PER_HOUR",
            "ST_REVEALS_PER_MIN",
            "ST_MAX_CONNECTIONS",
        ] {
            for value in [
                "+5",
                "-5",
                "5.0",
                "5e3",
                "0x10",
                "5 000",
                "5_000",
                "5MiB",
                "ten",
                "٥",
                "18446744073709551616",
            ] {
                assert_eq!(
                    env_error(key, value),
                    format!("environment: {key}: must be a whole number"),
                    "{key}={value}"
                );
            }
        }
        // Leading zeros are still decimal.
        let config = from_env(&[("ST_MAX_READS", "007")]).unwrap();
        assert_eq!(config.max_reads.get(), 7);
    }

    #[test]
    fn flags_are_true_or_false() {
        for key in ["ST_ALLOW_UNLIMITED_READS", "ST_LOG_CLIENT_IP"] {
            for value in ["1", "0", "yes", "no", "on", "TRUE", "True", "t", "false "] {
                let errors = shown(from_env(&[(key, value)]));
                assert_eq!(errors.len(), 1, "{key}={value}");
            }
            assert_eq!(
                env_error(key, "yes"),
                format!("environment: {key}: must be true or false")
            );
        }
        let config = from_env(&[
            ("ST_ALLOW_UNLIMITED_READS", "false"),
            ("ST_LOG_CLIENT_IP", "true"),
        ])
        .unwrap();
        assert!(!config.allow_unlimited_reads);
        assert!(config.log_client_ip);
    }

    #[test]
    fn numeric_ranges() {
        let refused = [
            ("ST_MAX_SECRET_BYTES", "28", reason::SECRET_BYTES),
            ("ST_MAX_SECRET_BYTES", "0", reason::SECRET_BYTES),
            ("ST_MAX_SECRET_BYTES", "104857601", reason::SECRET_BYTES),
            ("ST_MAX_TTL_SECS", "59", reason::MAX_TTL),
            ("ST_MAX_TTL_SECS", "2592001", reason::MAX_TTL),
            ("ST_MAX_READS", "0", reason::READS),
            ("ST_MAX_READS", "255", reason::READS),
            ("ST_MAX_READS", "256", reason::READS),
            ("ST_DEFAULT_READS", "0", reason::READS),
            ("ST_DEFAULT_READS", "255", reason::READS),
            ("ST_REVEALS_PER_MIN", "4294967296", reason::REVEALS),
            ("ST_MAX_CONNECTIONS", "0", reason::CONNECTIONS),
            ("ST_MAX_CONNECTIONS", "65536", reason::CONNECTIONS),
        ];
        for (key, value, reason) in refused {
            assert_eq!(
                env_error(key, value),
                format!("environment: {key}: {reason}"),
                "{key}={value}"
            );
        }

        let smallest = from_env(&[
            ("ST_MAX_SECRET_BYTES", "29"),
            ("ST_MAX_TTL_SECS", "60"),
            ("ST_DEFAULT_TTL_SECS", "60"),
            ("ST_MAX_READS", "1"),
            ("ST_REVEALS_PER_MIN", "0"),
            ("ST_UPLOAD_BYTES_PER_HOUR", "0"),
            ("ST_MAX_CONNECTIONS", "1"),
        ])
        .unwrap();
        assert_eq!(smallest.max_secret_bytes, 29);
        assert_eq!(smallest.max_ttl_secs, 60);
        assert_eq!(smallest.reveals_per_min, 0);
        assert_eq!(smallest.upload_bytes_per_hour, 0);
        assert_eq!(smallest.max_connections, 1);

        let largest = from_env(&[
            ("ST_MAX_SECRET_BYTES", "104857600"),
            ("ST_MAX_INFLIGHT_BYTES", "209715200"),
            ("ST_MAX_TTL_SECS", "2592000"),
            ("ST_DEFAULT_TTL_SECS", "2592000"),
            ("ST_MAX_READS", "254"),
            ("ST_DEFAULT_READS", "254"),
            ("ST_REVEALS_PER_MIN", "4294967295"),
            ("ST_MAX_CONNECTIONS", "65535"),
        ])
        .unwrap();
        assert_eq!(largest.max_secret_bytes, 100 * MIB);
        assert_eq!(largest.max_ttl_secs, 30 * 24 * 3600);
        assert_eq!(largest.max_reads.get(), 254);
        assert_eq!(largest.reveals_per_min, u32::MAX);
        assert_eq!(largest.max_connections, 65_535);
        assert_eq!(largest.upload_bytes_per_hour, 400 * MIB);
    }

    #[test]
    fn network_lists() {
        let refused = [
            ("10.0.0.0/8,", reason::NETWORKS),
            (",10.0.0.0/8", reason::NETWORKS),
            ("10.0.0.0/8,,10.1.0.0/16", reason::NETWORKS),
            ("10.0.0.0/8 10.1.0.0/16", reason::NETWORKS),
            ("10.0.0.0/33", reason::NETWORKS),
            ("proxy.internal", reason::NETWORKS),
            ("10.0.0.0/8;10.1.0.0/16", reason::NETWORKS),
            ("0.0.0.0/0", reason::SLASH_ZERO),
            ("::/0", reason::SLASH_ZERO),
            ("10.0.0.0/8,0.0.0.0/0", reason::SLASH_ZERO),
            ("10.0.0.1/8", reason::HOST_BITS),
            ("::ffff:10.0.0.0/104", reason::IPV4_MAPPED),
        ];
        for (value, reason) in refused {
            assert_eq!(
                env_error("ST_CREATE_ALLOW_CIDRS", value),
                format!("environment: ST_CREATE_ALLOW_CIDRS: {reason}"),
                "{value}"
            );
        }
        let config = from_env(&[(
            "ST_CREATE_ALLOW_CIDRS",
            "10.0.0.0/8,  192.0.2.7 ,2001:db8::/32",
        )])
        .unwrap();
        let shown: Vec<String> = config
            .create_allow
            .unwrap()
            .iter()
            .map(Cidr::to_string)
            .collect();
        assert_eq!(shown, ["10.0.0.0/8", "192.0.2.7/32", "2001:db8::/32"]);
    }

    #[test]
    fn trusted_proxies_are_a_list_or_none_and_never_slash_zero() {
        assert_eq!(
            from_env(&[("ST_TRUSTED_PROXIES", "none")])
                .unwrap()
                .trusted_proxies,
            TrustedProxies::None
        );
        assert_eq!(
            from_env(&[("ST_TRUSTED_PROXIES", "10.0.0.5")])
                .unwrap()
                .trusted_proxies,
            TrustedProxies::List(vec![Cidr::parse("10.0.0.5/32").unwrap()])
        );
        for value in ["0.0.0.0/0", "::/0", "10.0.0.0/8,::/0", "10.0.0.0/0"] {
            assert_eq!(
                env_error("ST_TRUSTED_PROXIES", value),
                "environment: ST_TRUSTED_PROXIES: a /0 network is not allowed: it matches every address",
                "{value}"
            );
        }
        for value in [
            "None",
            "NONE",
            "all",
            "*",
            "none,10.0.0.0/8",
            "10.0.0.0/8,none",
        ] {
            assert_eq!(
                env_error("ST_TRUSTED_PROXIES", value),
                format!("environment: ST_TRUSTED_PROXIES: {}", reason::PROXIES),
                "{value}"
            );
        }
        assert_eq!(
            env_error("ST_TRUSTED_PROXIES", "10.0.0.1/8"),
            format!("environment: ST_TRUSTED_PROXIES: {}", reason::HOST_BITS)
        );
    }

    #[test]
    fn the_public_origin_is_https_without_path_query_or_fragment() {
        let with_redirect = |origin: &'static str| {
            from_env(&[
                ("ST_HTTP_REDIRECT_LISTEN", "127.0.0.1:8081"),
                ("ST_PUBLIC_ORIGIN", origin),
            ])
        };
        for origin in [
            "https://secrets.example.com",
            "https://secrets.example.com:8443",
            "https://192.0.2.10",
            "https://[2001:db8::10]",
            "https://[2001:db8::10]:8443",
            "https://localhost:8443",
        ] {
            let config = with_redirect(origin).unwrap();
            assert_eq!(config.redirect.unwrap().origin, origin);
        }
        for origin in [
            "http://secrets.example.com",
            "secrets.example.com",
            "//secrets.example.com",
            "https://",
            "https:secrets.example.com",
            "HTTPS://secrets.example.com",
            "https://secrets.example.com/",
            "https://secrets.example.com/s",
            "https://secrets.example.com?x=1",
            "https://secrets.example.com#top",
            "https://user@secrets.example.com",
            "https://user:pw@secrets.example.com",
            "https://secrets.example.com:",
            "https://secrets.example.com:https",
            "https://secrets.example.com:65536",
            "https://secrets.example.com:+443",
            "https://secrets example.com",
            "https://2001:db8::10",
            "https://[2001:db8::10",
            "https://[not-an-address]",
            "https://sécrets.example.com",
        ] {
            let errors = shown(with_redirect(origin));
            assert_eq!(
                errors,
                [format!("environment: ST_PUBLIC_ORIGIN: {}", reason::ORIGIN)],
                "{origin}"
            );
        }
    }

    #[test]
    fn redis_urls() {
        let parse =
            |url: &'static str| from_env(&[("ST_REDIS_URL", url)]).map(|c| c.redis.unwrap().url);
        let accepted = [
            ("redis://valkey", "redis://valkey", false, false),
            ("redis://valkey:6379", "redis://valkey:6379", false, false),
            (
                "redis://127.0.0.1:6379/0",
                "redis://127.0.0.1:6379",
                false,
                false,
            ),
            ("redis://[::1]:6379", "redis://[::1]:6379", false, false),
            (
                "redis://:pw@valkey:6379",
                "redis://valkey:6379",
                false,
                true,
            ),
            (
                "redis://app:pw@valkey_1:6379/2",
                "redis://valkey_1:6379",
                false,
                true,
            ),
            ("redis://@valkey", "redis://valkey", false, false),
            // Neither a user nor a password: there is nothing to log in
            // with, and nobody who is named and then not logged in.
            ("redis://:@valkey", "redis://valkey", false, true),
            (
                "rediss://app:p%40ss%2Fw%3Ard@valkey.internal:6380",
                "rediss://valkey.internal:6380",
                true,
                true,
            ),
            (
                "rediss://app:pw@valkey.internal/15",
                "rediss://valkey.internal",
                true,
                true,
            ),
            ("redis://valkey:6379/", "redis://valkey:6379", false, false),
            (
                "redis://valkey/9223372036854775807",
                "redis://valkey",
                false,
                false,
            ),
            // A raw `@` in the password is still inside the authority.
            (
                "redis://app:p@ss@valkey:6379",
                "redis://valkey:6379",
                false,
                true,
            ),
            (
                "redis://app:a:b:c@valkey:6379",
                "redis://valkey:6379",
                false,
                true,
            ),
        ];
        for (url, redacted, tls, credentials) in accepted {
            let parsed = parse(url).unwrap();
            assert_eq!(parsed.expose(), url);
            assert_eq!(parsed.redacted(), redacted, "{url}");
            assert_eq!(parsed.is_tls(), tls, "{url}");
            assert_eq!(parsed.has_credentials(), credentials, "{url}");
            assert_eq!(format!("{parsed:?}"), format!("RedisUrl({redacted})"));
        }

        let refused = [
            ("valkey:6379", reason::REDIS_SCHEME),
            ("http://valkey:6379", reason::REDIS_SCHEME),
            ("valkey://valkey:6379", reason::REDIS_SCHEME),
            ("redis:/valkey:6379", reason::REDIS_SCHEME),
            ("REDIS://valkey:6379", reason::REDIS_SCHEME),
            ("redis+unix:///run/valkey.sock", reason::REDIS_SCHEME),
            ("unix:///run/valkey.sock", reason::REDIS_SCHEME),
            ("redis://", reason::REDIS_HOST),
            ("redis:///0", reason::REDIS_HOST),
            ("redis://app:pw@", reason::REDIS_HOST),
            ("redis://valkey:", reason::REDIS_HOST),
            ("redis://valkey:port", reason::REDIS_HOST),
            ("redis://valkey:65536", reason::REDIS_HOST),
            ("redis://valkey:+6379", reason::REDIS_HOST),
            ("redis://::1:6379", reason::REDIS_HOST),
            ("redis://val key:6379", reason::REDIS_HOST),
            // A user without a password is never logged in: the client
            // library sends a login only where there is a password.
            ("redis://app@valkey", reason::REDIS_NO_PASSWORD),
            ("redis://app:@valkey:6379", reason::REDIS_NO_PASSWORD),
            (
                "rediss://st-app@valkey.internal:6380/0",
                reason::REDIS_NO_PASSWORD,
            ),
            ("redis://%61pp:@valkey", reason::REDIS_NO_PASSWORD),
            // A raw delimiter in the password would shift where the host
            // seems to start, so it is refused outright.
            ("redis://app:p/ss@valkey:6379", reason::REDIS_ENCODING),
            ("redis://app:p?ss@valkey:6379", reason::REDIS_ENCODING),
            ("redis://app:p#ss@valkey:6379", reason::REDIS_ENCODING),
            ("redis://valkey:6379/0?user=a@b", reason::REDIS_ENCODING),
            // The client library would read these as "do not verify the
            // server certificate".
            (
                "rediss://valkey.internal:6380/#insecure",
                reason::REDIS_FRAGMENT,
            ),
            (
                "rediss://app:pw@valkey.internal#insecure",
                reason::REDIS_FRAGMENT,
            ),
            ("redis://valkey:6379/0#", reason::REDIS_FRAGMENT),
            ("redis://valkey:6379/0 # prod", reason::REDIS_FRAGMENT),
            (
                "rediss://app:pw@valkey.internal/0?protocol=resp3",
                reason::REDIS_QUERY,
            ),
            ("redis://valkey:6379?protocol=2", reason::REDIS_QUERY),
            ("redis://valkey:6379/?", reason::REDIS_QUERY),
            ("redis://valkey:6379/zero", reason::REDIS_DATABASE),
            ("redis://valkey:6379/0/", reason::REDIS_DATABASE),
            ("redis://valkey:6379//0", reason::REDIS_DATABASE),
            ("redis://valkey:6379/+1", reason::REDIS_DATABASE),
            ("redis://valkey:6379/-1", reason::REDIS_DATABASE),
            ("redis://valkey:6379/0x1", reason::REDIS_DATABASE),
            ("redis://valkey:6379/0 1", reason::REDIS_DATABASE),
            ("redis://valkey/9223372036854775808", reason::REDIS_DATABASE),
            // The host is looked at first.
            ("redis://val key:6379/zero#insecure", reason::REDIS_HOST),
        ];
        for (url, reason) in refused {
            assert_eq!(
                env_error("ST_REDIS_URL", url),
                format!("environment: ST_REDIS_URL: {reason}"),
                "{url}"
            );
        }
    }

    #[test]
    fn the_contact_is_free_text_of_bounded_length() {
        let config = from_env(&[(
            "ST_CONTACT",
            "Sécurité <security@example.com>, +41 44 000 00 00",
        )])
        .unwrap();
        assert_eq!(
            config.contact.as_deref(),
            Some("Sécurité <security@example.com>, +41 44 000 00 00")
        );
        // The limit counts characters, not bytes.
        assert!(from_env(&[("ST_CONTACT", &"é".repeat(200))]).is_ok());
        assert_eq!(
            env_error("ST_CONTACT", &"é".repeat(201)),
            "environment: ST_CONTACT: must be at most 200 characters"
        );
    }

    // ----- rules across settings -----

    #[test]
    fn certificate_and_key_come_together() {
        assert_eq!(
            shown(from_env(&[("ST_TLS_CERT", "/tls/cert.pem")])),
            ["ST_TLS_KEY: ST_TLS_CERT and ST_TLS_KEY must be set together"]
        );
        assert_eq!(
            shown(from_env(&[("ST_TLS_KEY", "/tls/key.pem")])),
            ["ST_TLS_CERT: ST_TLS_CERT and ST_TLS_KEY must be set together"]
        );
        let config = from_env(&[
            ("ST_TLS_CERT", "/tls/cert.pem"),
            ("ST_TLS_KEY", "/tls/key.pem"),
        ])
        .unwrap();
        assert_eq!(
            config.tls,
            Some(TlsFiles {
                cert: PathBuf::from("/tls/cert.pem"),
                key: PathBuf::from("/tls/key.pem"),
            })
        );
        // The two halves may come from different sources.
        let split = Config::load(
            Some("ST_TLS_CERT=/tls/cert.pem\n"),
            [("ST_TLS_KEY", "/tls/key.pem")],
        );
        assert!(split.unwrap().tls.is_some());
    }

    #[test]
    fn redirect_listener_and_public_origin_come_together() {
        assert_eq!(
            shown(from_env(&[("ST_HTTP_REDIRECT_LISTEN", "127.0.0.1:8081")])),
            ["ST_PUBLIC_ORIGIN: ST_HTTP_REDIRECT_LISTEN and ST_PUBLIC_ORIGIN must be set together"]
        );
        assert_eq!(
            shown(from_env(&[(
                "ST_PUBLIC_ORIGIN",
                "https://secrets.example.com"
            )])),
            [
                "ST_HTTP_REDIRECT_LISTEN: ST_HTTP_REDIRECT_LISTEN and ST_PUBLIC_ORIGIN must be set together"
            ]
        );
    }

    /// Two listeners with one address are settings that can never start:
    /// the second of them could not be bound. That is a mistake in the
    /// settings, and is told as one, before anything is listened on.
    #[test]
    fn no_two_listeners_have_the_same_address() {
        let shared = |key: &str| format!("{key}: {}", reason::ADDRESS_SHARED);
        let origin = ("ST_PUBLIC_ORIGIN", "https://secrets.example.com");
        let redirect = |address| ("ST_HTTP_REDIRECT_LISTEN", address);
        let metrics = |address| ("ST_METRICS_LISTEN", address);
        let listen = |address| ("ST_LISTEN", address);
        let here = "127.0.0.1:8443";

        assert_eq!(
            shown(from_env(&[listen(here), redirect(here), origin])),
            [shared("ST_HTTP_REDIRECT_LISTEN")]
        );
        assert_eq!(
            shown(from_env(&[listen(here), metrics(here)])),
            [shared("ST_METRICS_LISTEN")]
        );
        assert_eq!(
            shown(from_env(&[redirect(here), origin, metrics(here)])),
            [shared("ST_METRICS_LISTEN")]
        );
        // The address that `ST_LISTEN` has when it is not set is one too.
        assert_eq!(
            shown(from_env(&[metrics("127.0.0.1:8080")])),
            [shared("ST_METRICS_LISTEN")]
        );
        // All three: each of the two that come after the first is named,
        // once.
        assert_eq!(
            shown(from_env(&[
                listen(here),
                redirect(here),
                origin,
                metrics(here)
            ])),
            [
                shared("ST_HTTP_REDIRECT_LISTEN"),
                shared("ST_METRICS_LISTEN")
            ]
        );
        assert_eq!(
            reason::ADDRESS_SHARED,
            "is the address of another listener: ST_LISTEN, ST_HTTP_REDIRECT_LISTEN and \
             ST_METRICS_LISTEN each need an address of their own"
        );

        // Port 0 is no address yet: the system picks one for each listener
        // that asks, and no two get the same.
        let any = "127.0.0.1:0";
        assert!(from_env(&[listen(any), redirect(any), origin, metrics(any)]).is_ok());
        // One port on two addresses, and one address with two ports.
        assert!(from_env(&[listen("127.0.0.1:8443"), metrics("127.0.0.2:8443")]).is_ok());
        assert!(from_env(&[listen("127.0.0.1:8443"), metrics("[::1]:8443")]).is_ok());
        assert!(
            from_env(&[
                listen("127.0.0.1:8443"),
                redirect("127.0.0.1:8080"),
                origin,
                metrics("127.0.0.1:9090"),
            ])
            .is_ok()
        );
        // An address that is no address is told as that, and as nothing
        // else: what it would have been the same as is not known.
        assert_eq!(
            shown(from_env(&[listen("here"), metrics("127.0.0.1:8080")])),
            ["environment: ST_LISTEN: must be an IP address and port, for example 127.0.0.1:8080"]
        );
    }

    #[test]
    fn plain_http_beyond_loopback_needs_trusted_proxies() {
        let required = format!("ST_TRUSTED_PROXIES: {}", reason::PROXIES_REQUIRED);
        for listen in [
            "0.0.0.0:8080",
            "[::]:8080",
            "192.0.2.10:8080",
            "10.0.0.5:80",
            "[2001:db8::5]:8080",
            "[::ffff:192.0.2.10]:8080",
        ] {
            assert_eq!(
                shown(from_env(&[("ST_LISTEN", listen)])),
                [required.as_str()],
                "{listen}"
            );
            // Declaring what is in front, either way, satisfies the rule.
            for proxies in ["none", "10.0.0.0/8"] {
                let config = from_env(&[("ST_LISTEN", listen), ("ST_TRUSTED_PROXIES", proxies)]);
                assert!(config.is_ok(), "{listen} {proxies}");
            }
            // So does serving TLS here.
            let tls = from_env(&[
                ("ST_LISTEN", listen),
                ("ST_TLS_CERT", "/tls/cert.pem"),
                ("ST_TLS_KEY", "/tls/key.pem"),
            ])
            .unwrap();
            assert_eq!(tls.trusted_proxies, TrustedProxies::Unset);
        }
        for loopback in [
            "127.0.0.1:8080",
            "127.8.9.10:80",
            "[::1]:8080",
            "[::ffff:127.0.0.1]:8080",
        ] {
            assert!(from_env(&[("ST_LISTEN", loopback)]).is_ok(), "{loopback}");
        }
    }

    #[test]
    fn an_allow_list_cannot_be_combined_with_proxies_none() {
        assert_eq!(
            shown(from_env(&[
                ("ST_TRUSTED_PROXIES", "none"),
                ("ST_CREATE_ALLOW_CIDRS", "192.0.2.0/24"),
            ])),
            [
                "ST_CREATE_ALLOW_CIDRS: cannot be enforced with ST_TRUSTED_PROXIES=none: no client address is known"
            ]
        );
        for proxies in ["10.0.0.0/8", "10.0.0.1"] {
            assert!(
                from_env(&[
                    ("ST_TRUSTED_PROXIES", proxies),
                    ("ST_CREATE_ALLOW_CIDRS", "192.0.2.0/24"),
                ])
                .is_ok()
            );
        }
        assert!(from_env(&[("ST_CREATE_ALLOW_CIDRS", "192.0.2.0/24")]).is_ok());
    }

    #[test]
    fn a_redis_ca_file_needs_a_tls_redis_url() {
        let refused = ["ST_REDIS_CA_FILE: requires an ST_REDIS_URL that starts with rediss://"];
        assert_eq!(shown(from_env(&[("ST_REDIS_CA_FILE", "/ca.pem")])), refused);
        assert_eq!(
            shown(from_env(&[
                ("ST_REDIS_URL", "redis://valkey:6379"),
                ("ST_REDIS_CA_FILE", "/ca.pem"),
            ])),
            refused
        );
        let config = from_env(&[
            ("ST_REDIS_URL", "rediss://valkey:6379"),
            ("ST_REDIS_CA_FILE", "/ca.pem"),
        ])
        .unwrap();
        assert_eq!(
            config.redis.unwrap().ca_file,
            Some(PathBuf::from("/ca.pem"))
        );
        // Compiled-in roots: TLS without a CA file is fine.
        let config = from_env(&[("ST_REDIS_URL", "rediss://valkey:6379")]).unwrap();
        assert_eq!(config.redis.unwrap().ca_file, None);
    }

    #[test]
    fn the_memory_quota_holds_at_least_one_maximum_size_item() {
        let with = |largest: u64, quota: u64| {
            from_env(&[
                ("ST_MAX_SECRET_BYTES", &largest.to_string()),
                ("ST_MEMORY_MAX_BYTES", &quota.to_string()),
            ])
        };
        // The message names the two sizes of a chunk, so it has to follow
        // the constants.
        let refused = [format!(
            "ST_MEMORY_MAX_BYTES: must hold at least one item of ST_MAX_SECRET_BYTES: an item is kept in pieces of {CHUNK_DATA} bytes and takes {CHUNK_BYTES} bytes for each piece"
        )];
        // An item of 1 MiB is 520 pieces of 2016 bytes and 256 bytes of one
        // more. The quota has to have 2024 bytes for each of the 521, to
        // the byte.
        let least = 521 * 2024;
        assert_eq!(shown(with(MIB, least - 1)), refused);
        assert_eq!(with(MIB, least).unwrap().memory_max_bytes, least);
        // A piece that is begun counts like a whole one: three pieces hold
        // 6048 bytes, and one byte more takes a fourth.
        assert_eq!(shown(with(6048, 3 * 2024 - 1)), refused);
        assert!(with(6048, 3 * 2024).is_ok());
        assert_eq!(shown(with(6049, 4 * 2024 - 1)), refused);
        assert!(with(6049, 4 * 2024).is_ok());
        // The smallest secret there can be takes a piece as well.
        assert_eq!(shown(with(29, 2023)), refused);
        assert!(with(29, 2024).is_ok());
        // The default quota is too small for nothing the cap allows.
        assert!(
            from_env(&[
                ("ST_MAX_SECRET_BYTES", "104857600"),
                ("ST_MAX_INFLIGHT_BYTES", "209715200"),
            ])
            .is_ok()
        );
    }

    /// The quota is the memory store's. With a server for a store nothing
    /// reads it, so it is held to nothing there but to being a number.
    #[test]
    fn the_memory_quota_need_not_hold_an_item_where_a_server_is_the_store() {
        let with = |server: Option<&'static str>, quota: &'static str| {
            let mut settings = vec![
                ("ST_MAX_SECRET_BYTES", "1048576"),
                ("ST_MEMORY_MAX_BYTES", quota),
            ];
            settings.extend(server.map(|url| ("ST_REDIS_URL", url)));
            from_env(&settings)
        };
        let too_small = [format!("ST_MEMORY_MAX_BYTES: {}", reason::QUOTA_TOO_SMALL)];
        // One byte short of an item of 1 MiB, and next to nothing.
        for quota in ["1054503", "2024", "1", "0"] {
            assert_eq!(shown(with(None, quota)), too_small, "{quota}");
            for server in ["redis://valkey:6379", "rediss://app:secret@valkey:6380/0"] {
                let config = with(Some(server), quota).unwrap();
                assert_eq!(config.backend(), Backend::Redis);
                // It is kept as it was set, and `check` prints it so.
                assert_eq!(config.memory_max_bytes.to_string(), quota);
                assert_eq!(config.source(Key::MemoryMaxBytes), Source::Env);
            }
        }
        // A value that is no number is a mistake with either store.
        let no_number = ["environment: ST_MEMORY_MAX_BYTES: must be a whole number"];
        for quota in ["256MiB", "-1", "18446744073709551616"] {
            assert_eq!(shown(with(None, quota)), no_number, "{quota}");
            let with_a_server = with(Some("redis://valkey:6379"), quota);
            assert_eq!(shown(with_a_server), no_number, "{quota}");
        }
        // A server that is named wrongly is one mistake, and the quota that
        // would be too small for the memory store is not a second one: the
        // operator meant to have a server.
        assert_eq!(
            shown(with(Some("valkey:6379"), "1")),
            ["environment: ST_REDIS_URL: must start with redis:// or rediss://"]
        );
    }

    #[test]
    fn each_half_of_the_inflight_budget_holds_one_maximum_size_item() {
        let with_budget = |budget: &'static str| {
            from_env(&[
                ("ST_MAX_SECRET_BYTES", "1048576"),
                ("ST_MAX_INFLIGHT_BYTES", budget),
            ])
        };
        assert_eq!(
            shown(with_budget("2097151")),
            [
                "ST_MAX_INFLIGHT_BYTES: must be at least twice ST_MAX_SECRET_BYTES: uploads and reveals each get half"
            ]
        );
        let config = with_budget("2097152").unwrap();
        assert_eq!(config.inflight_upload_bytes(), 1_048_576);
        assert_eq!(config.inflight_reveal_bytes(), 1_048_576);
        // The default budget does not cover the largest cap by itself.
        assert_eq!(
            shown(from_env(&[("ST_MAX_SECRET_BYTES", "104857600")])),
            [
                "ST_MAX_INFLIGHT_BYTES: must be at least twice ST_MAX_SECRET_BYTES: uploads and reveals each get half"
            ]
        );
    }

    #[test]
    fn the_default_ttl_lies_between_a_minute_and_the_maximum() {
        let refused = ["ST_DEFAULT_TTL_SECS: must be between 60 and ST_MAX_TTL_SECS"];
        assert_eq!(shown(from_env(&[("ST_DEFAULT_TTL_SECS", "59")])), refused);
        assert_eq!(
            shown(from_env(&[("ST_DEFAULT_TTL_SECS", "604801")])),
            refused
        );
        assert_eq!(
            shown(from_env(&[
                ("ST_MAX_TTL_SECS", "3600"),
                ("ST_DEFAULT_TTL_SECS", "3601")
            ])),
            refused
        );
        // Lowering only the maximum leaves the default above it.
        assert_eq!(shown(from_env(&[("ST_MAX_TTL_SECS", "3600")])), refused);
        for (default, max) in [
            ("60", "60"),
            ("60", "604800"),
            ("604800", "604800"),
            ("3600", "3600"),
        ] {
            let config = from_env(&[("ST_DEFAULT_TTL_SECS", default), ("ST_MAX_TTL_SECS", max)]);
            assert!(config.is_ok(), "{default} {max}");
        }
    }

    #[test]
    fn the_default_reads_do_not_exceed_the_maximum() {
        assert_eq!(
            shown(from_env(&[("ST_DEFAULT_READS", "101")])),
            ["ST_DEFAULT_READS: must not exceed ST_MAX_READS"]
        );
        assert_eq!(
            shown(from_env(&[
                ("ST_DEFAULT_READS", "6"),
                ("ST_MAX_READS", "5")
            ])),
            ["ST_DEFAULT_READS: must not exceed ST_MAX_READS"]
        );
        let config = from_env(&[("ST_DEFAULT_READS", "5"), ("ST_MAX_READS", "5")]).unwrap();
        assert_eq!((config.default_reads.get(), config.max_reads.get()), (5, 5));
    }

    #[test]
    fn the_upload_limit_admits_at_least_one_maximum_size_upload() {
        let refused = format!("ST_UPLOAD_BYTES_PER_HOUR: {}", reason::UPLOAD_RATE);
        assert_eq!(
            shown(from_env(&[("ST_UPLOAD_BYTES_PER_HOUR", "10485759")])),
            [refused.as_str()]
        );
        assert!(from_env(&[("ST_UPLOAD_BYTES_PER_HOUR", "10485760")]).is_ok());
        assert!(from_env(&[("ST_UPLOAD_BYTES_PER_HOUR", "0")]).is_ok());
        // With a small cap the 64 KiB minimum charge is the bar.
        let small = |limit: &'static str| {
            from_env(&[
                ("ST_MAX_SECRET_BYTES", "1024"),
                ("ST_UPLOAD_BYTES_PER_HOUR", limit),
            ])
        };
        assert_eq!(shown(small("65535")), [refused]);
        assert!(small("65536").is_ok());
    }

    #[test]
    fn a_rule_is_not_reported_on_top_of_a_parse_error() {
        // Each of these would also break a rule if the bad value were
        // replaced by the default; only the real mistake is reported.
        assert_eq!(
            shown(from_env(&[
                ("ST_MAX_TTL_SECS", "soon"),
                ("ST_DEFAULT_TTL_SECS", "999999999")
            ])),
            ["environment: ST_MAX_TTL_SECS: must be a whole number"]
        );
        assert_eq!(
            shown(from_env(&[
                ("ST_TLS_CERT", "\"/tls/cert.pem\""),
                ("ST_TLS_KEY", "/tls/key.pem")
            ])),
            [format!("environment: ST_TLS_CERT: {}", reason::QUOTED)]
        );
        assert_eq!(
            shown(from_env(&[
                ("ST_LISTEN", "0.0.0.0"),
                ("ST_TRUSTED_PROXIES", "everything")
            ])),
            [
                format!("environment: ST_LISTEN: {}", reason::ADDRESS),
                format!("environment: ST_TRUSTED_PROXIES: {}", reason::PROXIES),
            ]
        );
        assert_eq!(
            shown(from_env(&[
                ("ST_REDIS_URL", "valkey:6379"),
                ("ST_REDIS_CA_FILE", "/ca.pem")
            ])),
            [format!(
                "environment: ST_REDIS_URL: {}",
                reason::REDIS_SCHEME
            )]
        );
        assert_eq!(
            shown(from_env(&[
                ("ST_MAX_SECRET_BYTES", "1"),
                ("ST_MEMORY_MAX_BYTES", "1")
            ])),
            [format!(
                "environment: ST_MAX_SECRET_BYTES: {}",
                reason::SECRET_BYTES
            )]
        );
    }

    #[test]
    fn all_errors_are_reported_together() {
        let file = "ST_LISTEN=0.0.0.0:8080\n\
                    oops\n\
                    ST_MAX_READS=7\n\
                    ST_MAX_READS=8\n\
                    ST_NOPE=1\n\
                    ST_TLS_CERT=/tls/cert.pem\n\
                    ST_DEFAULT_TTL_SECS=30\n";
        let env = [
            ("ST_ALSO_NOPE", "1"),
            ("ST_REVEALS_PER_MIN", "lots"),
            ("ST_REDIS_CA_FILE", "/ca.pem"),
        ];
        assert_eq!(
            shown(Config::load(Some(file), env)),
            [
                "line 2: expected ST_NAME=value",
                "line 4: ST_MAX_READS: set more than once in the file",
                "line 5: ST_NOPE: unknown setting",
                "environment: ST_ALSO_NOPE: unknown setting",
                "environment: ST_REVEALS_PER_MIN: must be a whole number",
                "ST_TLS_KEY: ST_TLS_CERT and ST_TLS_KEY must be set together",
                "ST_REDIS_CA_FILE: requires an ST_REDIS_URL that starts with rediss://",
                "ST_DEFAULT_TTL_SECS: must be between 60 and ST_MAX_TTL_SECS",
            ]
        );
    }

    // ----- nothing leaks -----

    #[test]
    fn errors_never_contain_a_value() {
        let mut file = String::new();
        // A wrong value for every setting, each carrying the marker.
        for key in Key::ALL {
            file.push_str(&format!("{}=\"{CANARY}-{}\"\n", key.name(), key.name()));
        }
        // Lines that are not settings at all, as a mis-paste would leave them.
        file.push_str(&format!("{CANARY}-just-a-pasted-secret\n"));
        file.push_str(&format!("{CANARY}c2VjcmV0LXBhZGRlZA==\n"));
        file.push_str(&format!("password={CANARY}\n"));
        file.push_str(&format!("redis://:{CANARY}@valkey:6379/0?x=1\n"));
        file.push_str(&format!("ST_UNKNOWN_SETTING={CANARY}\n"));
        file.push_str(&format!("ST_LISTEN={CANARY}-duplicate\n"));
        file.push_str(&format!("st_lowercase_{CANARY}=1\n"));

        let env: Vec<(String, String)> = [
            ("ST_LISTEN", "host-CANARY:1"),
            ("ST_TLS_CERT", "CANARY\\cert"),
            ("ST_HTTP_REDIRECT_LISTEN", "CANARY"),
            ("ST_PUBLIC_ORIGIN", "https://user:CANARY@example.com/"),
            ("ST_TRUSTED_PROXIES", "10.0.0.0/8,CANARY"),
            ("ST_CREATE_ALLOW_CIDRS", "CANARY/0"),
            ("ST_METRICS_LISTEN", "CANARY:9090"),
            (
                "ST_REDIS_URL",
                "redis://app:CANARY/with/slashes@valkey:6379",
            ),
            ("ST_REDIS_CA_FILE", "$CANARY"),
            ("ST_MEMORY_MAX_BYTES", "CANARY"),
            ("ST_MAX_SECRET_BYTES", "12CANARY"),
            ("ST_MAX_INFLIGHT_BYTES", "-CANARY"),
            ("ST_DEFAULT_TTL_SECS", "CANARY"),
            ("ST_MAX_TTL_SECS", "CANARY"),
            ("ST_DEFAULT_READS", "CANARY"),
            ("ST_MAX_READS", "CANARY"),
            ("ST_ALLOW_UNLIMITED_READS", "CANARY"),
            ("ST_UPLOAD_BYTES_PER_HOUR", "CANARY"),
            ("ST_REVEALS_PER_MIN", "CANARY"),
            ("ST_MAX_CONNECTIONS", "CANARY"),
            ("ST_LOG_CLIENT_IP", "CANARY"),
            ("ST_CONTACT", "'CANARY'"),
            ("ST_NOT_A_SETTING", "CANARY"),
            ("ST_lower_CANARY", "CANARY"),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();

        let errors = Config::load(Some(&file), env).unwrap_err();
        // 23 bad file values, 7 bad lines, 22 bad environment values and 2
        // bad environment names. Nothing was accepted, and nothing slipped by.
        assert_eq!(errors.len(), 23 + 7 + 22 + 2, "{errors:#?}");
        for error in &errors {
            let text = format!("{error} | {error:?}");
            assert!(!text.contains(CANARY), "{text}");
            assert!(!text.contains("c2VjcmV0"), "{text}");
        }
        // A name that is shaped like a setting is the one thing repeated.
        let shown: Vec<String> = errors.iter().map(ConfigError::to_string).collect();
        assert!(shown.contains(&"line 28: ST_UNKNOWN_SETTING: unknown setting".to_owned()));
        assert!(shown.contains(&"environment: ST_NOT_A_SETTING: unknown setting".to_owned()));
    }

    #[test]
    fn the_rendering_and_debug_output_hide_credentials() {
        let config = from_env(&FULL).unwrap();
        let rendered: Vec<String> = config.redacted().iter().map(Setting::to_string).collect();
        assert!(rendered.contains(&"ST_REDIS_URL=rediss://valkey.internal:6380 (env)".to_owned()));
        for text in rendered
            .iter()
            .chain([&format!("{config:?}"), &format!("{config:#?}")])
        {
            assert!(!text.contains(CANARY), "{text}");
            assert!(!text.contains("p%40ss"), "{text}");
            assert!(!text.contains("app:"), "{text}");
        }
        // The store still gets the real thing.
        assert!(config.redis.unwrap().url.expose().contains(CANARY));
    }

    #[test]
    fn the_startup_summary_holds_typed_values_only() {
        let config = from_env(&FULL).unwrap();
        let summary = config.startup([0xa5; 32]);
        assert_eq!(summary.assets_sha256, [0xa5; 32]);
        assert_eq!(summary.listen, "0.0.0.0:8443".parse().unwrap());
        assert!(summary.tls);
        assert_eq!(summary.redirect_listen, Some("[::]:8080".parse().unwrap()));
        assert_eq!(
            summary.metrics_listen,
            Some("127.0.0.1:9090".parse().unwrap())
        );
        assert_eq!(summary.trusted_proxies, ProxyMode::List);
        assert!(summary.per_client_limits);
        assert!(summary.create_restricted);
        assert_eq!(summary.store, Backend::Redis);
        assert!(summary.store_tls);
        assert_eq!(summary.memory_max_bytes, 536_870_912);
        assert_eq!(summary.max_secret_bytes, 1_048_576);
        assert_eq!(summary.max_inflight_bytes, 16_777_216);
        assert_eq!(summary.default_ttl_secs, 3600);
        assert_eq!(summary.max_ttl_secs, 86_400);
        assert_eq!(summary.default_reads, 2);
        assert_eq!(summary.max_reads, 10);
        assert!(!summary.allow_unlimited_reads);
        assert_eq!(summary.upload_bytes_per_hour, 8_388_608);
        assert_eq!(summary.reveals_per_min, 30);
        assert_eq!(summary.max_connections, 256);
        assert!(!summary.log_client_ip);
        assert!(summary.hsts);
        assert_eq!(
            summary.memory_ceiling_bytes,
            config.worst_case_memory_bytes()
        );
        assert!(!format!("{summary:?}").contains(CANARY));

        let default = Config::load(None, NO_ENV).unwrap().startup([0; 32]);
        assert!(!default.tls);
        assert_eq!(default.redirect_listen, None);
        assert_eq!(default.trusted_proxies, ProxyMode::Unset);
        assert!(default.per_client_limits);
        assert!(!default.create_restricted);
        assert_eq!(default.store, Backend::Memory);
        assert!(!default.store_tls);
        assert!(default.allow_unlimited_reads);
        assert!(default.log_client_ip);
        assert!(!default.hsts);

        // One setting at a time, against the defaults: the fields of the
        // record that then differ, and no other. With every setting at
        // once, as above, a flag that was taken from the setting of another
        // would not show. A record is compared here as it prints, which is
        // with every field that it has.
        let with = |settings: &[(&str, &str)]| from_env(settings).unwrap();
        let differs_in = |settings: &[(&str, &str)], expected: Startup| {
            let record = with(settings).startup([0; 32]);
            assert_eq!(format!("{record:?}"), format!("{expected:?}"));
        };
        differs_in(
            &[("ST_ALLOW_UNLIMITED_READS", "false")],
            Startup {
                allow_unlimited_reads: false,
                ..default
            },
        );
        differs_in(
            &[("ST_LOG_CLIENT_IP", "false")],
            Startup {
                log_client_ip: false,
                ..default
            },
        );
        differs_in(
            &[("ST_CREATE_ALLOW_CIDRS", "192.0.2.0/24")],
            Startup {
                create_restricted: true,
                ..default
            },
        );
        differs_in(
            &[("ST_TRUSTED_PROXIES", "none")],
            Startup {
                trusted_proxies: ProxyMode::None,
                per_client_limits: false,
                hsts: true,
                ..default
            },
        );
        differs_in(
            &[
                ("ST_TLS_CERT", "/tls/cert.pem"),
                ("ST_TLS_KEY", "/tls/key.pem"),
            ],
            Startup {
                tls: true,
                hsts: true,
                ..default
            },
        );
        // A store on a server has the memory ceiling of such a store, and
        // whether its connection is encrypted is what the URL says of it.
        for (url, store_tls) in [
            ("redis://valkey.internal:6379", false),
            ("rediss://valkey.internal:6380", true),
        ] {
            let settings = [("ST_REDIS_URL", url)];
            let on_a_server = Startup {
                store: Backend::Redis,
                store_tls,
                memory_ceiling_bytes: with(&settings).worst_case_memory_bytes(),
                ..default
            };
            differs_in(&settings, on_a_server);
        }
    }

    #[test]
    fn config_errors_are_logged_without_unknown_names() {
        use std::{
            io,
            sync::{Arc, Mutex},
        };

        #[derive(Clone, Default)]
        struct Buffer(Arc<Mutex<Vec<u8>>>);

        impl io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let errors = Config::load(
            Some("ST_MAX_READS=many\nST_TYPO_HERE=1\nnot a setting\n"),
            [("ST_TLS_CERT", "/tls/cert.pem")],
        )
        .unwrap_err();
        assert_eq!(errors.len(), 4);
        assert_eq!(errors[0].key(), Some(Key::MaxReads));
        assert_eq!(errors[0].line(), Some(1));
        assert_eq!(errors[0].reason(), "must be a whole number");
        assert_eq!((errors[1].key(), errors[1].line()), (None, Some(2)));
        assert_eq!((errors[2].key(), errors[2].line()), (None, Some(3)));
        assert_eq!(
            (errors[3].key(), errors[3].line()),
            (Some(Key::TlsKey), None)
        );

        let buffer = Buffer::default();
        let writer = buffer.clone();
        let logger = telemetry::capture(move || writer.clone(), u32::MAX);
        tracing::subscriber::with_default(logger, || errors.iter().for_each(ConfigError::log));
        let text = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 4);
        for line in &lines {
            assert_eq!(line["event"], "config_error");
        }
        assert_eq!(lines[0]["key"], "ST_MAX_READS");
        assert_eq!(lines[0]["line"], 1);
        assert_eq!(lines[0]["reason"], "must be a whole number");
        assert_eq!(lines[1].get("key"), None);
        assert_eq!(lines[1]["line"], 2);
        assert_eq!(lines[1]["reason"], "unknown setting");
        assert_eq!(lines[3]["key"], "ST_TLS_KEY");
        assert_eq!(lines[3].get("line"), None);
        // The operator sees the unknown name in `check`; the log does not.
        assert_eq!(
            errors[1].to_string(),
            "line 2: ST_TYPO_HERE: unknown setting"
        );
        assert!(!text.contains("ST_TYPO_HERE"));
    }

    // ----- file permissions -----

    #[test]
    fn a_world_readable_file_with_credentials_is_refused() {
        for mode in [0o600, 0o400, 0o640, 0o660, 0o100600, 0o750] {
            assert_eq!(check_file_mode(mode, true), Ok(()), "{mode:o}");
        }
        for mode in [0o644, 0o604, 0o664, 0o666, 0o777, 0o100644, 0o004] {
            let error = check_file_mode(mode, true).unwrap_err();
            assert_eq!(
                error.to_string(),
                "ST_REDIS_URL: holds credentials in a config file that every local user can read; make the file mode 600",
                "{mode:o}"
            );
            assert_eq!(error.key(), Some(Key::RedisUrl));
            // Without credentials the same file is fine.
            assert_eq!(check_file_mode(mode, false), Ok(()), "{mode:o}");
        }
    }

    #[test]
    fn only_credentials_in_the_file_itself_count() {
        let with_password = "ST_REDIS_URL=redis://app:pw@valkey:6379\n";
        let without_password = "ST_REDIS_URL=redis://valkey:6379\n";
        let env_with_password = [("ST_REDIS_URL", "redis://app:pw@valkey:6379")];
        let env_without_password = [("ST_REDIS_URL", "redis://other:6379")];

        assert!(from_file(with_password).unwrap().file_carries_credentials());
        assert!(
            !from_file(without_password)
                .unwrap()
                .file_carries_credentials()
        );
        assert!(
            !from_env(&env_with_password)
                .unwrap()
                .file_carries_credentials()
        );
        let config = Config::load(Some(without_password), env_with_password).unwrap();
        assert!(!config.file_carries_credentials());
        // Overriding the URL does not take the password out of the file.
        let config = Config::load(Some(with_password), env_without_password).unwrap();
        assert!(config.file_carries_credentials());
        assert_eq!(config.redis.unwrap().url.redacted(), "redis://other:6379");
    }

    // ----- the file on disk -----

    /// A file in the system's temporary directory, removed again on drop.
    struct TempFile(PathBuf);

    impl TempFile {
        fn new(name: &str, contents: &[u8], mode: u32) -> Self {
            let name = format!("secrets-transfer-test-{}-{name}", std::process::id());
            let path = std::env::temp_dir().join(name);
            std::fs::write(&path, contents).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            Self(path)
        }

        fn load(&self) -> Result<Config, Vec<ConfigError>> {
            Config::from_file(Some(&self.0), NO_ENV)
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn a_config_file_is_read_from_disk_and_overridden_by_the_environment() {
        let file = TempFile::new(
            "plain.env",
            b"# a comment\nST_MAX_READS=7\nST_REVEALS_PER_MIN=11\n",
            0o644,
        );
        let config = file.load().unwrap();
        assert_eq!(config.max_reads.get(), 7);
        assert_eq!(config.source(Key::MaxReads), Source::File);
        assert_eq!(config.reveals_per_min, 11);

        let config = Config::from_file(Some(&file.0), [("ST_REVEALS_PER_MIN", "22")]).unwrap();
        assert_eq!(config.max_reads.get(), 7);
        assert_eq!(config.reveals_per_min, 22);
        assert_eq!(config.source(Key::RevealsPerMin), Source::Env);

        // Without a file there is only the environment.
        let config = Config::from_file(None, [("ST_MAX_READS", "9")]).unwrap();
        assert_eq!(config.max_reads.get(), 9);
        assert_eq!(config.source(Key::RevealsPerMin), Source::Default);
    }

    #[test]
    fn mistakes_in_a_file_on_disk_cite_their_lines() {
        let file = TempFile::new("mistakes.env", b"ST_MAX_READS=many\nST_NOPE=1\n", 0o600);
        assert_eq!(
            shown(file.load()),
            [
                "line 1: ST_MAX_READS: must be a whole number",
                "line 2: ST_NOPE: unknown setting",
            ]
        );
    }

    #[test]
    fn a_config_file_that_cannot_be_read_as_text_is_an_error() {
        let missing = std::env::temp_dir().join(format!(
            "secrets-transfer-test-{}-no-such-file.env",
            std::process::id()
        ));
        assert_eq!(
            shown(Config::from_file(Some(&missing), NO_ENV)),
            ["the config file does not exist"]
        );
        // A directory can be opened but not read.
        assert_eq!(
            shown(Config::from_file(Some(&std::env::temp_dir()), NO_ENV)),
            ["the config file cannot be read; it must be a file that this user may read"]
        );

        let binary = TempFile::new("binary.env", b"ST_CONTACT=ops\xff\n", 0o600);
        let errors = binary.load().unwrap_err();
        assert_eq!(errors.len(), 1);
        assert_eq!(
            errors[0].to_string(),
            "the config file is not valid UTF-8 text"
        );
        // An error about the file as a whole names no setting and no line.
        assert_eq!((errors[0].key(), errors[0].line()), (None, None));
    }

    #[test]
    fn a_config_file_is_at_most_one_mebibyte() {
        let mut contents = b"ST_MAX_READS=7\n#".to_vec();
        contents.resize(1024 * 1024, b'#');
        let largest = TempFile::new("largest.env", &contents, 0o600);
        assert_eq!(largest.load().unwrap().max_reads.get(), 7);

        contents.push(b'#');
        let too_large = TempFile::new("too-large.env", &contents, 0o600);
        assert_eq!(
            shown(too_large.load()),
            ["the config file is larger than 1 MiB"]
        );
    }

    #[test]
    fn a_world_readable_file_on_disk_is_refused_only_for_its_credentials() {
        let with_password = b"ST_REDIS_URL=redis://app:CANARY@valkey:6379\n";
        for mode in [0o644, 0o604, 0o444] {
            let file = TempFile::new("exposed.env", with_password, mode);
            let errors = file.load().unwrap_err();
            assert_eq!(errors.len(), 1, "{mode:o}");
            assert_eq!(
                errors[0].to_string(),
                "ST_REDIS_URL: holds credentials in a config file that every local user can read; make the file mode 600",
                "{mode:o}"
            );
            assert!(!format!("{errors:?}").contains(CANARY));
            // The environment overriding the URL leaves the password in the file.
            let overridden =
                Config::from_file(Some(&file.0), [("ST_REDIS_URL", "redis://other:6379")]);
            assert_eq!(shown(overridden).len(), 1, "{mode:o}");
        }
        for mode in [0o600, 0o640, 0o400] {
            let file = TempFile::new("private.env", with_password, mode);
            let config = file.load().unwrap();
            assert_eq!(config.source(Key::RedisUrl), Source::File, "{mode:o}");
        }
        // Nothing in it to protect: any mode will do.
        let open = TempFile::new("open.env", b"ST_REDIS_URL=redis://valkey:6379\n", 0o644);
        assert_eq!(open.load().unwrap().backend(), Backend::Redis);
    }

    // ----- derived values -----

    #[test]
    fn deadlines_with_the_default_size_cap() {
        let config = Config::load(None, NO_ENV).unwrap();
        // 5 s + 10 MiB at 4 MiB/s.
        assert_eq!(config.store_timeout(), Duration::from_millis(7_500));
        // As long again for the turn.
        assert_eq!(config.store_wait(), Duration::from_secs(15));
        // max(15 s, 15 s + 5 s).
        assert_eq!(config.request_deadline(), Duration::from_secs(20));
        // 20 s + 30 s + the body at 64 KiB/s.
        assert_eq!(config.upload_deadline(0), Duration::from_secs(50));
        assert_eq!(config.upload_deadline(65_536), Duration::from_secs(51));
        assert_eq!(config.upload_deadline(10_485_760), Duration::from_secs(210));
        // 30 s + the body at 64 KiB/s.
        assert_eq!(config.response_budget(0), Duration::from_secs(30));
        assert_eq!(config.response_budget(1), Duration::from_millis(30_001));
        assert_eq!(config.response_budget(1_048_576), Duration::from_secs(46));
        assert_eq!(config.response_budget(10_485_760), Duration::from_secs(190));
        // The slowest exchange is the largest upload and its short answer:
        // 10 s head + 210 s + 30 s. The largest reveal needs less
        // (10 s + 20 s + 190 s), and no connection carries both.
        assert_eq!(config.connection_deadline(), Duration::from_secs(250));
        // A declared length beyond the cap cannot buy a longer deadline.
        assert_eq!(config.upload_deadline(u64::MAX), Duration::from_secs(210));
        assert_eq!(config.response_budget(u64::MAX), Duration::from_secs(190));
    }

    #[test]
    fn deadlines_scale_with_the_size_cap() {
        let largest = from_env(&[
            ("ST_MAX_SECRET_BYTES", "104857600"),
            ("ST_MAX_INFLIGHT_BYTES", "209715200"),
        ])
        .unwrap();
        assert_eq!(largest.store_timeout(), Duration::from_secs(30));
        assert_eq!(largest.store_wait(), Duration::from_secs(60));
        // The store decides: 60 s + 5 s.
        assert_eq!(largest.request_deadline(), Duration::from_secs(65));
        assert_eq!(
            largest.upload_deadline(104_857_600),
            Duration::from_secs(1_695)
        );
        assert_eq!(
            largest.response_budget(104_857_600),
            Duration::from_secs(1_630)
        );
        // 10 s head + 1695 s + 30 s.
        assert_eq!(largest.connection_deadline(), Duration::from_secs(1_735));

        let smallest = from_env(&[("ST_MAX_SECRET_BYTES", "29")]).unwrap();
        assert_eq!(smallest.store_timeout(), Duration::from_millis(5_001));
        assert_eq!(smallest.store_wait(), Duration::from_millis(10_002));
        // 10.002 s + 5 s.
        assert_eq!(smallest.request_deadline(), Duration::from_millis(15_002));
        assert_eq!(smallest.upload_deadline(29), Duration::from_millis(45_003));
        // 10 s head + 45.003 s + 30 s.
        assert_eq!(
            smallest.connection_deadline(),
            Duration::from_millis(85_003)
        );
    }

    #[test]
    fn the_connection_deadline_fits_the_slowest_exchange_and_no_more() {
        for cap in ["29", "65536", "10485760", "104857600"] {
            let config = from_env(&[
                ("ST_MAX_SECRET_BYTES", cap),
                ("ST_MAX_INFLIGHT_BYTES", "209715200"),
            ])
            .unwrap();
            let cap = config.max_secret_bytes;
            // The two exchanges that take longest: the largest upload with
            // its short answer, and a reveal of the largest blob.
            let upload =
                REQUEST_HEAD_TIMEOUT + config.upload_deadline(cap) + config.response_budget(0);
            let reveal =
                REQUEST_HEAD_TIMEOUT + config.request_deadline() + config.response_budget(cap);
            let deadline = config.connection_deadline();
            assert!(deadline >= upload && deadline >= reveal, "{cap}");
            assert_eq!(deadline, upload.max(reveal), "{cap}");
        }
    }

    #[test]
    fn the_inflight_budget_is_split_in_two() {
        let config = Config::load(None, NO_ENV).unwrap();
        assert_eq!(config.inflight_upload_bytes(), 64 * MIB);
        assert_eq!(config.inflight_reveal_bytes(), 64 * MIB);
        let odd = from_env(&[("ST_MAX_INFLIGHT_BYTES", "33554433")]).unwrap();
        assert_eq!(odd.inflight_upload_bytes(), 16_777_216);
        assert_eq!(odd.inflight_reveal_bytes(), 16_777_216);
    }

    #[test]
    fn worst_case_memory_depends_on_the_backend() {
        // What 512 connections take, which is the default number of them.
        let connections = 512 * CONNECTION_MEMORY_BYTES;
        // Memory: the chunks of the quota, each with the allocator's share
        // and an entry of the index, + uploads x2 + reveals x1. A quota of
        // 1 GiB is 530,504 chunks of 2024 bytes.
        let memory = from_env(&[
            ("ST_MEMORY_MAX_BYTES", "1073741824"),
            ("ST_MAX_INFLIGHT_BYTES", "104857600"),
        ])
        .unwrap();
        assert_eq!(
            memory.worst_case_memory_bytes(),
            530_504 * (2024 + 32 + 248) + 50 * MIB * 2 + 50 * MIB + connections
        );
        // Redis: no quota in this process, whatever the setting of the
        // other backend says. Seven times the largest blob for the one
        // connection, which is 10 MiB as it comes: once for a command on
        // its way, twice for the buffer of what is sent and four times for
        // the buffer of what is read. Then uploads x2 + reveals x1 like the
        // memory backend.
        let redis = from_env(&[
            ("ST_MEMORY_MAX_BYTES", "1073741824"),
            ("ST_MAX_INFLIGHT_BYTES", "104857600"),
            ("ST_REDIS_URL", "redis://127.0.0.1:6379"),
        ])
        .unwrap();
        assert_eq!(
            redis.worst_case_memory_bytes(),
            (1 + 2 + 4) * 10 * MIB + 50 * MIB * 2 + 50 * MIB + connections
        );
        // The connection's share follows the largest blob, and nothing else
        // of the ceiling does.
        let with_blobs_of = |largest: &str| {
            from_env(&[
                ("ST_MAX_SECRET_BYTES", largest),
                ("ST_MAX_INFLIGHT_BYTES", "209715200"),
                ("ST_REDIS_URL", "redis://127.0.0.1:6379"),
            ])
            .unwrap()
            .worst_case_memory_bytes()
        };
        let rest = 100 * MIB * 2 + 100 * MIB + connections;
        assert_eq!(with_blobs_of("1048576"), 7 * MIB + rest);
        assert_eq!(with_blobs_of("104857600"), 700 * MIB + rest);
        assert_eq!(with_blobs_of("104857600"), 1192 * MIB);
        // The defaults with a server for the store: 70 MiB for its
        // connection, 128 MiB and 64 MiB in flight, and 192 MiB for the
        // connections of the clients.
        let on_a_server = from_env(&[("ST_REDIS_URL", "redis://127.0.0.1:6379")]).unwrap();
        assert_eq!(on_a_server.worst_case_memory_bytes(), 454 * MIB);
        assert_eq!(on_a_server.worst_case_memory_bytes(), 476_053_504);
        // The defaults: 2304 bytes for each of the 132,626 chunks of a
        // quota of 256 MiB, 128 MiB and 64 MiB in flight, and 192 MiB for
        // the connections. That is a little over 675 MiB.
        let default = Config::load(None, NO_ENV).unwrap();
        assert_eq!(
            default.worst_case_memory_bytes(),
            132_626 * 2304 + 384 * MIB
        );
        assert_eq!(default.worst_case_memory_bytes(), 708_223_488);
        // The largest secrets that the settings allow, with room in flight
        // for one upload and one reveal of them: the store's term is the
        // same, and 300 MiB are in flight.
        let largest = from_env(&[
            ("ST_MAX_SECRET_BYTES", "104857600"),
            ("ST_MAX_INFLIGHT_BYTES", "209715200"),
        ])
        .unwrap();
        assert_eq!(largest.worst_case_memory_bytes(), 821_469_696);
        // Absurd numbers saturate instead of wrapping.
        let huge = from_env(&[
            ("ST_MEMORY_MAX_BYTES", "18446744073709551615"),
            ("ST_MAX_INFLIGHT_BYTES", "18446744073709551615"),
        ])
        .unwrap();
        assert_eq!(huge.worst_case_memory_bytes(), u64::MAX);
    }

    /// The memory store is counted by the chunks that its quota holds, and
    /// each chunk with more than its own size: what the allocator takes for
    /// it, and an entry of the index. What a quota has beyond its last
    /// whole chunk is not counted, because the store makes nothing of it,
    /// and the other terms do not move with the quota.
    #[test]
    fn worst_case_memory_counts_the_memory_store_by_its_chunks() {
        let ceiling = |quota: u64| {
            from_env(&[
                ("ST_MAX_SECRET_BYTES", "1024"),
                ("ST_MEMORY_MAX_BYTES", &quota.to_string()),
            ])
            .unwrap()
            .worst_case_memory_bytes()
        };
        let each = CHUNK_BYTES + MEMORY_CHUNK_ALLOCATOR_BYTES + MEMORY_INDEX_BYTES_PER_ITEM;
        assert_eq!(
            (MEMORY_CHUNK_ALLOCATOR_BYTES, MEMORY_INDEX_BYTES_PER_ITEM),
            (32, 248)
        );
        // What is in flight and what the connections take, with the defaults.
        let rest = 384 * MIB;
        assert_eq!(ceiling(CHUNK_BYTES), rest + each);
        assert_eq!(ceiling(2 * CHUNK_BYTES - 1), rest + each);
        assert_eq!(ceiling(2 * CHUNK_BYTES), rest + 2 * each);
        // A million bytes are 494 chunks and 144 bytes.
        assert_eq!(ceiling(1_000_000), rest + 494 * each);
    }

    /// Every connection that the operator allows is counted, whatever the
    /// backend: a larger `ST_MAX_CONNECTIONS` is a larger ceiling.
    #[test]
    fn worst_case_memory_grows_with_the_connections() {
        for backend in [&[][..], &[("ST_REDIS_URL", "redis://127.0.0.1:6379")]] {
            let ceiling = |connections: &str| {
                let mut settings = backend.to_vec();
                settings.push(("ST_MAX_CONNECTIONS", connections));
                from_env(&settings).unwrap().worst_case_memory_bytes()
            };
            let one = ceiling("1");
            assert_eq!(ceiling("2"), one + CONNECTION_MEMORY_BYTES);
            assert_eq!(ceiling("512"), one + 511 * CONNECTION_MEMORY_BYTES);
            assert_eq!(ceiling("65535"), one + 65_534 * CONNECTION_MEMORY_BYTES);
        }
        assert_eq!(CONNECTION_MEMORY_BYTES, 393_216);
    }

    /// The listeners for redirects and for metrics have connections of
    /// their own, 64 and 16, which `ST_MAX_CONNECTIONS` does not count. An
    /// instance that has one of them can have that many connections more,
    /// and its ceiling says so.
    #[test]
    fn worst_case_memory_counts_the_connections_of_every_listener() {
        assert_eq!((REDIRECT_CONNECTIONS, METRICS_CONNECTIONS), (64, 16));
        let redirect = [
            ("ST_HTTP_REDIRECT_LISTEN", "127.0.0.1:8081"),
            ("ST_PUBLIC_ORIGIN", "https://secrets.example.com"),
        ];
        let metrics = [("ST_METRICS_LISTEN", "127.0.0.1:9090")];
        for backend in [&[][..], &[("ST_REDIS_URL", "redis://127.0.0.1:6379")]] {
            let ceiling = |listeners: &[&[(&'static str, &'static str)]]| {
                let mut settings = backend.to_vec();
                settings.push(("ST_MAX_CONNECTIONS", "1"));
                settings.extend(listeners.iter().copied().flatten());
                from_env(&settings).unwrap().worst_case_memory_bytes()
            };
            let alone = ceiling(&[]);
            assert_eq!(ceiling(&[&redirect]), alone + 64 * CONNECTION_MEMORY_BYTES);
            assert_eq!(ceiling(&[&metrics]), alone + 16 * CONNECTION_MEMORY_BYTES);
            assert_eq!(
                ceiling(&[&redirect, &metrics]),
                alone + 80 * CONNECTION_MEMORY_BYTES
            );
        }
        // With both, the defaults come to 30 MiB more than without them.
        assert_eq!(80 * CONNECTION_MEMORY_BYTES, 30 * MIB);
        let both = [redirect[0], redirect[1], metrics[0]];
        assert_eq!(
            from_env(&both).unwrap().worst_case_memory_bytes(),
            708_223_488 + 30 * MIB
        );
        // The most connections that the settings allow, and those on top.
        let most = [("ST_MAX_CONNECTIONS", "65535"), metrics[0]];
        let config = from_env(&most).unwrap();
        assert_eq!(
            config.worst_case_memory_bytes(),
            Config::load(None, NO_ENV)
                .unwrap()
                .worst_case_memory_bytes()
                + (65_535 - 512 + 16) * CONNECTION_MEMORY_BYTES
        );
    }

    #[test]
    fn hsts_is_sent_with_built_in_tls_or_declared_proxies() {
        assert!(!Config::load(None, NO_ENV).unwrap().hsts());
        let tls = from_env(&[
            ("ST_TLS_CERT", "/tls/cert.pem"),
            ("ST_TLS_KEY", "/tls/key.pem"),
        ]);
        assert!(tls.unwrap().hsts());
        assert!(
            from_env(&[("ST_TRUSTED_PROXIES", "10.0.0.0/8")])
                .unwrap()
                .hsts()
        );
        assert!(from_env(&[("ST_TRUSTED_PROXIES", "none")]).unwrap().hsts());
        // Other settings do not turn it on.
        assert!(
            !from_env(&[("ST_METRICS_LISTEN", "127.0.0.1:9090")])
                .unwrap()
                .hsts()
        );
    }

    #[test]
    fn sender_choices_are_checked_against_the_operator_bounds() {
        let limited = |count| Reads::Limited(ReadCount::new(count).unwrap());
        let config = from_env(&[
            ("ST_MAX_READS", "5"),
            ("ST_MAX_TTL_SECS", "3600"),
            ("ST_DEFAULT_TTL_SECS", "600"),
        ])
        .unwrap();
        assert!(config.allows_reads(limited(1)));
        assert!(config.allows_reads(limited(5)));
        assert!(!config.allows_reads(limited(6)));
        assert!(config.allows_reads(Reads::Unlimited));
        assert!(config.allows_reads(Reads::Limited(config.default_reads)));
        assert!(!config.allows_ttl(0));
        assert!(!config.allows_ttl(59));
        assert!(config.allows_ttl(60));
        assert!(config.allows_ttl(3600));
        assert!(!config.allows_ttl(3601));
        assert!(config.allows_ttl(config.default_ttl_secs));

        let strict = from_env(&[("ST_ALLOW_UNLIMITED_READS", "false")]).unwrap();
        assert!(!strict.allows_reads(Reads::Unlimited));
        assert!(strict.allows_reads(limited(100)));
        assert!(!strict.allows_reads(limited(101)));
    }

    #[test]
    fn creating_is_open_to_all_or_to_the_allow_list() {
        use crate::limits::resolve_client;

        let peer: IpAddr = "10.0.0.1".parse().unwrap();
        let open = from_env(&[("ST_TRUSTED_PROXIES", "10.0.0.0/8")]).unwrap();
        let restricted = from_env(&[
            ("ST_TRUSTED_PROXIES", "10.0.0.0/8"),
            ("ST_CREATE_ALLOW_CIDRS", "192.0.2.0/24,10.0.0.0/8"),
        ])
        .unwrap();
        let inside = resolve_client(peer, ["192.0.2.7"], &open.trusted_proxies);
        let outside = resolve_client(peer, ["198.51.100.7"], &open.trusted_proxies);
        // No usable header: the address at hand is the proxy's own, which the
        // allow-list happens to contain, and that must not count.
        let unresolved = resolve_client(peer, [""], &open.trusted_proxies);

        assert!(open.may_create(&inside));
        assert!(open.may_create(&outside));
        assert!(open.may_create(&unresolved));
        assert!(restricted.may_create(&inside));
        assert!(!restricted.may_create(&outside));
        assert!(!restricted.may_create(&unresolved));
    }

    /// The setting hides an address wherever one is logged: that of a
    /// request's client, and that of a connection's peer, which an accept
    /// loop makes loggable with what the settings hand it.
    #[test]
    fn the_client_address_is_logged_only_when_configured() {
        let address: IpAddr = "203.0.113.7".parse().unwrap();
        let default = Config::load(None, NO_ENV).unwrap();
        assert_eq!(default.loggable_client(address).address(), Some(address));
        let logging = default.client_logging();
        assert_eq!(logging.loggable(address).address(), Some(address));
        let private = from_env(&[("ST_LOG_CLIENT_IP", "false")]).unwrap();
        assert_eq!(private.loggable_client(address).address(), None);
        let logging = private.client_logging();
        assert_eq!(logging.loggable(address).address(), None);
    }

    #[test]
    fn per_client_limits_are_off_only_for_proxies_none() {
        assert!(Config::load(None, NO_ENV).unwrap().per_client_limits());
        assert!(
            from_env(&[("ST_TRUSTED_PROXIES", "10.0.0.0/8")])
                .unwrap()
                .per_client_limits()
        );
        assert!(
            !from_env(&[("ST_TRUSTED_PROXIES", "none")])
                .unwrap()
                .per_client_limits()
        );
    }

    // ----- a certificate and key that do not load -----

    /// A pair that does not load is an error of the settings: it names the
    /// setting whose file is at fault, and says what is wrong in a sentence
    /// of its own.
    #[test]
    fn a_pair_that_does_not_load_is_an_error_of_the_setting_at_fault() {
        let shown: Vec<String> = TlsFailure::ALL
            .iter()
            .map(|failure| ConfigError::tls(*failure).to_string())
            .collect();
        assert_eq!(
            shown,
            [
                "ST_TLS_CERT: the file cannot be read: it is missing, it is not a regular file (a directory, a pipe or a device), or this user may not read it",
                "ST_TLS_CERT: the file is larger than 1 MiB, or its certificates come to more than 32 KiB",
                "ST_TLS_CERT: the file is damaged: it is not valid PEM",
                "ST_TLS_CERT: the file holds no certificate",
                "ST_TLS_CERT: the first certificate of the file cannot be used: it is damaged, or it is not an X.509 version 3 certificate",
                "ST_TLS_KEY: the file cannot be read: it is missing, it is not a regular file (a directory, a pipe or a device), or this user may not read it",
                "ST_TLS_KEY: the file is larger than 1 MiB",
                "ST_TLS_KEY: the file is damaged: it is not valid PEM (a key that is encrypted with a passphrase is not supported)",
                "ST_TLS_KEY: the file holds no key that is not encrypted (PKCS#8, SEC1 or PKCS#1)",
                "ST_TLS_KEY: the key cannot be used: it is of a kind that is not supported, or it is not what its PEM label says",
                "ST_TLS_KEY: the key is not the key of the first certificate of ST_TLS_CERT",
                "ST_TLS_CERT: the certificate and its key were not read in time: the file system does not answer",
                "ST_TLS_CERT: the certificate and its key could not be loaded",
            ]
        );
        // The numbers in those sentences are the bounds that the loader has.
        assert_eq!(tls::MAX_CHAIN_BYTES, 32 * 1024);

        for failure in TlsFailure::ALL {
            let error = ConfigError::tls(*failure);
            // The log line names the setting, and there is no line to cite.
            assert_eq!(error.key(), Some(tls::setting_at_fault(*failure)));
            assert_eq!(error.line(), None);
            assert_eq!(error.reason(), reason::unloadable(*failure));
        }
    }

    // ----- a store that the service does not start with -----

    /// Whatever keeps a service from starting with the store of its
    /// settings is an error of the settings: it names the setting to look
    /// at, and says what is wrong in a sentence of its own. What the checks
    /// of the server found says which check that was.
    #[test]
    fn a_store_that_is_refused_is_an_error_of_the_setting_to_look_at() {
        use crate::store::redis::Step;
        let refusals = [
            Refusal::Settings(Unusable::CaUnreadable),
            Refusal::Settings(Unusable::CaTooLarge),
            Refusal::Settings(Unusable::CaMalformed),
            Refusal::Settings(Unusable::NoCertificate),
            Refusal::Settings(Unusable::CaInvalid),
            Refusal::Settings(Unusable::Url),
            Refusal::Denied(Step::Connect),
            Refusal::Denied(Step::Limit),
            Refusal::NoLimit,
            Refusal::Evicts,
            Refusal::LimitUnknown,
            Refusal::Denied(Step::Put),
            Refusal::Denied(Step::Take),
            Refusal::Denied(Step::Delete),
        ];
        let shown: Vec<String> = refusals
            .iter()
            .map(|refusal| ConfigError::store(*refusal).to_string())
            .collect();
        assert_eq!(
            shown,
            [
                "ST_REDIS_CA_FILE: the file cannot be read: it is missing, it is not a regular file (a directory, a pipe or a device), or this user may not read it",
                "ST_REDIS_CA_FILE: the file is larger than 1 MiB",
                "ST_REDIS_CA_FILE: the file is damaged: it is not valid PEM",
                "ST_REDIS_CA_FILE: the file holds no certificate",
                "ST_REDIS_CA_FILE: a certificate of the file cannot be used as an authority: it is damaged, or it is not an X.509 certificate",
                "ST_REDIS_URL: the client library does not take this URL: the host must not be 0.0.0.0 or ::, and the user name and the password must be UTF-8 once their percent-encoding is undone",
                "ST_REDIS_URL: check at start-up (connect): the server refuses this service. Check the user name, the password and +ping. A server without a password takes none in the URL, and in protected mode nobody from another host. A database other than 0 needs a server that has it and +select, which the reference ACL lacks",
                "ST_REDIS_URL: check at start-up (INFO memory): the server's ACL refuses the command. Add +info: maxmemory and maxmemory-policy cannot be checked without it",
                "ST_REDIS_URL: check at start-up (INFO memory): the server has no maxmemory. A store without a limit can be filled until its host is out of memory: set maxmemory on the server",
                "ST_REDIS_URL: check at start-up (INFO memory): the server's maxmemory-policy is not noeviction. At its limit it would delete secrets that nobody has read yet: set maxmemory-policy noeviction on the server",
                "ST_REDIS_URL: check at start-up (INFO memory): the server's answer does not say what its maxmemory and its maxmemory_policy are, so they cannot be checked. Such a server is not supported",
                "ST_REDIS_URL: check at start-up (probe put): the server's ACL refuses to store a secret. The user needs +set on the keys ~st1:*",
                "ST_REDIS_URL: check at start-up (probe take): the server's ACL refuses to hand a secret out. The user needs +eval, and +get +pttl +setrange +del for the script, on the keys ~st1:*",
                "ST_REDIS_URL: check at start-up (probe delete): the server's ACL refuses to destroy a secret. The user needs +del on the keys ~st1:*",
            ]
        );

        for refusal in refusals {
            let error = ConfigError::store(refusal);
            // The log line names the setting, and there is no line to cite.
            assert!(matches!(
                error.key(),
                Some(Key::RedisUrl | Key::RedisCaFile)
            ));
            assert_eq!(error.line(), None);
            let reason = error.reason();
            assert_eq!(reason, reason::refused(refusal));
            // One line of plain text, and no longer than a line of the log
            // may make it: nothing here has to be escaped anywhere.
            assert!(reason.len() <= 300, "{reason}");
            assert!(reason.bytes().all(|byte| (0x20..=0x7e).contains(&byte)));
            assert!(!reason.contains(['"', '\\']), "{reason}");
            // What a check of the server found names the check, by the
            // name that the step has everywhere.
            let step = match refusal {
                Refusal::Settings(_) => None,
                Refusal::Denied(step) => Some(step),
                Refusal::NoLimit | Refusal::Evicts | Refusal::LimitUnknown => Some(Step::Limit),
            };
            let named = step.map(|step| format!("check at start-up ({}): ", step.name()));
            match named {
                Some(named) => assert!(reason.starts_with(&named), "{reason}"),
                None => assert!(!reason.contains("check at start-up"), "{reason}"),
            }
        }
        // The file of the authorities is read as the certificate files are,
        // with the same bound, and refused in the same words.
        assert_eq!(
            reason::refused(Refusal::Settings(Unusable::CaUnreadable)),
            reason::unloadable(TlsFailure::CertUnreadable)
        );
        assert_eq!(
            reason::refused(Refusal::Settings(Unusable::CaTooLarge)),
            reason::unloadable(TlsFailure::KeyTooLarge)
        );
    }
}
