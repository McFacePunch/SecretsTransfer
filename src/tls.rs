//! Built-in TLS: from the certificate and key files to what a connection is
//! served with.
//!
//! One function, [`load`], reads the two files and builds the configuration.
//! The service calls it when it starts, `secrets-transfer check` calls it,
//! and every reload calls it. There is no second way to a configuration, so
//! what `check` accepts is what the service serves.
//!
//! What a client is offered is decided here: TLS 1.3 and 1.2, HTTP/1.1 as
//! the only protocol, no client certificate, no early data. Everything else
//! is left as the TLS library has it.
//!
//! Nothing of either file leaves this module except inside a configuration.
//! The PEM parser and the TLS library describe what they could not read by
//! quoting it, and what they quote may be bytes of the key. So their errors
//! are told apart by their kind and dropped, never formatted, and a load
//! that fails is one of the fixed values of [`TlsFailure`].

use std::{
    fmt,
    fs::{self, File},
    io::Read,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    sync::Arc,
    time::Duration,
};

use aws_lc_rs::digest;
use rustls::{
    InconsistentKeys, ServerConfig,
    pki_types::{
        CertificateDer, PrivateKeyDer,
        pem::{self, PemObject as _},
    },
};
use tokio::{
    sync::{Notify, watch},
    task::JoinError,
    time::{Instant, MissedTickBehavior, interval_at},
};

use crate::{
    config::{Key, TlsFiles},
    server::TlsConfig,
    telemetry::{self, TlsFailure},
};

/// The most that is read of either file. A chain of certificates is a few
/// thousand bytes and a key is fewer. The bound is there for a setting that
/// names something else: a file that is large by mistake, or one that has
/// no end. Neither may be read into memory whole. (A path that names no
/// regular file is not read at all: see [`read`].)
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// The most that the certificates of a file may come to. They are sent in
/// every handshake, so every connection holds them for as long as its
/// client takes to read them, and what a connection can be made to hold
/// has to have a bound. This one is several times what a certificate
/// authority issues, and half of what the strictest clients take in one
/// message of a handshake, which is 64 KiB.
pub const MAX_CHAIN_BYTES: usize = 32 * 1024;

/// How often the files are loaded again without anyone asking. A renewal
/// that no SIGHUP follows is in use within this time.
const RELOAD_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// How long a reload may take before the log says that it has not ended.
/// Two small files are read in no time, so a load that takes this long is
/// one that the file system does not answer.
const LOAD_OVERDUE_AFTER: Duration = Duration::from_secs(30);

/// What some editors put at the start of a text file to say that it is
/// UTF-8: the byte order mark.
const BYTE_ORDER_MARK: &[u8] = &[0xef, 0xbb, 0xbf];

/// The one protocol that is offered. This service speaks no HTTP/2, and a
/// client that insists on it has to be refused in the handshake: once the
/// connection stands, it could only be answered in HTTP/1.1.
const HTTP_1_1: &[u8] = b"http/1.1";

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

/// A certificate and its key, as they were loaded from their files.
pub struct Loaded {
    /// What a connection is served with.
    pub config: Arc<ServerConfig>,
    fingerprint: Fingerprint,
}

/// Shows nothing. The configuration holds the certificates and the key, and
/// its own `Debug` prints the certificates.
impl fmt::Debug for Loaded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Loaded").finish_non_exhaustive()
    }
}

/// Stands for the bytes of the two files, so that a reload can tell whether
/// they have changed without the files being kept.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Fingerprint([u8; 32]);

impl Fingerprint {
    fn of(certificates: &[u8], key: &[u8]) -> Self {
        let mut hash = digest::Context::new(&digest::SHA256);
        for file in [certificates, key] {
            // Each file with its length before it. Without the lengths,
            // bytes that moved from the end of the first file to the start
            // of the second would leave the hash as it was.
            let length = u64::try_from(file.len()).unwrap_or(u64::MAX);
            hash.update(&length.to_be_bytes());
            hash.update(file);
        }
        let mut fingerprint = [0; 32];
        // A SHA-256 digest is exactly 32 bytes, so the zip covers all of it.
        for (to, from) in fingerprint.iter_mut().zip(hash.finish().as_ref()) {
            *to = *from;
        }
        Self(fingerprint)
    }
}

/// Why the bytes of a file are not to be had.
pub(crate) enum Unread {
    /// It is no regular file, or it cannot be opened or read.
    Unreadable,
    /// It holds more than [`MAX_FILE_BYTES`].
    TooLarge,
}

/// The bytes of the file at `path`, which has to be a regular file, or a
/// link to one.
///
/// What else a path can name is refused before it is opened. To open a
/// pipe is to wait for somebody to write to it, and a terminal is read for
/// as long as nobody types: the service would stand still before it has
/// said a word, and a reload would never end. A directory and a device are
/// no place for a certificate either.
///
/// Of an I/O error nothing is kept but that there was one: its text names
/// the path, and what else it says is the system's wording.
pub(crate) fn read(path: &Path) -> Result<Vec<u8>, Unread> {
    // `metadata` follows links, so a link to a file is that file.
    if !fs::metadata(path).is_ok_and(|named| named.is_file()) {
        return Err(Unread::Unreadable);
    }
    let file = File::open(path).map_err(|_| Unread::Unreadable)?;
    read_capped(file)
}

/// Everything that `source` holds, unless that is more than
/// [`MAX_FILE_BYTES`]. One byte beyond the bound is asked for, which is
/// enough to know that there is more, and the rest is never read.
fn read_capped(source: impl Read) -> Result<Vec<u8>, Unread> {
    let mut bytes = Vec::new();
    source
        .take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| Unread::Unreadable)?;
    let within_bound = u64::try_from(bytes.len()).is_ok_and(|read| read <= MAX_FILE_BYTES);
    if within_bound {
        Ok(bytes)
    } else {
        Err(Unread::TooLarge)
    }
}

/// Reads the certificate file and the key file, and builds from them what
/// the accept loop serves. Both settings may name the same file. A file may
/// hold a megabyte at the most, and its certificates may come to
/// [`MAX_CHAIN_BYTES`].
///
/// Whether the certificate has expired, or is for this host, is not looked
/// at: the service starts with the certificate it is given, and a reload
/// takes the one it finds.
///
/// This reads files, so it takes as long as the file system does. On a
/// runtime it belongs in `spawn_blocking`.
pub fn load(files: &TlsFiles) -> Result<Loaded, TlsFailure> {
    let certificates = read(&files.cert).map_err(|unread| match unread {
        Unread::Unreadable => TlsFailure::CertUnreadable,
        Unread::TooLarge => TlsFailure::CertTooLarge,
    })?;
    let key = read(&files.key).map_err(|unread| match unread {
        Unread::Unreadable => TlsFailure::KeyUnreadable,
        Unread::TooLarge => TlsFailure::KeyTooLarge,
    })?;
    Ok(Loaded {
        config: Arc::new(server_config(&certificates, &key)?),
        fingerprint: Fingerprint::of(&certificates, &key),
    })
}

/// The configuration for the certificates and the key that are in these
/// bytes of PEM.
fn server_config(certificates: &[u8], key: &[u8]) -> Result<ServerConfig, TlsFailure> {
    // A byte order mark is passed over. The PEM parser takes a section only
    // from a line that begins with its dashes, so with the mark before it
    // the first section of a file would be lost without a word: the next
    // certificate would be taken for the server's own.
    let [certificates, key] =
        [certificates, key].map(|file| file.strip_prefix(BYTE_ORDER_MARK).unwrap_or(file));
    // Every certificate, in the order of the file, which is the order they
    // are sent in: the server's own first, then each one that vouches for
    // the one before it. That is the order of certbot's `fullchain.pem`.
    // Whatever else the file holds is passed over, a key for one.
    let chain = CertificateDer::pem_slice_iter(certificates)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TlsFailure::CertMalformed)?;
    if chain.is_empty() {
        return Err(TlsFailure::NoCertificate);
    }
    let chain_bytes: usize = chain.iter().map(|certificate| certificate.len()).sum();
    if chain_bytes > MAX_CHAIN_BYTES {
        return Err(TlsFailure::CertTooLarge);
    }
    // The first key, in any of the three forms that are not encrypted:
    // PKCS#8, SEC1 or PKCS#1.
    let key = PrivateKeyDer::from_pem_slice(key).map_err(|error| match error {
        pem::Error::NoItemsFound => TlsFailure::NoKey,
        _ => TlsFailure::KeyMalformed,
    })?;

    // The provider is named here and not taken from the process. `main.rs`
    // installs the same one for the whole process, for the libraries that
    // ask for it, but nothing here depends on that having happened.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        // TLS 1.3 and 1.2.
        .with_safe_default_protocol_versions()
        // The provider that is compiled in has the cipher suites for both,
        // so this cannot fail, whatever the files hold.
        .map_err(|_| TlsFailure::Internal)?
        .with_no_client_auth()
        // Refuses a key that is not the key of the first certificate.
        .with_single_cert(chain, key)
        .map_err(|error| match error {
            rustls::Error::InconsistentKeys(InconsistentKeys::KeyMismatch) => {
                TlsFailure::KeyMismatch
            }
            // The first certificate, the only one that is parsed here.
            rustls::Error::InvalidCertificate(_) => TlsFailure::CertInvalid,
            // What is left is the key. It is read before the certificate is
            // looked at, and the library says no more of a key that it
            // cannot use than that it cannot.
            _ => TlsFailure::KeyInvalid,
        })?;
    config.alpn_protocols = vec![HTTP_1_1.to_vec()];
    // Everything else stays as the library has it. Early data in particular
    // stays off (`max_early_data_size` is 0): it can be replayed, and a
    // reveal that is replayed uses up a read.
    Ok(config)
}

/// The setting to look at when a load has failed: the one whose file is at
/// fault.
///
/// A key that is not the certificate's is reported under the key's setting.
/// `Internal` and `Stalled` are the fault of neither file and are reported
/// under the first of the two. [`load`] returns `Internal` for nothing that
/// a file can cause, and `Stalled` never: only a reload says that.
pub const fn setting_at_fault(failure: TlsFailure) -> Key {
    match failure {
        TlsFailure::CertUnreadable
        | TlsFailure::CertTooLarge
        | TlsFailure::CertMalformed
        | TlsFailure::NoCertificate
        | TlsFailure::CertInvalid
        | TlsFailure::Stalled
        | TlsFailure::Internal => Key::TlsCert,
        TlsFailure::KeyUnreadable
        | TlsFailure::KeyTooLarge
        | TlsFailure::KeyMalformed
        | TlsFailure::NoKey
        | TlsFailure::KeyInvalid
        | TlsFailure::KeyMismatch => Key::TlsKey,
    }
}

// ---------------------------------------------------------------------------
// Reloading
// ---------------------------------------------------------------------------

/// Keeps what the accept loop serves in step with the two files, so that a
/// renewed certificate needs no restart.
pub struct Reloader {
    files: TlsFiles,
    /// The fingerprint of the files that `current` was built from.
    serving: Fingerprint,
    current: watch::Sender<Arc<ServerConfig>>,
    /// Whether the last thing the log said of a reload is that it failed.
    /// The next load that succeeds then says so, whatever it finds.
    failing: bool,
}

impl Reloader {
    /// The reloader of `files`, and where the accept loop finds the
    /// configuration for each new connection. `loaded` is what the files
    /// held when the service started, and it is what is served first.
    pub fn new(files: TlsFiles, loaded: Loaded) -> (Self, TlsConfig) {
        let (current, served) = watch::channel(loaded.config);
        let reloader = Self {
            files,
            serving: loaded.fingerprint,
            current,
            failing: false,
        };
        (reloader, served)
    }

    /// Loads the files again whenever `told` is notified, which is what a
    /// SIGHUP does, and every five minutes without being told. To tell it
    /// is to call `notify_one`: that is kept for a reloader that is busy,
    /// where `notify_waiters` would be lost on it.
    ///
    /// It never returns. Whoever spawns it has to watch over it like the
    /// store's maintenance: if it ends, it has panicked.
    pub async fn run(mut self, told: Arc<Notify>) {
        let mut ticks = interval_at(Instant::now() + RELOAD_INTERVAL, RELOAD_INTERVAL);
        // A tick that was missed, because a load took longer than the
        // interval or the process stood still, is not made up for. One look
        // at the files says how they are now, and five in a row say no more.
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = ticks.tick() => {}
                // A `Notify` keeps one notification at the most for a time
                // when nobody waits. So however often the reloader is told
                // while it loads, it then loads once more, not once for
                // every time.
                () = told.notified() => {}
            }
            self.reload().await;
        }
    }

    /// One load of the files, and what follows from it.
    async fn reload(&mut self) {
        let files = self.files.clone();
        self.settle_after(move || load(&files)).await;
    }

    /// Runs `load` and acts on its outcome.
    ///
    /// The load runs on a thread of its own: a file system that is slow, or
    /// that hangs, must not hold up a worker of the runtime. While it hangs,
    /// no further load is started and what is served stays as it is. After
    /// thirty seconds the log says so, once, and the load is waited for as
    /// before: a thread cannot be given up, and a second load would only
    /// hang beside the first. A runtime that is dropped waits for the thread
    /// as well, so whoever shuts the runtime down has to set the limit for
    /// that.
    async fn settle_after<L>(&mut self, load: L)
    where
        L: FnOnce() -> Result<Loaded, TlsFailure> + Send + 'static,
    {
        // The runtime starts a thread for the load if it has none to spare,
        // and panics if the system does not give it one. That is no reason
        // for the reloader to end, and the service with it: the load has
        // failed, and the next one may find a thread. Nothing of `load` is
        // looked at after such a panic, so nothing is left half-done.
        let starting = AssertUnwindSafe(|| tokio::task::spawn_blocking(load));
        let Ok(mut loading) = catch_unwind(starting) else {
            return self.failed(TlsFailure::Internal);
        };
        let loaded = match tokio::time::timeout(LOAD_OVERDUE_AFTER, &mut loading).await {
            Ok(loaded) => loaded,
            Err(_) => {
                self.failed(TlsFailure::Stalled);
                loading.await
            }
        };
        self.settle(loaded);
    }

    /// Acts on the outcome of a load: serves what is new, and says so, or
    /// says what failed.
    fn settle(&mut self, loaded: Result<Result<Loaded, TlsFailure>, JoinError>) {
        match loaded {
            // The files are the ones that are served already. That is what
            // a reload finds every five minutes, and it is worth no line,
            // except after a reload that failed: whoever repaired the files
            // by putting them back as they were has to be able to read that
            // the failure is over, and not only that it is no longer
            // repeated.
            Ok(Ok(loaded)) if loaded.fingerprint == self.serving => {
                if std::mem::take(&mut self.failing) {
                    telemetry::tls_loaded();
                }
            }
            Ok(Ok(loaded)) => {
                self.failing = false;
                self.serving = loaded.fingerprint;
                // Every connection that is accepted from here on gets the
                // new configuration. Those that are open keep theirs.
                self.current.send_replace(loaded.config);
                telemetry::tls_loaded();
            }
            // What is served stays as it is. A renewal writes two files, one
            // after the other, and a load in between finds a new certificate
            // with the old key: that is a failure here, and the next load,
            // which finds both, makes up for it.
            Ok(Err(failure)) => self.failed(failure),
            // The runtime is shutting down and has dropped the load before
            // it ran. Nothing failed, and nothing is left to serve.
            Err(dropped) if dropped.is_cancelled() => {}
            // The load panicked.
            Err(_) => self.failed(TlsFailure::Internal),
        }
    }

    /// Says that a reload failed, and remembers that it did.
    fn failed(&mut self, failure: TlsFailure) {
        self.failing = true;
        telemetry::tls_reload_failed(failure);
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{self, Seek as _},
        os::unix::fs::DirBuilderExt as _,
        path::PathBuf,
        sync::Mutex,
    };

    use aws_lc_rs::{
        encoding::AsDer as _,
        signature::{
            ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING,
            ECDSA_P521_SHA512_ASN1_SIGNING, EcdsaKeyPair,
        },
    };
    use rcgen::{
        BasicConstraints, CertificateParams, CustomExtension, DnType, IsCa, Issuer, KeyPair,
        KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ECDSA_P521_SHA512,
        PKCS_ED25519, PKCS_RSA_SHA256, SignatureAlgorithm,
    };
    use rustls::{
        AlertDescription, ClientConfig, NamedGroup, ProtocolVersion, RootCertStore,
        SupportedProtocolVersion,
        crypto::{SupportedKxGroup, aws_lc_rs::kx_group},
        pki_types::ServerName,
        version::{TLS12, TLS13},
    };
    use serde_json::Value;
    use tokio::io::DuplexStream;
    use tokio_rustls::{TlsAcceptor, TlsConnector};
    use tracing::subscriber::DefaultGuard;

    use super::*;

    /// No step below takes a second, and on the paused clock of the
    /// reloader's tests none takes any time. This only ends the wait for
    /// something that never happens.
    const PATIENCE: Duration = Duration::from_secs(60);

    /// Stands in every file below that is damaged, or that holds what is no
    /// certificate and no key, and is looked for in everything that this
    /// module says about such a file.
    const CANARY: &str = "CANARY-Hq7mZ2xW9vK4tB6nR8cJ3yP5dL1sG0fA";

    // ----- files -----

    /// A directory of one test's own, under the system's directory for
    /// temporary files. It is removed with everything in it when the test
    /// ends, also when the test fails.
    struct Scratch(PathBuf);

    /// What stands where a file should be.
    enum Stands {
        Text(String),
        Nothing,
        Directory,
        /// A named pipe, which nobody writes to: whoever opens it waits.
        Pipe,
    }

    impl Scratch {
        fn new() -> Self {
            let mut tag = [0_u8; 8];
            aws_lc_rs::rand::fill(&mut tag).unwrap();
            let tag: String = tag.iter().map(|byte| format!("{byte:02x}")).collect();
            let path = std::env::temp_dir().join(format!("secrets-transfer-tls-{tag}"));
            // The files are keys, if only those of a test: nobody else's to
            // read. And the directory must be new, so `create` and not
            // `create_dir_all`, which would take one that is there.
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .unwrap();
            Self(path)
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }

        /// Puts `stands` where the file `name` should be, in place of
        /// whatever is there.
        fn put(&self, name: &str, stands: &Stands) -> PathBuf {
            let path = self.path(name);
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_dir(&path);
            match stands {
                Stands::Text(text) => std::fs::write(&path, text).unwrap(),
                Stands::Directory => std::fs::create_dir(&path).unwrap(),
                Stands::Pipe => {
                    let made = std::process::Command::new("mkfifo").arg(&path).status();
                    assert!(made.unwrap().success());
                }
                Stands::Nothing => {}
            }
            path
        }

        /// The two files of a pair with these contents, in place of what
        /// they held before.
        fn pair(&self, certificates: &str, key: &str) -> TlsFiles {
            TlsFiles {
                cert: self.put("cert.pem", &Stands::Text(certificates.to_owned())),
                key: self.put("key.pem", &Stands::Text(key.to_owned())),
            }
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    // ----- PEM -----

    /// Base64 with padding, as a PEM file has it.
    fn base64(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut text = String::new();
        for group in bytes.chunks(3) {
            let mut bits = 0_u32;
            for index in 0..3 {
                bits = (bits << 8) | u32::from(group.get(index).copied().unwrap_or(0));
            }
            // One byte fills two characters, two fill three, three fill four.
            for index in 0..4 {
                let six = usize::try_from((bits >> (18 - 6 * index)) & 0x3f).unwrap();
                let character = if index <= group.len() {
                    char::from(ALPHABET[six])
                } else {
                    '='
                };
                text.push(character);
            }
        }
        text
    }

    /// One section of a PEM file, with whatever lines between its first
    /// line and its last.
    fn section(label: &str, lines: &str) -> String {
        format!("-----BEGIN {label}-----\n{lines}\n-----END {label}-----\n")
    }

    /// One section of a PEM file as it should be: the bytes in base64, 64
    /// characters to a line.
    fn pem(label: &str, der: &[u8]) -> String {
        let encoded = base64(der);
        let lines: Vec<&str> = encoded
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        section(label, &lines.join("\n"))
    }

    /// The label of a private key in a PEM file. `form` is what stands
    /// before the two words: nothing for PKCS#8, `EC ` for SEC1, `RSA ` for
    /// PKCS#1, and `ENCRYPTED ` for a key that this service cannot read.
    ///
    /// The two words are put together here, because the source of this
    /// project holds them nowhere in one piece: that is what a search for a
    /// key that was committed by mistake looks for.
    fn key_label(form: &str) -> String {
        [form, "PRIVATE", " ", "KEY"].concat()
    }

    /// The key that a PKCS#8 document wraps. The document is a sequence of
    /// a version, an algorithm and an octet string, and the octet string is
    /// the key in the form of its own kind: PKCS#1 for an RSA key.
    fn unwrapped(pkcs8: &[u8]) -> Vec<u8> {
        /// The contents of the DER element that `der` begins with, and what
        /// follows the element.
        fn element(der: &[u8]) -> (&[u8], &[u8]) {
            let (length, header) = match der[1] {
                short @ ..0x80 => (usize::from(short), 2),
                long => {
                    let octets = usize::from(long & 0x7f);
                    let length = der[2..2 + octets]
                        .iter()
                        .fold(0, |length, octet| (length << 8) | usize::from(*octet));
                    (length, 2 + octets)
                }
            };
            der[header..].split_at(length)
        }
        let (document, _) = element(pkcs8);
        let (_version, rest) = element(document);
        let (_algorithm, rest) = element(rest);
        let (key, _) = element(rest);
        key.to_vec()
    }

    /// The key as a key file can hold it: in PKCS#8, which there is for
    /// every kind of key, and in the form of its own kind where it has one,
    /// which is SEC1 for an elliptic-curve key and PKCS#1 for an RSA key.
    fn key_files(key: &KeyPair) -> Vec<String> {
        let mut files = vec![key.serialize_pem()];
        let curves = [
            (&PKCS_ECDSA_P256_SHA256, &ECDSA_P256_SHA256_ASN1_SIGNING),
            (&PKCS_ECDSA_P384_SHA384, &ECDSA_P384_SHA384_ASN1_SIGNING),
            (&PKCS_ECDSA_P521_SHA512, &ECDSA_P521_SHA512_ASN1_SIGNING),
        ];
        let curve = curves
            .into_iter()
            .find(|(algorithm, _)| key.algorithm() == *algorithm);
        if let Some((_, curve)) = curve {
            let pair = EcdsaKeyPair::from_pkcs8(curve, key.serialized_der()).unwrap();
            let sec1 = pair.private_key().as_der().unwrap();
            files.push(pem(&key_label("EC "), sec1.as_ref()));
        } else if key.algorithm() == &PKCS_RSA_SHA256 {
            let pkcs1 = unwrapped(key.serialized_der());
            files.push(pem(&key_label("RSA "), &pkcs1));
        }
        files
    }

    // ----- certificates -----

    /// A key and a certificate for it.
    struct Identity {
        key: KeyPair,
        certificate: rcgen::Certificate,
    }

    impl Identity {
        /// A certificate for `localhost` that is signed with its own key. A
        /// client that trusts this certificate and no other accepts a
        /// server that presents it, and no other server.
        fn of(algorithm: &'static SignatureAlgorithm) -> Self {
            let key = KeyPair::generate_for(algorithm).unwrap();
            let params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
            let certificate = params.self_signed(&key).unwrap();
            Self { key, certificate }
        }

        fn new() -> Self {
            Self::of(&PKCS_ECDSA_P256_SHA256)
        }

        /// Another certificate for the same key, as a renewal makes one
        /// that is told to keep the key.
        fn renewed(&self) -> Self {
            let key = KeyPair::try_from(self.key.serialized_der()).unwrap();
            let mut params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
            params
                .distinguished_name
                .push(DnType::CommonName, "the same key, a second certificate");
            let certificate = params.self_signed(&key).unwrap();
            Self { key, certificate }
        }

        fn cert_pem(&self) -> String {
            self.certificate.pem()
        }

        fn key_pem(&self) -> String {
            self.key.serialize_pem()
        }

        fn der(&self) -> &CertificateDer<'static> {
            self.certificate.der()
        }
    }

    /// A certificate for `localhost` as a certificate authority issues it:
    /// signed by an intermediate, which is signed by a root.
    struct Chain {
        root: rcgen::Certificate,
        intermediate: rcgen::Certificate,
        leaf: Identity,
    }

    impl Chain {
        fn new() -> Self {
            let authority = |name: &str| {
                let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
                params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
                params.distinguished_name.push(DnType::CommonName, name);
                (params, KeyPair::generate().unwrap())
            };
            let (root_params, root_key) = authority("the root of a test");
            let (intermediate_params, intermediate_key) = authority("the intermediate of a test");
            let root = root_params.self_signed(&root_key).unwrap();
            let intermediate = intermediate_params
                .signed_by(
                    &intermediate_key,
                    &Issuer::from_params(&root_params, &root_key),
                )
                .unwrap();
            let key = KeyPair::generate().unwrap();
            let certificate = CertificateParams::new(vec!["localhost".to_owned()])
                .unwrap()
                .signed_by(
                    &key,
                    &Issuer::from_params(&intermediate_params, &intermediate_key),
                )
                .unwrap();
            Self {
                root,
                intermediate,
                leaf: Identity { key, certificate },
            }
        }
    }

    // ----- handshakes -----

    type ServerSide = tokio_rustls::server::TlsStream<DuplexStream>;
    type ClientSide = tokio_rustls::client::TlsStream<DuplexStream>;

    /// A client that trusts `anchor` and nothing else, speaks one version
    /// of TLS and offers the protocols `offered`.
    fn client(
        anchor: &CertificateDer<'static>,
        version: &'static SupportedProtocolVersion,
        offered: &[&str],
    ) -> ClientConfig {
        let mut trusted = RootCertStore::empty();
        trusted.add(anchor.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(trusted)
            .with_no_client_auth();
        config.alpn_protocols = offered
            .iter()
            .map(|protocol| protocol.as_bytes().to_vec())
            .collect();
        config
    }

    /// One connection of `client` to a server of `config`, over a pipe
    /// within this process: what either side made of the handshake.
    async fn handshake(
        config: &Arc<ServerConfig>,
        client: ClientConfig,
    ) -> (io::Result<ServerSide>, io::Result<ClientSide>) {
        let (near, far) = tokio::io::duplex(64 * 1024);
        let accepting = TlsAcceptor::from(Arc::clone(config)).accept(far);
        let name = ServerName::try_from("localhost").unwrap();
        let connecting = TlsConnector::from(Arc::new(client)).connect(name, near);
        tokio::time::timeout(PATIENCE, async { tokio::join!(accepting, connecting) })
            .await
            .expect("a handshake ends, one way or the other")
    }

    /// What the TLS library said when it gave a handshake up.
    fn refusal<T>(gave_up: io::Result<T>) -> rustls::Error {
        let error = gave_up.err().expect("the handshake is given up");
        let said = error.get_ref().and_then(|said| said.downcast_ref());
        rustls::Error::clone(said.expect("the TLS library gave it up"))
    }

    /// What a client was given by the server that it connected to.
    struct Seen {
        version: ProtocolVersion,
        protocol: Option<Vec<u8>>,
        chain: Vec<CertificateDer<'static>>,
    }

    /// Connects `client` to a server of `config`. Both have to complete
    /// the handshake.
    async fn connect(config: &Arc<ServerConfig>, client: ClientConfig) -> Seen {
        let (server, client) = handshake(config, client).await;
        let (server, client) = (server.unwrap(), client.unwrap());
        let (_, server) = server.get_ref();
        let (_, client) = client.get_ref();
        assert_eq!(server.alpn_protocol(), client.alpn_protocol());
        Seen {
            version: client.protocol_version().unwrap(),
            protocol: client.alpn_protocol().map(<[u8]>::to_vec),
            chain: client.peer_certificates().unwrap().to_vec(),
        }
    }

    /// Whether a server of `config` is the server of `identity`: a client
    /// that trusts that certificate and no other completes a handshake
    /// with it, and is presented that certificate.
    async fn is_server_of(config: &Arc<ServerConfig>, identity: &Identity) -> bool {
        let trusting = client(identity.der(), &TLS13, &["http/1.1"]);
        match handshake(config, trusting).await {
            (Ok(_), Ok(client)) => {
                let presented = client.get_ref().1.peer_certificates();
                presented == Some(std::slice::from_ref(identity.der()))
            }
            _ => false,
        }
    }

    // ----- what must not get out -----

    /// Whether `text` gives `hidden` away: as it is, as the numbers of its
    /// bytes, which is how the PEM parser prints a line that it quotes, in
    /// hex, or as the base64 that stands for it in a PEM file, wherever it
    /// stands among other bytes.
    fn shows(text: &str, hidden: &str) -> bool {
        // What is spelled in letters and digits is looked for without
        // everything else. A list of numbers is then one run of digits,
        // whatever stands between them.
        let squeezed = |text: &str| -> String {
            let kept = text.chars().filter(char::is_ascii_alphanumeric);
            kept.map(|character| character.to_ascii_lowercase())
                .collect()
        };
        let bytes = hidden.as_bytes();
        let decimal: String = bytes.iter().map(u8::to_string).collect();
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let spelled = squeezed(text);
        let spelled_out = [squeezed(hidden), decimal, hex]
            .iter()
            .any(|form| spelled.contains(form.as_str()));
        // Base64 means something only in its own letters. One text for
        // each of the three places that the bytes can have within a group
        // of three, without the characters at either end that also depend
        // on the bytes next to them.
        let encoded = (0..3).any(|before| {
            let mut shifted = vec![0_u8; before];
            shifted.extend_from_slice(bytes);
            let form = base64(&shifted);
            text.contains(&form[(8 * before).div_ceil(6)..8 * shifted.len() / 6])
        });
        spelled_out || encoded
    }

    /// What reached the log, in the bytes the production formatter wrote.
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Log {
        /// Collects every line that is logged on this thread, from any
        /// target and at any level, for as long as the guard is kept. The
        /// tests run on a runtime of one thread, so that is every line
        /// that a reloader writes.
        fn capture() -> (Self, DefaultGuard) {
            let log = Self::default();
            let writer = log.clone();
            let subscriber = telemetry::capture(move || writer.clone(), u32::MAX);
            (log, tracing::subscriber::set_default(subscriber))
        }

        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }

        /// The lines in the order they were written: each the name of its
        /// event, and its reason after that if it gives one. Every line has
        /// to be a JSON object.
        fn events(&self) -> Vec<String> {
            let line = |line: &str| {
                let line: Value = serde_json::from_str(line).unwrap();
                let event = line["event"].as_str().unwrap().to_owned();
                match line.get("reason") {
                    Some(reason) => format!("{event} {}", reason.as_str().unwrap()),
                    None => event,
                }
            };
            self.text().lines().map(line).collect()
        }
    }

    // ----- pairs that load -----

    /// Every kind of key that the TLS library signs with, in every form
    /// that a key file can have it in. Each pair is put to use: a client
    /// that trusts the certificate completes a handshake in either version
    /// of TLS, and it does so only if the server signs with the key that
    /// the certificate is for.
    #[tokio::test]
    async fn a_pair_loads_for_every_kind_of_key_in_every_form_of_key_file() {
        let scratch = Scratch::new();
        let mut loaded_pairs = Vec::new();
        for (kind, algorithm) in [
            ("P-256", &PKCS_ECDSA_P256_SHA256),
            ("P-384", &PKCS_ECDSA_P384_SHA384),
            ("P-521", &PKCS_ECDSA_P521_SHA512),
            ("Ed25519", &PKCS_ED25519),
            ("RSA", &PKCS_RSA_SHA256),
        ] {
            let identity = Identity::of(algorithm);
            for key in key_files(&identity.key) {
                // The file is in the form that it is meant to be in.
                let form = match PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap() {
                    PrivateKeyDer::Pkcs8(_) => "PKCS#8",
                    PrivateKeyDer::Sec1(_) => "SEC1",
                    PrivateKeyDer::Pkcs1(_) => "PKCS#1",
                    _ => "another",
                };
                let files = scratch.pair(&identity.cert_pem(), &key);
                let loaded =
                    load(&files).unwrap_or_else(|reason| panic!("{kind} {form}: {reason:?}"));
                for version in [&TLS13, &TLS12] {
                    let trusting = client(identity.der(), version, &["http/1.1"]);
                    let seen = connect(&loaded.config, trusting).await;
                    assert_eq!(seen.chain, [identity.der().clone()], "{kind} {form}");
                }
                loaded_pairs.push((kind, form));
            }
        }
        assert_eq!(
            loaded_pairs,
            [
                ("P-256", "PKCS#8"),
                ("P-256", "SEC1"),
                ("P-384", "PKCS#8"),
                ("P-384", "SEC1"),
                ("P-521", "PKCS#8"),
                ("P-521", "SEC1"),
                ("Ed25519", "PKCS#8"),
                ("RSA", "PKCS#8"),
                ("RSA", "PKCS#1"),
            ]
        );
    }

    /// The certificates are sent in the order of the file, the server's
    /// own first: that is what a client needs to find its way from the
    /// certificate to a root that it trusts.
    #[tokio::test]
    async fn a_chain_is_served_in_the_order_of_the_file() {
        let scratch = Scratch::new();
        let chain = Chain::new();
        let (leaf, intermediate) = (chain.leaf.cert_pem(), chain.intermediate.pem());
        let key = chain.leaf.key_pem();
        let trusting = || client(chain.root.der(), &TLS13, &["http/1.1"]);

        let full_chain = format!("{leaf}{intermediate}");
        let loaded = load(&scratch.pair(&full_chain, &key)).unwrap();
        let seen = connect(&loaded.config, trusting()).await;
        let in_file_order = [chain.leaf.der().clone(), chain.intermediate.der().clone()];
        assert_eq!(seen.chain, in_file_order);

        // The root may be in the file as well. It is sent like the others.
        let with_root = format!("{full_chain}{}", chain.root.pem());
        let loaded = load(&scratch.pair(&with_root, &key)).unwrap();
        let seen = connect(&loaded.config, trusting()).await;
        assert_eq!(seen.chain.len(), 3);
        assert_eq!(seen.chain[..2], in_file_order);
        assert_eq!(&seen.chain[2], chain.root.der());

        // Without the intermediate the server is still this server, but a
        // client finds no way from its certificate to the root.
        let loaded = load(&scratch.pair(&leaf, &key)).unwrap();
        let (_, client) = handshake(&loaded.config, trusting()).await;
        assert!(matches!(
            refusal(client),
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
        ));

        // The first certificate is the one that the key has to be for. A
        // file in another order is refused: nothing could be signed for
        // the certificate that it puts first.
        let reversed = format!("{intermediate}{leaf}");
        let refused = load(&scratch.pair(&reversed, &key)).err();
        assert_eq!(refused, Some(TlsFailure::KeyMismatch));
    }

    /// Both settings may name one file that holds the key and the
    /// certificates, in whichever order.
    #[tokio::test]
    async fn one_file_can_hold_the_key_and_the_certificates() {
        let scratch = Scratch::new();
        let chain = Chain::new();
        let certificates = format!("{}{}", chain.leaf.cert_pem(), chain.intermediate.pem());
        let key = chain.leaf.key_pem();
        for combined in [
            format!("{key}{certificates}"),
            format!("{certificates}{key}"),
        ] {
            let path = scratch.put("combined.pem", &Stands::Text(combined));
            let files = TlsFiles {
                cert: path.clone(),
                key: path,
            };
            let loaded = load(&files).unwrap();
            let trusting = client(chain.root.der(), &TLS13, &["http/1.1"]);
            let seen = connect(&loaded.config, trusting).await;
            assert_eq!(
                seen.chain,
                [chain.leaf.der().clone(), chain.intermediate.der().clone()]
            );
        }
    }

    /// A file is read for its certificates or for its key. What else it
    /// holds is passed over, and of several keys the first is the one.
    #[tokio::test]
    async fn what_else_a_file_holds_is_passed_over() {
        let scratch = Scratch::new();
        let (identity, other) = (Identity::new(), Identity::new());

        // Lines of text around the sections, as `openssl` writes them, a
        // section of a kind that is not asked for, and the line ends of
        // Windows.
        let surrounded = |section: &str| {
            let parameters = pem("DH PARAMETERS", b"not looked at");
            format!("subject=CN = localhost\n\n{parameters}{section}\nand a last line")
                .replace('\n', "\r\n")
        };
        let files = scratch.pair(
            &surrounded(&identity.cert_pem()),
            &surrounded(&identity.key_pem()),
        );
        let loaded = load(&files).unwrap();
        assert!(is_server_of(&loaded.config, &identity).await);

        // A byte order mark, which some editors put before the first line.
        // The PEM parser finds no section in a line that begins with one:
        // without the mark being passed over, the first certificate of a
        // file would be left out, and the next taken for the server's own.
        let marked = |pem: &str| format!("\u{feff}{pem}");
        let files = scratch.pair(&marked(&identity.cert_pem()), &marked(&identity.key_pem()));
        let loaded = load(&files).unwrap();
        assert!(is_server_of(&loaded.config, &identity).await);
        let chain = Chain::new();
        let full_chain = format!("{}{}", chain.leaf.cert_pem(), chain.intermediate.pem());
        let files = scratch.pair(&marked(&full_chain), &marked(&chain.leaf.key_pem()));
        let trusting = client(chain.root.der(), &TLS13, &["http/1.1"]);
        let seen = connect(&load(&files).unwrap().config, trusting).await;
        assert_eq!(
            seen.chain,
            [chain.leaf.der().clone(), chain.intermediate.der().clone()]
        );
        // The mark is passed over at the start of a file and nowhere else.
        let later = format!("{}\u{feff}{}", other.cert_pem(), identity.cert_pem());
        let loaded = load(&scratch.pair(&later, &other.key_pem())).unwrap();
        let trusting = client(other.der(), &TLS13, &["http/1.1"]);
        assert_eq!(
            connect(&loaded.config, trusting).await.chain,
            [other.der().clone()]
        );

        let ours_first = format!("{}{}", identity.key_pem(), other.key_pem());
        let loaded = load(&scratch.pair(&identity.cert_pem(), &ours_first)).unwrap();
        assert!(is_server_of(&loaded.config, &identity).await);
        let theirs_first = format!("{}{}", other.key_pem(), identity.key_pem());
        let refused = load(&scratch.pair(&identity.cert_pem(), &theirs_first)).err();
        assert_eq!(refused, Some(TlsFailure::KeyMismatch));
    }

    /// Whether a certificate has expired is not this service's to judge:
    /// it serves the certificate that it is given, and the clients judge.
    #[test]
    fn a_certificate_that_has_expired_is_loaded_like_any_other() {
        let scratch = Scratch::new();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2001, 1, 1);
        params.not_after = rcgen::date_time_ymd(2002, 1, 1);
        let expired = params.self_signed(&key).unwrap();
        let files = scratch.pair(&expired.pem(), &key.serialize_pem());
        assert!(load(&files).is_ok());
    }

    /// What a load returns can be printed for debugging, and prints
    /// nothing of the files.
    #[test]
    fn a_loaded_pair_shows_nothing_of_itself() {
        let scratch = Scratch::new();
        let identity = Identity::new();
        let loaded = load(&scratch.pair(&identity.cert_pem(), &identity.key_pem())).unwrap();
        assert_eq!(format!("{loaded:?}"), "Loaded { .. }");
    }

    // ----- what a client is offered -----

    #[tokio::test]
    async fn a_client_is_offered_tls_1_3_and_1_2_and_http_1_1_alone() {
        let scratch = Scratch::new();
        let identity = Identity::new();
        let files = scratch.pair(&identity.cert_pem(), &identity.key_pem());
        let config = load(&files).unwrap().config;
        let client = |version, offered: &[&str]| client(identity.der(), version, offered);

        for (version, number) in [
            (&TLS13, ProtocolVersion::TLSv1_3),
            (&TLS12, ProtocolVersion::TLSv1_2),
        ] {
            // A client that speaks HTTP/1.1, alone or among others, is
            // told that HTTP/1.1 it is.
            for offered in [&["http/1.1"][..], &["h2", "http/1.1"]] {
                let seen = connect(&config, client(version, offered)).await;
                assert_eq!(seen.version, number);
                assert_eq!(seen.protocol.as_deref(), Some(&b"http/1.1"[..]));
                assert_eq!(seen.chain, [identity.der().clone()]);
            }
            // One that names no protocol is served, and none is named to
            // it. Whatever it then sends is read as HTTP/1.1.
            let seen = connect(&config, client(version, &[])).await;
            assert_eq!((seen.version, seen.protocol), (number, None));
            // One that speaks only what this service does not is refused
            // in the handshake, and is told why.
            for offered in [&["h2"][..], &["h2", "h3"], &["http/1.0"], &["HTTP/1.1"]] {
                let (server, client) = handshake(&config, client(version, offered)).await;
                assert_eq!(refusal(server), rustls::Error::NoApplicationProtocol);
                assert_eq!(
                    refusal(client),
                    rustls::Error::AlertReceived(AlertDescription::NoApplicationProtocol)
                );
            }
        }

        assert_eq!(config.alpn_protocols, [b"http/1.1".to_vec()]);
        // Early data can be replayed by anyone who recorded it, and a
        // reveal that is replayed uses up a read. It stays off.
        assert_eq!(config.max_early_data_size, 0);
        assert!(!config.send_half_rtt_data);
    }

    /// The listener has the hybrid key exchange X25519MLKEM768, and among
    /// the groups that it shares with a client it takes the one that the
    /// client lists first: it has no order of its own. A client that lists
    /// the hybrid first ends with it, and one that lists X25519 first ends
    /// with X25519, although both sides have the hybrid.
    #[tokio::test]
    async fn the_key_exchange_is_the_group_that_the_client_lists_first() {
        let scratch = Scratch::new();
        let identity = Identity::new();
        let files = scratch.pair(&identity.cert_pem(), &identity.key_pem());
        let config = load(&files).unwrap().config;
        // The group that the server ends with, for a client that has these
        // groups and lists them in this order.
        let ends_with = async |listed: [&'static dyn SupportedKxGroup; 2]| {
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.kx_groups = listed.to_vec();
            let mut trusted = RootCertStore::empty();
            trusted.add(identity.der().clone()).unwrap();
            let client = ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&TLS13])
                .unwrap()
                .with_root_certificates(trusted)
                .with_no_client_auth();
            let (server, client) = handshake(&config, client).await;
            let (server, _client) = (server.unwrap(), client.unwrap());
            let (_, server) = server.get_ref();
            server.negotiated_key_exchange_group().unwrap().name()
        };

        let hybrid_first = [kx_group::X25519MLKEM768, kx_group::X25519];
        assert_eq!(ends_with(hybrid_first).await, NamedGroup::X25519MLKEM768);
        let hybrid_second = [kx_group::X25519, kx_group::X25519MLKEM768];
        assert_eq!(ends_with(hybrid_second).await, NamedGroup::X25519);
    }

    // ----- the bound on what is read -----

    #[test]
    fn reading_stops_one_byte_past_the_bound() {
        /// A source without an end, as a device is one. It counts what is
        /// taken from it, and a reader that does not stop is stopped here,
        /// long before the memory runs out.
        struct Endless {
            taken: u64,
        }

        impl Read for Endless {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                assert!(self.taken < 16 * MAX_FILE_BYTES, "the reader does not stop");
                buffer.fill(b'-');
                self.taken += u64::try_from(buffer.len()).unwrap();
                Ok(buffer.len())
            }
        }

        // A megabyte, and the one byte that says there is more.
        let mut device = Endless { taken: 0 };
        assert!(matches!(read_capped(&mut device), Err(Unread::TooLarge)));
        assert_eq!(device.taken, 1024 * 1024 + 1);
        assert_eq!(device.taken, MAX_FILE_BYTES + 1);

        // A file that is far larger than the bound: where the reading
        // stopped is where the file is left open.
        let scratch = Scratch::new();
        let path = scratch.path("large");
        let large = File::create(&path).unwrap();
        large.set_len(64 * MAX_FILE_BYTES).unwrap();
        let mut large = File::open(&path).unwrap();
        assert!(matches!(read_capped(&large), Err(Unread::TooLarge)));
        assert_eq!(large.stream_position().unwrap(), MAX_FILE_BYTES + 1);
        assert!(matches!(read(&path), Err(Unread::TooLarge)));

        // What is within the bound is read whole, to the last byte of it.
        let within = usize::try_from(MAX_FILE_BYTES).unwrap();
        for (len, fits) in [(0, true), (within, true), (within + 1, false)] {
            std::fs::write(&path, vec![b'-'; len]).unwrap();
            match read(&path) {
                Ok(bytes) => assert!(fits && bytes == vec![b'-'; len], "{len}"),
                Err(Unread::TooLarge) => assert!(!fits, "{len}"),
                Err(Unread::Unreadable) => panic!("{len} bytes cannot be read"),
            }
        }
    }

    /// The bound is on each file and counts every byte of it, also those
    /// that mean nothing: a megabyte is a megabyte.
    #[tokio::test]
    async fn a_file_of_a_megabyte_loads_and_one_more_byte_is_too_large() {
        let scratch = Scratch::new();
        let identity = Identity::new();
        let (certificate, key) = (identity.cert_pem(), identity.key_pem());
        // The file with empty lines after it, up to a megabyte and `more`.
        let filled = |pem: &str, more: usize| {
            let megabyte = usize::try_from(MAX_FILE_BYTES).unwrap();
            format!("{pem}{}", "\n".repeat(megabyte + more - pem.len()))
        };

        let files = scratch.pair(&filled(&certificate, 0), &filled(&key, 0));
        assert!(is_server_of(&load(&files).unwrap().config, &identity).await);
        let files = scratch.pair(&filled(&certificate, 1), &key);
        assert_eq!(load(&files).err(), Some(TlsFailure::CertTooLarge));
        let files = scratch.pair(&certificate, &filled(&key, 1));
        assert_eq!(load(&files).err(), Some(TlsFailure::KeyTooLarge));
    }

    /// The certificates are sent to every client, so they are held for
    /// every connection. That has a bound of its own, far below the bound
    /// on the file.
    #[tokio::test]
    async fn the_certificates_of_a_file_may_come_to_32_kib_and_no_more() {
        assert_eq!(MAX_CHAIN_BYTES, 32 * 1024);
        let scratch = Scratch::new();
        let identity = Identity::new();
        // A second certificate of a size that is chosen to the byte: an
        // extension of its own carries as much padding as that takes. Its
        // key signs in one length, so the size depends on nothing else.
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let padded_to = |len: usize| {
            let mut padding = len / 2;
            for _ in 0..8 {
                let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
                let private_arc = [1, 3, 6, 1, 4, 1, 55_555, 1];
                params.custom_extensions = vec![CustomExtension::from_oid_content(
                    &private_arc,
                    vec![0; padding],
                )];
                let certificate = params.self_signed(&key).unwrap();
                let size = certificate.der().len();
                if size == len {
                    return certificate;
                }
                padding = padding + len - size;
            }
            panic!("no certificate of {len} bytes");
        };

        for (chain_bytes, fits) in [(MAX_CHAIN_BYTES, true), (MAX_CHAIN_BYTES + 1, false)] {
            let second = padded_to(chain_bytes - identity.der().len());
            assert_eq!(identity.der().len() + second.der().len(), chain_bytes);
            let certificates = format!("{}{}", identity.cert_pem(), second.pem());
            match load(&scratch.pair(&certificates, &identity.key_pem())) {
                Ok(loaded) => {
                    assert!(fits);
                    // All of it is sent, and a client takes it.
                    let trusting = client(identity.der(), &TLS13, &["http/1.1"]);
                    let seen = connect(&loaded.config, trusting).await;
                    assert_eq!(seen.chain, [identity.der().clone(), second.der().clone()]);
                }
                Err(reason) => assert_eq!((fits, reason), (false, TlsFailure::CertTooLarge)),
            }
        }
    }

    // ----- pairs that do not load -----

    /// Every way for two files to be no pair that can be served: what it
    /// is, what stands in place of the certificate file and of the key
    /// file, and the reason that has to be given for it.
    ///
    /// Wherever a file is damaged, or holds what is no certificate and no
    /// key, the canary is part of it.
    fn pairs_that_do_not_load() -> Vec<(String, Stands, Stands, TlsFailure)> {
        use TlsFailure::{
            CertInvalid, CertMalformed, CertTooLarge, CertUnreadable, KeyInvalid, KeyMalformed,
            KeyMismatch, KeyTooLarge, KeyUnreadable, NoCertificate, NoKey,
        };
        let (ours, theirs) = (Identity::new(), Identity::new());
        let text = |text: &str| Stands::Text(text.to_owned());
        let no_such_thing = format!("{CANARY} and nothing else");
        let too_large = "\n".repeat(usize::try_from(MAX_FILE_BYTES).unwrap() + 1);
        let (key, rsa_key) = (key_label(""), key_label("RSA "));
        // A key that was encrypted in the way of old: its PEM section has
        // lines of text above the base64, which say how.
        let encrypted_of_old = section(
            &rsa_key,
            &format!(
                "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,{CANARY}\n\n{}",
                base64(no_such_thing.as_bytes())
            ),
        );

        let in_place_of_the_certificates = vec![
            ("no file", Stands::Nothing, CertUnreadable),
            ("a directory", Stands::Directory, CertUnreadable),
            ("one byte more than is read", text(&too_large), CertTooLarge),
            ("an empty file", text(""), NoCertificate),
            ("text that is no PEM", text(&no_such_thing), NoCertificate),
            (
                "a key and no certificate",
                text(&ours.key_pem()),
                NoCertificate,
            ),
            (
                "a first line of a section that is cut short",
                text(&format!("-----BEGIN CERTIFICATE {CANARY}---\n")),
                CertMalformed,
            ),
            (
                "a section that has no end",
                text(&format!("-----BEGIN {CANARY}-----\nAAAA\n")),
                CertMalformed,
            ),
            (
                "a section that is not base64",
                text(&section("CERTIFICATE", CANARY)),
                CertMalformed,
            ),
            (
                "bytes that are no certificate",
                text(&pem("CERTIFICATE", no_such_thing.as_bytes())),
                CertInvalid,
            ),
        ];
        let in_place_of_the_key = vec![
            ("no file", Stands::Nothing, KeyUnreadable),
            ("a directory", Stands::Directory, KeyUnreadable),
            ("one byte more than is read", text(&too_large), KeyTooLarge),
            ("an empty file", text(""), NoKey),
            ("text that is no PEM", text(&no_such_thing), NoKey),
            ("certificates and no key", text(&ours.cert_pem()), NoKey),
            (
                "an encrypted key",
                text(&pem(&key_label("ENCRYPTED "), no_such_thing.as_bytes())),
                NoKey,
            ),
            (
                "a key that was encrypted in the way of old",
                text(&encrypted_of_old),
                KeyMalformed,
            ),
            (
                "a first line of a section that is cut short",
                text(&format!("-----BEGIN {key} {CANARY}---\n")),
                KeyMalformed,
            ),
            (
                "a section that has no end",
                text(&format!("-----BEGIN {CANARY}-----\nAAAA\n")),
                KeyMalformed,
            ),
            (
                "a section that is not base64",
                text(&section(&key, CANARY)),
                KeyMalformed,
            ),
            (
                "bytes that are no key",
                text(&pem(&key, no_such_thing.as_bytes())),
                KeyInvalid,
            ),
            (
                "a key under the label of another kind of key",
                text(&pem(&rsa_key, ours.key.serialized_der())),
                KeyInvalid,
            ),
            (
                "the key of another certificate",
                text(&theirs.key_pem()),
                KeyMismatch,
            ),
        ];

        let mut pairs = Vec::new();
        for (what, stands, reason) in in_place_of_the_certificates {
            let what = format!("in place of the certificate file, {what}");
            pairs.push((what, stands, text(&ours.key_pem()), reason));
        }
        for (what, stands, reason) in in_place_of_the_key {
            let what = format!("in place of the key file, {what}");
            pairs.push((what, text(&ours.cert_pem()), stands, reason));
        }
        pairs
    }

    #[test]
    fn every_pair_that_does_not_load_is_refused_for_its_own_reason() {
        let pairs = pairs_that_do_not_load();
        for (what, certificates, key, reason) in &pairs {
            let scratch = Scratch::new();
            let files = TlsFiles {
                cert: scratch.put("cert.pem", certificates),
                key: scratch.put("key.pem", key),
            };
            assert_eq!(load(&files).err(), Some(*reason), "{what}");
        }

        // No reason is without a pair that brings it about, except the two
        // that no file brings about.
        let brought_about = |reason: &&TlsFailure| pairs.iter().any(|pair| pair.3 == **reason);
        let without: Vec<_> = TlsFailure::ALL
            .iter()
            .filter(|reason| !brought_about(reason))
            .collect();
        assert_eq!(without, [&TlsFailure::Stalled, &TlsFailure::Internal]);
    }

    /// The outcome of a load that is made on a thread of its own, so that
    /// a load which waits for a pipe fails its test instead of hanging it.
    fn load_without_waiting(files: &TlsFiles) -> Result<Loaded, TlsFailure> {
        let (done, outcome) = std::sync::mpsc::channel();
        let files = files.clone();
        std::thread::spawn(move || done.send(load(&files)));
        outcome
            .recv_timeout(PATIENCE)
            .expect("a load does not wait for anything")
    }

    /// A certificate and a key are in files. A path that names something
    /// else is refused, and it is refused without being opened: to open a
    /// pipe is to wait for whoever writes to it, and nobody does.
    #[test]
    fn what_is_no_regular_file_is_refused_without_being_opened() {
        use TlsFailure::{CertUnreadable, KeyUnreadable};
        let scratch = Scratch::new();
        let identity = Identity::new();
        let (certificate, key) = (identity.cert_pem(), identity.key_pem());
        let in_order = |scratch: &Scratch| scratch.pair(&certificate, &key);

        // A pipe in place of either file.
        let mut files = in_order(&scratch);
        files.cert = scratch.put("cert.pem", &Stands::Pipe);
        assert_eq!(load_without_waiting(&files).err(), Some(CertUnreadable));
        let mut files = in_order(&scratch);
        files.key = scratch.put("key.pem", &Stands::Pipe);
        assert_eq!(load_without_waiting(&files).err(), Some(KeyUnreadable));

        // A device: one that has no end, and one that has nothing.
        for device in ["/dev/zero", "/dev/null"] {
            let mut files = in_order(&scratch);
            files.cert = PathBuf::from(device);
            assert_eq!(load(&files).err(), Some(CertUnreadable), "{device}");
            let mut files = in_order(&scratch);
            files.key = PathBuf::from(device);
            assert_eq!(load(&files).err(), Some(KeyUnreadable), "{device}");
        }

        // A link is what it leads to: a file, as the links are that a
        // renewal tool keeps to the pair in use, or something else.
        let files = in_order(&scratch);
        let linked = |name: &str, to: &std::path::Path| {
            let link = scratch.path(name);
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(to, &link).unwrap();
            link
        };
        let through_links = TlsFiles {
            cert: linked("cert-link.pem", &files.cert),
            key: linked("key-link.pem", &files.key),
        };
        assert!(load(&through_links).is_ok());
        let pipe = scratch.put("pipe", &Stands::Pipe);
        let directory = scratch.put("directory", &Stands::Directory);
        let nothing = scratch.path("nothing");
        for elsewhere in [&pipe, &directory, &nothing] {
            let mut files = through_links.clone();
            files.key = linked("key-link.pem", elsewhere);
            assert_eq!(load_without_waiting(&files).err(), Some(KeyUnreadable));
        }
    }

    /// A key is told from every other key, of its own kind or of another,
    /// whichever of the two the certificate is for.
    #[test]
    fn a_key_that_is_not_the_certificates_is_refused_whatever_its_kind() {
        let scratch = Scratch::new();
        let identities = [
            &PKCS_ECDSA_P256_SHA256,
            &PKCS_ECDSA_P256_SHA256,
            &PKCS_ECDSA_P384_SHA384,
            &PKCS_ED25519,
            &PKCS_RSA_SHA256,
        ]
        .map(Identity::of);
        for (certificate_of, certificate) in identities.iter().enumerate() {
            for (key_of, key) in identities.iter().enumerate() {
                let files = scratch.pair(&certificate.cert_pem(), &key.key_pem());
                let expected = (certificate_of != key_of).then_some(TlsFailure::KeyMismatch);
                assert_eq!(load(&files).err(), expected, "{certificate_of} {key_of}");
            }
        }
    }

    /// The search that the next test rests on finds the canary in every
    /// form that it looks for, and nothing where nothing is.
    #[test]
    fn the_search_finds_what_is_hidden_in_every_form() {
        // RFC 4648, section 10.
        for (bytes, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(bytes.as_bytes()), encoded);
        }

        assert!(shows(&format!("a line with {CANARY} in it"), CANARY));
        assert!(shows(&CANARY.to_uppercase(), CANARY));
        assert!(shows(&format!("{:?}", CANARY.as_bytes()), CANARY));
        assert!(shows(&format!("{:02X?}", CANARY.as_bytes()), CANARY));
        for before in ["", "1", "12", "123", "1234"] {
            let encoded = base64(format!("{before}{CANARY} and more").as_bytes());
            assert!(shows(&encoded, CANARY), "{before}");
        }
        // As the files of the next test hold it: at the start of what a
        // section of a PEM file stands for.
        let section = pem("CERTIFICATE", format!("{CANARY} and more").as_bytes());
        assert!(shows(&section, CANARY), "{section}");
        for clean in [
            "",
            "tls_reload_failed key_malformed",
            "CANARY",
            "KeyMalformed",
        ] {
            assert!(!shows(clean, CANARY), "{clean}");
        }
    }

    /// The reason for a failed load is a word from a fixed list, and the
    /// line that reports it holds that word and nothing of either file.
    /// That is no matter of course: what the PEM parser and the TLS
    /// library say of a file that they cannot read quotes the file.
    #[tokio::test]
    async fn nothing_of_a_file_that_does_not_load_is_in_the_reason_or_in_the_log() {
        let pairs = pairs_that_do_not_load();

        // What this module must not pass on. The PEM parser reports a line
        // that it cannot read, and a section that does not end, by quoting
        // them, when it is printed for a user and when it is printed for
        // debugging.
        for quoted in [
            format!("-----BEGIN {} {CANARY}---\n", key_label("")),
            format!("-----BEGIN {CANARY}-----\nAAAA\n"),
        ] {
            let said = PrivateKeyDer::from_pem_slice(quoted.as_bytes()).unwrap_err();
            assert!(shows(&said.to_string(), CANARY), "{said}");
            assert!(shows(&format!("{said:?}"), CANARY), "{said:?}");
        }
        // And the canary is in the files: of every reason that is about
        // what a file holds there is a pair whose file holds it.
        for reason in [
            TlsFailure::NoCertificate,
            TlsFailure::CertMalformed,
            TlsFailure::CertInvalid,
            TlsFailure::NoKey,
            TlsFailure::KeyMalformed,
            TlsFailure::KeyInvalid,
        ] {
            let holds_it =
                |stands: &Stands| matches!(stands, Stands::Text(text) if shows(text, CANARY));
            let pair = pairs
                .iter()
                .find(|pair| pair.3 == reason && (holds_it(&pair.1) || holds_it(&pair.2)));
            assert!(pair.is_some(), "{reason:?}");
        }

        // Each pair in turn takes the place of a pair that loaded, and the
        // reloader finds it there.
        let (mut reloader, watched) = watched();
        let mut expected = Vec::new();
        for (what, certificates, key, reason) in &pairs {
            let files = TlsFiles {
                cert: watched.scratch.put("cert.pem", certificates),
                key: watched.scratch.put("key.pem", key),
            };
            // The reloader loads on another thread, and the log that is
            // watched here is the log of this one. So the pair is loaded
            // here as well, where a line that the loader wrote would show.
            assert_eq!(load(&files).err(), Some(*reason), "{what}");
            assert_eq!(watched.log.events(), expected, "{what}");
            reloader.reload().await;
            expected.push(format!("tls_reload_failed {}", reason.label()));
            assert_eq!(watched.log.events(), expected, "{what}");
            assert!(!shows(&format!("{reason:?}"), CANARY), "{what}");
        }
        assert!(
            !shows(&watched.log.text(), CANARY),
            "{}",
            watched.log.text()
        );
        // Through all of it the first pair stayed the one that is served.
        assert!(Arc::ptr_eq(&watched.current(), &watched.initial));
        assert!(!watched.served.has_changed().unwrap());
    }

    /// The reasons that begin with `key` and `no_key` are about the key
    /// file, and the others about the certificate file.
    #[test]
    fn every_reason_names_the_setting_to_look_at() {
        let settings: Vec<(&str, &str)> = TlsFailure::ALL
            .iter()
            .map(|reason| (reason.label(), setting_at_fault(*reason).name()))
            .collect();
        assert_eq!(
            settings,
            [
                ("cert_unreadable", "ST_TLS_CERT"),
                ("cert_too_large", "ST_TLS_CERT"),
                ("cert_malformed", "ST_TLS_CERT"),
                ("no_certificate", "ST_TLS_CERT"),
                ("cert_invalid", "ST_TLS_CERT"),
                ("key_unreadable", "ST_TLS_KEY"),
                ("key_too_large", "ST_TLS_KEY"),
                ("key_malformed", "ST_TLS_KEY"),
                ("no_key", "ST_TLS_KEY"),
                ("key_invalid", "ST_TLS_KEY"),
                ("key_mismatch", "ST_TLS_KEY"),
                ("stalled", "ST_TLS_CERT"),
                ("internal", "ST_TLS_CERT"),
            ]
        );
    }

    // ----- the fingerprint -----

    #[test]
    fn the_fingerprint_follows_every_byte_of_both_files() {
        let of = Fingerprint::of;
        let fingerprint = of(b"certificates", b"key");
        assert!(fingerprint == of(b"certificates", b"key"));
        // A change in either file.
        assert!(fingerprint != of(b"certificateS", b"key"));
        assert!(fingerprint != of(b"certificates", b"keY"));
        assert!(fingerprint != of(b"certificates\n", b"key"));
        assert!(fingerprint != of(b"certificates", b"key\n"));
        // The two files with each other's contents.
        assert!(fingerprint != of(b"key", b"certificates"));
        // The same bytes in the same order, with the line between the two
        // files drawn elsewhere.
        assert!(fingerprint != of(b"certificatesk", b"ey"));
        assert!(fingerprint != of(b"certificate", b"skey"));
        assert!(fingerprint != of(b"certificateskey", b""));
        assert!(fingerprint != of(b"", b"certificateskey"));

        // It is SHA-256 over each file with its length before it, as eight
        // bytes with the highest first.
        let mut hashed = Vec::new();
        for file in [&b"certificates"[..], b"key"] {
            hashed.extend_from_slice(&u64::try_from(file.len()).unwrap().to_be_bytes());
            hashed.extend_from_slice(file);
        }
        assert_eq!(hashed.len(), 8 + 12 + 8 + 3);
        let expected = digest::digest(&digest::SHA256, &hashed);
        assert_eq!(fingerprint.0, expected.as_ref());
    }

    #[test]
    fn a_load_carries_the_fingerprint_of_the_files_that_it_read() {
        let scratch = Scratch::new();
        let identity = Identity::new();
        let (certificate, key) = (identity.cert_pem(), identity.key_pem());
        let fingerprint = |certificate: &str, key: &str| {
            load(&scratch.pair(certificate, key)).unwrap().fingerprint
        };

        let first = fingerprint(&certificate, &key);
        assert!(first == fingerprint(&certificate, &key));
        assert!(first == Fingerprint::of(certificate.as_bytes(), key.as_bytes()));
        // The same pair, with one byte more in one file or in the other.
        assert!(first != fingerprint(&format!("{certificate}\n"), &key));
        assert!(first != fingerprint(&certificate, &format!("{key}\n")));
        assert!(first == fingerprint(&certificate, &key));
    }

    // ----- the reloader -----

    /// What a test of the reloader watches: the files, what is served,
    /// and the log.
    struct Watched {
        scratch: Scratch,
        /// The certificate and the key that the files held at the start.
        first: Identity,
        /// What was served at the start.
        initial: Arc<ServerConfig>,
        served: TlsConfig,
        log: Log,
        _logging: DefaultGuard,
    }

    /// A reloader of two files that hold a pair, as the service makes one
    /// when it starts.
    fn watched() -> (Reloader, Watched) {
        let scratch = Scratch::new();
        let first = Identity::new();
        let files = scratch.pair(&first.cert_pem(), &first.key_pem());
        let loaded = load(&files).unwrap();
        let initial = Arc::clone(&loaded.config);
        let (reloader, served) = Reloader::new(files, loaded);
        // What was loaded at the start is what is served first.
        assert!(Arc::ptr_eq(&served.borrow(), &initial));
        let (log, logging) = Log::capture();
        let watched = Watched {
            scratch,
            first,
            initial,
            served,
            log,
            _logging: logging,
        };
        (reloader, watched)
    }

    impl Watched {
        /// The files now hold the certificate of one identity and the key
        /// of another, or of the same.
        fn write(&self, certificate: &Identity, key: &Identity) {
            self.scratch.pair(&certificate.cert_pem(), &key.key_pem());
        }

        /// What a connection that is accepted now is served with.
        fn current(&self) -> Arc<ServerConfig> {
            Arc::clone(&self.served.borrow())
        }

        /// Whether nothing has happened since the start: the first
        /// configuration is served, nothing else was ever handed over, and
        /// nothing was logged.
        fn is_untouched(&self) -> bool {
            Arc::ptr_eq(&self.current(), &self.initial)
                && !self.served.has_changed().unwrap()
                && self.log.events().is_empty()
        }
    }

    /// Files that have not changed are what a reload finds every five
    /// minutes of every day. It does nothing then, and says nothing.
    #[tokio::test]
    async fn a_reload_of_files_that_have_not_changed_does_nothing_and_logs_nothing() {
        let (mut reloader, watched) = watched();
        reloader.reload().await;
        reloader.reload().await;
        // The same bytes, written again, are the same files, whatever
        // their dates say.
        watched.write(&watched.first, &watched.first);
        reloader.reload().await;
        assert!(watched.is_untouched(), "{:?}", watched.log.events());

        // They were reloads all the same: the next one finds a new pair
        // and serves it.
        let renewed = Identity::new();
        watched.write(&renewed, &renewed);
        reloader.reload().await;
        assert_eq!(watched.log.events(), ["tls_loaded"]);
        assert!(is_server_of(&watched.current(), &renewed).await);
    }

    #[tokio::test]
    async fn a_new_pair_is_served_from_the_next_connection_on() {
        let (mut reloader, mut watched) = watched();
        let renewed = Identity::new();
        watched.write(&renewed, &renewed);
        reloader.reload().await;
        assert_eq!(watched.log.events(), ["tls_loaded"]);
        assert!(watched.served.has_changed().unwrap());
        let second = watched.current();
        assert!(is_server_of(&second, &renewed).await);
        assert!(!is_server_of(&second, &watched.first).await);
        // A connection that was accepted before has the configuration that
        // it was accepted with, which is as it was.
        assert!(is_server_of(&watched.initial, &watched.first).await);

        // The new pair is now the one that is served: to find it again is
        // to find nothing new.
        watched.served.mark_unchanged();
        reloader.reload().await;
        assert_eq!(watched.log.events(), ["tls_loaded"]);
        assert!(Arc::ptr_eq(&watched.current(), &second));
        assert!(!watched.served.has_changed().unwrap());

        // A renewal that keeps the key changes one file, and so does a key
        // that is written again in another form. Each is a new pair.
        let same_key = renewed.renewed();
        watched.write(&same_key, &renewed);
        reloader.reload().await;
        assert_eq!(watched.log.events(), ["tls_loaded"; 2]);
        let third = watched.current();
        assert!(is_server_of(&third, &same_key).await);

        let in_another_form = key_files(&renewed.key).pop().unwrap();
        assert_ne!(in_another_form, renewed.key_pem());
        watched.scratch.pair(&same_key.cert_pem(), &in_another_form);
        reloader.reload().await;
        assert_eq!(watched.log.events(), ["tls_loaded"; 3]);
        assert!(!Arc::ptr_eq(&watched.current(), &third));
        assert!(is_server_of(&watched.current(), &same_key).await);
    }

    #[tokio::test]
    async fn a_pair_that_does_not_load_leaves_the_old_one_in_use_until_it_is_repaired() {
        let (mut reloader, mut watched) = watched();
        let renewed = Identity::new();

        // A key file that is still being written: the first half of it.
        let key = renewed.key_pem();
        watched
            .scratch
            .pair(&renewed.cert_pem(), &key[..key.len() / 2]);
        reloader.reload().await;
        assert_eq!(watched.log.events(), ["tls_reload_failed key_malformed"]);
        assert!(Arc::ptr_eq(&watched.current(), &watched.initial));
        assert!(!watched.served.has_changed().unwrap());
        assert!(is_server_of(&watched.current(), &watched.first).await);

        // As long as the files are as they are, every reload says so.
        reloader.reload().await;
        assert_eq!(watched.log.events(), ["tls_reload_failed key_malformed"; 2]);
        assert!(Arc::ptr_eq(&watched.current(), &watched.initial));

        // Repaired, the new pair is served.
        watched.write(&renewed, &renewed);
        reloader.reload().await;
        assert_eq!(watched.log.events()[2..], ["tls_loaded"]);
        assert!(is_server_of(&watched.current(), &renewed).await);
        let second = watched.current();

        // Files that are gone, and then are back as they were: what is
        // served never changed, and nothing new is handed to the accept
        // loop. But the log's last word was a failure, so the load that
        // finds them again says that they load, once.
        watched.served.mark_unchanged();
        std::fs::remove_file(watched.scratch.path("cert.pem")).unwrap();
        reloader.reload().await;
        assert_eq!(
            watched.log.events()[3..],
            ["tls_reload_failed cert_unreadable"]
        );
        watched.write(&renewed, &renewed);
        reloader.reload().await;
        assert_eq!(watched.log.events()[4..], ["tls_loaded"]);
        assert!(Arc::ptr_eq(&watched.current(), &second));
        assert!(!watched.served.has_changed().unwrap());
        // Once: the reloads that follow find nothing new and say nothing.
        reloader.reload().await;
        reloader.reload().await;
        assert_eq!(watched.log.events().len(), 5);

        // The same after two failures in a row, and after a failure that
        // a new pair made up for there is nothing left to say.
        std::fs::remove_file(watched.scratch.path("key.pem")).unwrap();
        reloader.reload().await;
        reloader.reload().await;
        assert_eq!(
            watched.log.events()[5..],
            ["tls_reload_failed key_unreadable"; 2]
        );
        let third = Identity::new();
        watched.write(&third, &third);
        reloader.reload().await;
        reloader.reload().await;
        assert_eq!(watched.log.events()[7..], ["tls_loaded"]);
        assert!(is_server_of(&watched.current(), &third).await);
    }

    /// A renewal writes the certificate and the key one after the other.
    /// A reload between the two finds a pair that does not fit.
    #[tokio::test]
    async fn a_renewal_that_is_caught_half_way_is_made_up_for_by_the_next_reload() {
        let (mut reloader, watched) = watched();

        // The new certificate is there, and the key is still the old one.
        let renewed = Identity::new();
        watched.write(&renewed, &watched.first);
        reloader.reload().await;
        assert_eq!(watched.log.events(), ["tls_reload_failed key_mismatch"]);
        assert!(Arc::ptr_eq(&watched.current(), &watched.initial));
        assert!(is_server_of(&watched.current(), &watched.first).await);
        // The key has followed.
        watched.write(&renewed, &renewed);
        reloader.reload().await;
        assert_eq!(watched.log.events()[1..], ["tls_loaded"]);
        assert!(is_server_of(&watched.current(), &renewed).await);

        // The other way round: the new key first, then its certificate.
        let again = Identity::new();
        watched.write(&renewed, &again);
        reloader.reload().await;
        assert_eq!(
            watched.log.events()[2..],
            ["tls_reload_failed key_mismatch"]
        );
        assert!(is_server_of(&watched.current(), &renewed).await);
        watched.write(&again, &again);
        reloader.reload().await;
        assert_eq!(watched.log.events()[3..], ["tls_loaded"]);
        assert!(is_server_of(&watched.current(), &again).await);
    }

    #[tokio::test]
    async fn a_load_that_panics_is_a_failed_reload_and_not_the_end_of_the_reloader() {
        let (mut reloader, watched) = watched();
        // The panic is started without the hook that prints one, so a test
        // that passes prints nothing.
        let load_that_panics =
            || -> Result<Loaded, TlsFailure> { std::panic::resume_unwind(Box::new(())) };
        reloader.settle_after(load_that_panics).await;
        assert_eq!(watched.log.events(), ["tls_reload_failed internal"]);
        assert!(Arc::ptr_eq(&watched.current(), &watched.initial));
        assert!(!watched.served.has_changed().unwrap());

        // The next load is a load like any other.
        let renewed = Identity::new();
        watched.write(&renewed, &renewed);
        reloader.reload().await;
        assert_eq!(watched.log.events()[1..], ["tls_loaded"]);
        assert!(is_server_of(&watched.current(), &renewed).await);
    }

    /// A load runs on a thread of its own, and a runtime that has none to
    /// spare asks the system for one. When the system gives it none, the
    /// runtime panics. To the reloader that is a load that failed: it says
    /// so, serves what it has, and is there for the next load. A reloader
    /// that ended instead would take the whole service with it.
    #[test]
    fn a_load_that_no_thread_can_be_started_for_is_a_failed_reload() {
        // A runtime whose threads are to have a stack of an exbibyte: no
        // system has the room for one, so every load here finds no thread.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .thread_stack_size(1 << 60)
            .build()
            .unwrap();
        runtime.block_on(async {
            let (mut reloader, watched) = watched();
            let renewed = Identity::new();
            watched.write(&renewed, &renewed);
            for loads in 1..=3 {
                reloader.reload().await;
                assert_eq!(
                    watched.log.events(),
                    vec!["tls_reload_failed internal"; loads]
                );
            }
            assert!(Arc::ptr_eq(&watched.current(), &watched.initial));
            assert!(!watched.served.has_changed().unwrap());
        });
    }

    /// A load that does not end, as on a file system that does not answer,
    /// cannot be given up: its thread is where it is. After thirty seconds
    /// the log says that the reload has not ended, once. What is served
    /// stays as it is, and the load is still waited for: when it ends after
    /// all, what it found is served.
    ///
    /// The clock of this test stands still while a load is under way, and
    /// moves only where the test moves it.
    #[tokio::test(start_paused = true)]
    async fn a_load_that_does_not_end_is_reported_once_and_is_still_waited_for() {
        // The thirty seconds that the reason `stalled` is described with.
        assert_eq!(LOAD_OVERDUE_AFTER, Duration::from_secs(30));
        let (mut reloader, mut watched) = watched();
        let renewed = Identity::new();
        watched.write(&renewed, &renewed);
        let files = reloader.files.clone();
        // A load that waits until the test lets it go on.
        let (go_on, may_go_on) = std::sync::mpsc::channel::<()>();
        let held_up = move || {
            let _ = may_go_on.recv();
            load(&files)
        };
        let reloading = tokio::spawn(async move { reloader.settle_after(held_up).await });
        // The reloader has started the load, and waits for it.
        tokio::task::yield_now().await;
        assert!(!reloading.is_finished());

        // A second short of the thirty: nothing is said yet.
        tokio::time::advance(LOAD_OVERDUE_AFTER - Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(watched.is_untouched(), "{:?}", watched.log.events());
        // A second beyond them: it is said, and nothing else has changed.
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        let said = ["tls_reload_failed stalled"];
        assert_eq!(watched.log.events(), said);
        assert!(Arc::ptr_eq(&watched.current(), &watched.initial));
        assert!(!watched.served.has_changed().unwrap());
        // It is said once, however long the load goes on.
        tokio::time::advance(100 * LOAD_OVERDUE_AFTER).await;
        tokio::task::yield_now().await;
        assert_eq!(watched.log.events(), said);
        assert!(!reloading.is_finished());

        // The load ends after all, and what it found is served.
        go_on.send(()).unwrap();
        tokio::time::timeout(PATIENCE, watched.served.changed())
            .await
            .expect("the load is still waited for")
            .unwrap();
        tokio::time::timeout(PATIENCE, reloading)
            .await
            .expect("the reload ends with its load")
            .unwrap();
        assert_eq!(
            watched.log.events(),
            ["tls_reload_failed stalled", "tls_loaded"]
        );
        assert!(is_server_of(&watched.current(), &renewed).await);
    }

    /// A runtime that shuts down drops a load that has not begun. That is
    /// no failure of a reload, and the log of a shutdown does not say so.
    #[tokio::test]
    async fn a_load_that_the_runtime_dropped_is_no_failure() {
        let (mut reloader, watched) = watched();
        let never_run = tokio::spawn(std::future::pending::<Result<Loaded, TlsFailure>>());
        never_run.abort();
        let dropped = never_run.await;
        assert!(dropped.as_ref().is_err_and(JoinError::is_cancelled));
        reloader.settle(dropped);
        assert!(watched.is_untouched(), "{:?}", watched.log.events());
    }

    /// Lets everything in this runtime run until nothing has anything left
    /// to do. The clock of the tests that call this is paused. It moves on
    /// only when every task waits and no load is under way on its thread,
    /// so the millisecond that this waits for is over exactly then.
    async fn settled() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_reloader_that_is_told_loads_at_once() {
        let (reloader, mut watched) = watched();
        let told = Arc::new(Notify::new());
        let started = Instant::now();
        let _running = tokio::spawn(reloader.run(Arc::clone(&told)));

        // Told while the files are as they were: nothing comes of it.
        told.notify_one();
        settled().await;
        assert!(watched.is_untouched(), "{:?}", watched.log.events());

        let renewed = Identity::new();
        watched.write(&renewed, &renewed);
        told.notify_one();
        tokio::time::timeout(PATIENCE, watched.served.changed())
            .await
            .expect("a reloader that is told to load does so")
            .unwrap();
        assert_eq!(watched.log.events(), ["tls_loaded"]);
        assert!(is_server_of(&watched.current(), &renewed).await);
        // All of that in the one millisecond of `settled`: nothing waited
        // for the five minutes to be over.
        assert_eq!(started.elapsed(), Duration::from_millis(1));
    }

    #[tokio::test(start_paused = true)]
    async fn every_five_minutes_the_reloader_loads_without_being_told() {
        let (reloader, mut watched) = watched();
        let started = Instant::now();
        let _running = tokio::spawn(reloader.run(Arc::new(Notify::new())));
        for round in 1..=3 {
            let renewed = Identity::new();
            watched.write(&renewed, &renewed);
            // Nobody tells it. On this clock the five minutes are over as
            // soon as nothing else is left to do.
            tokio::time::timeout(RELOAD_INTERVAL + PATIENCE, watched.served.changed())
                .await
                .expect("the reloader loads when its time has come")
                .unwrap();
            assert_eq!(started.elapsed(), round * Duration::from_secs(5 * 60));
            assert!(is_server_of(&watched.current(), &renewed).await);
        }
        assert_eq!(watched.log.events(), ["tls_loaded"; 3]);
    }

    /// A pair that does not load leaves one line in the log for every
    /// load, so the lines are the count of the loads.
    #[tokio::test(start_paused = true)]
    async fn however_often_the_reloader_is_told_the_loads_do_not_pile_up() {
        let (reloader, watched) = watched();
        let told = Arc::new(Notify::new());
        let _running = tokio::spawn(reloader.run(Arc::clone(&told)));
        // The reloader waits to be told.
        settled().await;
        watched.write(&Identity::new(), &watched.first);

        for _ in 0..5 {
            told.notify_one();
        }
        settled().await;
        // Two loads for the five times: one for the first, which it waited
        // for, and one for all that came before it was done with that.
        assert_eq!(watched.log.events(), ["tls_reload_failed key_mismatch"; 2]);
        assert!(Arc::ptr_eq(&watched.current(), &watched.initial));
        // And nothing is left over: nothing more happens until it is told
        // again, and then one load does.
        settled().await;
        assert_eq!(watched.log.events().len(), 2);
        told.notify_one();
        settled().await;
        assert_eq!(watched.log.events().len(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_tick_that_was_missed_is_not_made_up_for() {
        let (reloader, watched) = watched();
        let started = Instant::now();
        let _running = tokio::spawn(reloader.run(Arc::new(Notify::new())));
        // The reloader has begun to wait for its five minutes.
        settled().await;
        watched.write(&Identity::new(), &watched.first);

        // Twenty-one minutes go by at once, as they do for a process that
        // was stopped and is continued. Four ticks are due, and one load is
        // all there is to do.
        tokio::time::advance(4 * RELOAD_INTERVAL + Duration::from_secs(60)).await;
        settled().await;
        assert_eq!(watched.log.events(), ["tls_reload_failed key_mismatch"]);

        // The fifth tick is due when it always was: no sooner, to make up
        // for the others, and no later for the one that came late.
        let fifth = started + 5 * RELOAD_INTERVAL;
        tokio::time::sleep_until(fifth - Duration::from_millis(1)).await;
        assert_eq!(watched.log.events().len(), 1);
        tokio::time::sleep_until(fifth + Duration::from_millis(1)).await;
        assert_eq!(watched.log.events().len(), 2);
    }
}
