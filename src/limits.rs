//! Abuse controls: who the client is, and how much one client may do.
//!
//! Everything here is in-process and bounded. Per-client state is keyed by
//! [`ClientKey`]. When a trusted proxy sends no `X-Forwarded-For` at all, the
//! per-client limits are bypassed explicitly (see [`Client::Unknown`]) and
//! only the global caps apply. When it sends one that names no client, the
//! limits fail closed: they apply to an address of the proxies' own list,
//! the last one that could be read (see [`resolve_client`]).

use std::{
    collections::{HashMap, hash_map::Entry},
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
};

use crate::telemetry::{self, Flow, Metrics};

/// The most connections that one client may hold open on one listener,
/// however many places the listener has.
const MOST_CONNECTIONS_PER_CLIENT: u32 = 64;

/// The fewest that one client may hold on a listener that has as many
/// places: more than the six connections at a time over which a browser
/// loads a page.
const FEWEST_CONNECTIONS_PER_CLIENT: u32 = 8;

/// How many of the `places` of a listener one client may hold at a time: an
/// eighth of them, at least 8 and at most 64, and never more than the
/// listener has.
///
/// The cap is a share and not a number of its own, because a number says
/// nothing where the listener has no more places than that: with 64 for
/// each client whatever the listener has, one address holds every place of
/// a listener of 64 with connections that send nothing, and nobody is ever
/// turned away. With an eighth it takes at least eight addresses to fill a
/// listener. The listener of the application has 512 places unless the
/// settings say otherwise, which makes this 64.
///
/// The share is never less than 8, because a browser loads a page over
/// several connections at a time, six at the most, and what it opens beyond
/// its client's share is turned away. With the two that are an eighth of 16
/// places a browser loses files of the pages that it loads, and with the
/// one of 8 places hardly a page loads at all. The small listener pays for
/// that. With fewer than 64 places, 8 are more than an eighth of them, and
/// with 56 or fewer it takes fewer than eight addresses to fill the
/// listener: two with 16 places, and one with 8 or fewer. That is the price
/// of pages that load.
///
/// Where the share is every place of a listener, nobody is turned away at
/// this cap. A connection is counted for its client only when the listener
/// has a place for it, so no client can have more than there are places:
/// connections then wait for a place, as they do at the listener's own
/// limit.
pub fn connections_per_client(places: usize) -> u32 {
    let places = u32::try_from(places).unwrap_or(u32::MAX);
    (places / 8)
        .clamp(FEWEST_CONNECTIONS_PER_CLIENT, MOST_CONNECTIONS_PER_CLIENT)
        .min(places)
}

/// Blob transfers (uploads plus reveals) one client may have in progress.
pub const TRANSFERS_PER_CLIENT: u32 = 4;

/// The least an upload costs against `ST_UPLOAD_BYTES_PER_HOUR`, so a stream
/// of tiny creates cannot ride under a byte limit.
pub const MIN_UPLOAD_CHARGE: u64 = 64 * 1024;

/// Buckets kept per rate limit. Beyond this, clients share one bucket.
pub const MAX_TRACKED_CLIENTS: usize = 100_000;

/// A full table is searched for idle buckets at most this often, so a flood
/// of new addresses cannot make every request pay for a scan.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// The guarded values are plain counters and timestamps that are valid after
/// any interrupted update, so a panic elsewhere must not disable a limiter.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// CIDR
// ---------------------------------------------------------------------------

/// An IPv4 or IPv6 network. A `/0` cannot be represented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr(Network);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Network {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CidrError {
    /// Not `address/length` or a bare address.
    Syntax,
    /// A `/0` matches every address. As a trusted proxy it would let anyone
    /// forge their address; as an allow-list it is the same as none.
    MatchesEverything,
    /// Bits are set beyond the prefix (`10.0.0.1/8`): more likely a typo than
    /// an intention.
    HostBits,
    /// An IPv4-mapped IPv6 network could never match, because addresses are
    /// compared in canonical form, where IPv4-mapped means IPv4.
    Ipv4Mapped,
}

impl Cidr {
    /// Parses `10.0.0.0/8`, `2001:db8::/32`, or a bare address (one host).
    pub fn parse(text: &str) -> Result<Self, CidrError> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address.parse().map_err(|_| CidrError::Syntax)?;
        let prefix = match prefix {
            // `u32::from_str` alone would also accept a leading `+`.
            Some(digits) if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) => {
                Some(digits.parse::<u32>().map_err(|_| CidrError::Syntax)?)
            }
            Some(_) => return Err(CidrError::Syntax),
            None => None,
        };
        let host_bits = |width: u32| match prefix.unwrap_or(width) {
            0 => Err(CidrError::MatchesEverything),
            prefix if prefix > width => Err(CidrError::Syntax),
            prefix => Ok(width - prefix),
        };
        let network = match address {
            IpAddr::V4(address) => Network::V4 {
                network: u32::from(address),
                mask: u32::MAX << host_bits(32)?,
            },
            IpAddr::V6(address) if address.to_ipv4_mapped().is_some() => {
                return Err(CidrError::Ipv4Mapped);
            }
            IpAddr::V6(address) => Network::V6 {
                network: u128::from(address),
                mask: u128::MAX << host_bits(128)?,
            },
        };
        let stray_bits = match network {
            Network::V4 { network, mask } => network & !mask != 0,
            Network::V6 { network, mask } => network & !mask != 0,
        };
        if stray_bits {
            return Err(CidrError::HostBits);
        }
        Ok(Self(network))
    }

    /// Whether `address`, in canonical form, is inside this network. IPv4
    /// addresses match only IPv4 networks and IPv6 only IPv6.
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.0, address.to_canonical()) {
            (Network::V4 { network, mask }, IpAddr::V4(address)) => {
                u32::from(address) & mask == network
            }
            (Network::V6 { network, mask }, IpAddr::V6(address)) => {
                u128::from(address) & mask == network
            }
            _ => false,
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Network::V4 { network, mask } => {
                write!(f, "{}/{}", Ipv4Addr::from(network), mask.count_ones())
            }
            Network::V6 { network, mask } => {
                write!(f, "{}/{}", Ipv6Addr::from(network), mask.count_ones())
            }
        }
    }
}

fn any_contains(networks: &[Cidr], address: IpAddr) -> bool {
    networks.iter().any(|network| network.contains(address))
}

// ---------------------------------------------------------------------------
// Client identity
// ---------------------------------------------------------------------------

/// `ST_TRUSTED_PROXIES`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustedProxies {
    /// Clients connect directly: the peer is the client.
    Unset,
    /// A layer-4 balancer that adds no header sits in front: the peer is the
    /// balancer and the client cannot be known.
    None,
    /// Peers in these networks are proxies whose `X-Forwarded-For` is believed.
    List(Vec<Cidr>),
}

/// What per-client state is keyed by: the IPv4 address, or the IPv6 /64 (one
/// customer network, which a single host can roam across at will).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClientKey(Key);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Key {
    V4(Ipv4Addr),
    V6Network([u16; 4]),
}

impl ClientKey {
    pub fn of(address: IpAddr) -> Self {
        Self(match address.to_canonical() {
            IpAddr::V4(address) => Key::V4(address),
            IpAddr::V6(address) => {
                let [a, b, c, d, ..] = address.segments();
                Key::V6Network([a, b, c, d])
            }
        })
    }
}

/// Whom the per-client limits apply to. Every limiter takes this, so "no
/// identity" is a decision that is visible at each call, not a forgotten
/// `None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Client {
    /// Limited under this key.
    Known(ClientKey),
    /// No trustworthy client address: per-client limits are bypassed and only
    /// the global caps apply.
    Unknown,
}

/// The outcome of client address resolution for one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// The best-known address, canonical. It is taken for the client's only
    /// when `client` is `Known` and `unresolved` is false; otherwise it is
    /// the balancer's, or an address inside the list of trusted proxies.
    pub address: IpAddr,
    /// Whom the per-client limits apply to.
    pub client: Client,
    /// A trusted proxy named no client: it sent no `X-Forwarded-For`, or one
    /// that cannot be read, or one that names only trusted proxies. That is
    /// a proxy misconfiguration and worth a warning
    /// (`client_ip_unresolved`).
    pub unresolved: bool,
}

impl Resolved {
    fn known(address: IpAddr) -> Self {
        Self {
            address,
            client: Client::Known(ClientKey::of(address)),
            unresolved: false,
        }
    }

    /// A request whose header names no client, behind a trusted proxy. The
    /// limits apply to `address`, which lies inside the list of trusted
    /// proxies, and so to everyone whose requests arrive this way together.
    fn held_to(address: IpAddr) -> Self {
        Self {
            unresolved: true,
            ..Self::known(address)
        }
    }

    /// Whether an allow-list admits this client. A client that could not be
    /// identified is never admitted: the address at hand lies inside the
    /// list of trusted proxies, where nobody vouches for it, even where the
    /// limits are keyed by it.
    pub fn admitted_by(&self, allowed: &[Cidr]) -> bool {
        !self.unresolved
            && matches!(self.client, Client::Known(_))
            && any_contains(allowed, self.address)
    }
}

impl TrustedProxies {
    /// Whom a TCP connection counts against in the per-client connection cap.
    /// A proxy or balancer carries many clients, so its connections are not
    /// capped per client.
    pub fn peer_client(&self, peer: IpAddr) -> Client {
        let proxy = match self {
            TrustedProxies::Unset => false,
            TrustedProxies::None => true,
            TrustedProxies::List(proxies) => any_contains(proxies, peer),
        };
        if proxy {
            Client::Unknown
        } else {
            Client::Known(ClientKey::of(peer))
        }
    }
}

/// One `X-Forwarded-For` entry: an address, or an address with a port
/// (`203.0.113.7:4711`, `[2001:db8::1]:4711`), which some balancers append.
/// Both parsers are strict, so anything else is unparsable.
fn forwarded_entry(entry: &[u8]) -> Option<IpAddr> {
    let entry = std::str::from_utf8(entry).ok()?;
    let entry = entry.trim_matches([' ', '\t']);
    let address = entry
        .parse::<IpAddr>()
        .or_else(|_| entry.parse::<SocketAddr>().map(|with_port| with_port.ip()))
        .ok()?;
    Some(address.to_canonical())
}

/// Works out the client address of one request.
///
/// `forwarded_for` is every `X-Forwarded-For` header value, in arrival order.
///
/// 1. The peer is canonicalised, so an IPv4-mapped address on a dual-stack
///    listener is IPv4.
/// 2. A peer that is not a trusted proxy is the client; the header is ignored
///    because the client wrote it.
/// 3. Otherwise the header lines are joined and walked right to left, and the
///    first entry that is not a trusted proxy is the client. Entries further
///    left were supplied by that client and are never looked at.
/// 4. A header that names no client does not switch the limits off: they
///    then apply to an address inside the list of trusted proxies, shared
///    by everyone whose requests arrive this way. An unparsable entry stops
///    the walk, and the client is the last trusted hop before it, which is
///    the peer if nothing was read. Where every entry is a trusted proxy,
///    the client is the last entry that the walk reached, the leftmost.
///    Neither garbage in the header nor a client whose own address lies
///    inside the list (a list wider than the proxies, or the ranges of a
///    CDN, which its customers share) is to be without limits.
/// 5. With `none`, or when a trusted peer sends no header at all, the client
///    is unknown and the per-client limits do not apply. Only a header that
///    is missing does that. One that is there and empty is an entry that
///    cannot be read.
///
/// Behind a listed proxy, step 4 and the missing header of step 5 both set
/// `unresolved`.
pub fn resolve_client<I>(peer: IpAddr, forwarded_for: I, trusted: &TrustedProxies) -> Resolved
where
    I: IntoIterator,
    I::Item: AsRef<[u8]>,
{
    let peer = peer.to_canonical();
    let proxies = match trusted {
        TrustedProxies::Unset => return Resolved::known(peer),
        TrustedProxies::None => {
            return Resolved {
                address: peer,
                client: Client::Unknown,
                unresolved: false,
            };
        }
        TrustedProxies::List(proxies) => proxies,
    };
    if !any_contains(proxies, peer) {
        return Resolved::known(peer);
    }
    let lines: Vec<I::Item> = forwarded_for.into_iter().collect();
    let entries = lines
        .iter()
        .rev()
        .flat_map(|line| line.as_ref().rsplit(|byte| *byte == b','));
    // The entry that the walk read last, once it has read one: so far every
    // entry was a trusted proxy.
    let mut reached = None;
    for entry in entries {
        let Some(address) = forwarded_entry(entry) else {
            return Resolved::held_to(reached.unwrap_or(peer));
        };
        if !any_contains(proxies, address) {
            return Resolved::known(address);
        }
        reached = Some(address);
    }
    match reached {
        Some(leftmost) => Resolved::held_to(leftmost),
        None => Resolved {
            address: peer,
            client: Client::Unknown,
            unresolved: true,
        },
    }
}

// ---------------------------------------------------------------------------
// Rate limits
// ---------------------------------------------------------------------------

/// A rate-limit refusal: how many seconds to put in `Retry-After`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryAfter(pub u64);

/// Where a charge was booked, so a refund goes back to the same bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    /// Nothing was charged: the limiter is off or the client is unknown.
    Free,
    Client(ClientKey),
    Overflow,
}

struct Table {
    /// When each client's bucket is full again. No entry means full, which is
    /// why an idle bucket can be dropped without changing any decision.
    full_at: HashMap<ClientKey, Instant>,
    /// The one bucket shared by every client that does not fit in the table.
    overflow_full_at: Instant,
    swept: Option<Instant>,
}

/// Token buckets for one limit. A bucket holds `capacity` tokens and refills
/// continuously over `window`; it is stored as the instant it will be full,
/// which keeps the arithmetic exact.
struct Buckets {
    /// 0 turns the limiter off.
    capacity: u64,
    window: Duration,
    max_clients: usize,
    table: Mutex<Table>,
}

impl Buckets {
    fn new(capacity: u64, window: Duration, max_clients: usize) -> Self {
        Self {
            capacity,
            window,
            max_clients,
            table: Mutex::new(Table {
                full_at: HashMap::new(),
                overflow_full_at: Instant::now(),
                swept: None,
            }),
        }
    }

    /// How long the bucket takes to earn `tokens`.
    fn price(&self, tokens: u64) -> Duration {
        let nanos = (self.window.as_nanos())
            .saturating_mul(u128::from(tokens))
            .checked_div(u128::from(self.capacity))
            .and_then(|nanos| u64::try_from(nanos).ok());
        nanos.map_or(Duration::MAX, Duration::from_nanos)
    }

    fn charge(&self, client: Client, tokens: u64) -> Result<Slot, RetryAfter> {
        let Client::Known(key) = client else {
            return Ok(Slot::Free);
        };
        if self.capacity == 0 {
            return Ok(Slot::Free);
        }
        let price = self.price(tokens);
        if price > self.window {
            // More than a full bucket: no wait can make it fit. The
            // configuration rules keep every real charge below this.
            return Err(RetryAfter(whole_seconds(self.window)));
        }
        let now = Instant::now();
        let mut table = lock(&self.table);
        let slot = if table.full_at.contains_key(&key) || table.has_room(now, self.max_clients) {
            Slot::Client(key)
        } else {
            Slot::Overflow
        };
        let full_at = match slot {
            // A new bucket starts full, so its first charge always succeeds
            // and inserting before the check below never leaves a stray entry.
            Slot::Client(key) => table.full_at.entry(key).or_insert(now),
            _ => &mut table.overflow_full_at,
        };
        let refill_start = (*full_at).max(now);
        let debt = refill_start.duration_since(now).saturating_add(price);
        match refill_start.checked_add(price) {
            Some(charged) if debt <= self.window => {
                *full_at = charged;
                Ok(slot)
            }
            _ => Err(RetryAfter(whole_seconds(debt.saturating_sub(self.window)))),
        }
    }

    fn refund(&self, slot: Slot, tokens: u64) {
        if slot == Slot::Free {
            return;
        }
        let price = self.price(tokens);
        let now = Instant::now();
        let earlier = |full_at: Instant| full_at.checked_sub(price).unwrap_or(now);
        let mut table = lock(&self.table);
        match slot {
            Slot::Free => {}
            Slot::Overflow => table.overflow_full_at = earlier(table.overflow_full_at),
            Slot::Client(key) => {
                if let Entry::Occupied(mut bucket) = table.full_at.entry(key) {
                    let full_at = earlier(*bucket.get());
                    if full_at <= now {
                        bucket.remove();
                    } else {
                        bucket.insert(full_at);
                    }
                }
            }
        }
    }
}

impl Table {
    /// Whether a new client fits, after dropping idle (full) buckets if the
    /// table is at its cap.
    fn has_room(&mut self, now: Instant, max_clients: usize) -> bool {
        let due = self
            .swept
            .is_none_or(|swept| now.duration_since(swept) >= SWEEP_INTERVAL);
        if self.full_at.len() >= max_clients && due {
            self.swept = Some(now);
            self.full_at.retain(|_, full_at| *full_at > now);
        }
        self.full_at.len() < max_clients
    }
}

/// Rounded up, and at least one: `Retry-After: 0` would invite a retry loop.
fn whole_seconds(wait: Duration) -> u64 {
    let seconds = wait
        .as_secs()
        .saturating_add(u64::from(wait.subsec_nanos() > 0));
    seconds.max(1)
}

/// The per-client rate limits: upload bytes per hour, and reveals (with
/// deletes) per minute.
pub struct RateLimits {
    uploads: Arc<Buckets>,
    reveals: Buckets,
}

impl RateLimits {
    /// `0` turns that limit off.
    pub fn new(upload_bytes_per_hour: u64, reveals_per_min: u32) -> Self {
        Self::with_table_size(upload_bytes_per_hour, reveals_per_min, MAX_TRACKED_CLIENTS)
    }

    fn with_table_size(upload_bytes_per_hour: u64, reveals_per_min: u32, clients: usize) -> Self {
        let hour = Duration::from_secs(3600);
        let minute = Duration::from_secs(60);
        Self {
            uploads: Arc::new(Buckets::new(upload_bytes_per_hour, hour, clients)),
            reveals: Buckets::new(u64::from(reveals_per_min), minute, clients),
        }
    }

    /// Reserves an upload of `bytes` before its body is read. The reservation
    /// is refunded when dropped; call [`UploadReservation::keep`] once the
    /// create has succeeded, so only stored secrets cost anything.
    pub fn reserve_upload(
        &self,
        client: Client,
        bytes: u64,
    ) -> Result<UploadReservation, RetryAfter> {
        let tokens = bytes.max(MIN_UPLOAD_CHARGE);
        let slot = self.uploads.charge(client, tokens)?;
        Ok(UploadReservation {
            buckets: Arc::clone(&self.uploads),
            slot,
            tokens,
        })
    }

    /// Counts one reveal or delete.
    pub fn reveal(&self, client: Client) -> Result<(), RetryAfter> {
        self.reveals.charge(client, 1).map(|_| ())
    }
}

/// An upload's charge against the hourly byte limit, refunded on drop.
#[must_use = "dropping a reservation refunds it; call keep() after a successful create"]
pub struct UploadReservation {
    buckets: Arc<Buckets>,
    slot: Slot,
    tokens: u64,
}

impl UploadReservation {
    /// The create succeeded: the charge stands.
    pub fn keep(mut self) {
        self.slot = Slot::Free;
    }
}

impl Drop for UploadReservation {
    fn drop(&mut self) {
        self.buckets.refund(self.slot, self.tokens);
    }
}

// ---------------------------------------------------------------------------
// Per-client counters
// ---------------------------------------------------------------------------

type Counts = Arc<Mutex<HashMap<ClientKey, u32>>>;

/// How many of something (connections, transfers) each client holds right
/// now. Only clients that hold at least one have an entry, so the map is
/// bounded by the global connection cap.
pub struct ClientCounters {
    cap: u32,
    counts: Counts,
}

impl ClientCounters {
    /// The per-client connection cap of a listener that has `places`
    /// connections: see [`connections_per_client`].
    pub fn connections(places: usize) -> Self {
        Self::new(connections_per_client(places))
    }

    /// The per-client cap on blob transfers in progress.
    pub fn transfers() -> Self {
        Self::new(TRANSFERS_PER_CLIENT)
    }

    fn new(cap: u32) -> Self {
        Self {
            cap,
            counts: Counts::default(),
        }
    }

    /// Takes one slot for `client` until the guard is dropped, or `None` if
    /// the client is at its cap.
    pub fn try_acquire(&self, client: Client) -> Option<CounterGuard> {
        let Client::Known(key) = client else {
            return Some(CounterGuard(None));
        };
        let mut counts = lock(&self.counts);
        let held = counts.get(&key).copied().unwrap_or(0);
        if held >= self.cap {
            return None;
        }
        counts.insert(key, held + 1);
        Some(CounterGuard(Some((Arc::clone(&self.counts), key))))
    }
}

/// One held slot of a [`ClientCounters`]; released on drop.
#[must_use = "the slot is released as soon as the guard is dropped"]
pub struct CounterGuard(Option<(Counts, ClientKey)>);

impl Drop for CounterGuard {
    fn drop(&mut self) {
        let Some((counts, key)) = self.0.take() else {
            return;
        };
        if let Entry::Occupied(mut count) = lock(&counts).entry(key) {
            if *count.get() <= 1 {
                count.remove();
            } else {
                *count.get_mut() -= 1;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// In-flight byte budget
// ---------------------------------------------------------------------------

struct Pool {
    /// One permit per byte.
    permits: Arc<Semaphore>,
    size: u64,
    flow: Flow,
    metrics: &'static Metrics,
}

impl Pool {
    fn new(bytes: u64, flow: Flow, metrics: &'static Metrics) -> Self {
        // `Semaphore::new` panics above its maximum.
        let permits = usize::try_from(bytes)
            .unwrap_or(usize::MAX)
            .min(Semaphore::MAX_PERMITS);
        Self {
            permits: Arc::new(Semaphore::new(permits)),
            size: u64::try_from(permits).unwrap_or(u64::MAX),
            flow,
            metrics,
        }
    }

    fn try_acquire(&self, bytes: u64) -> Option<InflightPermit> {
        // More than the whole pool can never be granted (and asking the
        // semaphore for more than its maximum would panic).
        if bytes > self.size {
            return None;
        }
        let permits = u32::try_from(bytes).ok()?;
        let permit = Arc::clone(&self.permits)
            .try_acquire_many_owned(permits)
            .ok()?;
        self.metrics.inflight_add(self.flow, bytes);
        Some(InflightPermit {
            permit,
            flow: self.flow,
            metrics: self.metrics,
        })
    }
}

/// The global bound on blob bytes held in memory for requests in progress:
/// one byte-weighted pool for uploads and one for reveals, so neither
/// direction can starve the other. Nothing here ever waits: when a pool is
/// exhausted the caller answers `503 busy`.
pub struct Inflight {
    uploads: Pool,
    reveals: Pool,
    max_secret_bytes: u64,
}

impl Inflight {
    pub fn new(upload_bytes: u64, reveal_bytes: u64, max_secret_bytes: u64) -> Self {
        Self::with_metrics(
            upload_bytes,
            reveal_bytes,
            max_secret_bytes,
            telemetry::metrics(),
        )
    }

    fn with_metrics(
        upload_bytes: u64,
        reveal_bytes: u64,
        max_secret_bytes: u64,
        metrics: &'static Metrics,
    ) -> Self {
        Self {
            uploads: Pool::new(upload_bytes, Flow::Upload, metrics),
            reveals: Pool::new(reveal_bytes, Flow::Reveal, metrics),
            max_secret_bytes,
        }
    }

    /// Reserves an upload's declared length.
    pub fn try_upload(&self, declared_len: u64) -> Option<InflightPermit> {
        self.uploads.try_acquire(declared_len)
    }

    /// Reserves the largest possible blob, because the size of the item is
    /// not known until the store has answered. Call [`InflightPermit::trim`]
    /// with the real size then.
    pub fn try_reveal(&self) -> Option<InflightPermit> {
        self.reveals.try_acquire(self.max_secret_bytes)
    }
}

/// Bytes held in the in-flight budget; they return to it on drop. For a
/// reveal the permit travels with the response body, so the bytes are only
/// released once they have been written or the connection is gone.
#[must_use = "the bytes return to the budget as soon as the permit is dropped"]
pub struct InflightPermit {
    permit: OwnedSemaphorePermit,
    flow: Flow,
    metrics: &'static Metrics,
}

impl InflightPermit {
    /// The bytes this permit holds.
    pub fn bytes(&self) -> u64 {
        u64::try_from(self.permit.num_permits()).unwrap_or(u64::MAX)
    }

    /// Gives back everything above `bytes`. A permit never grows.
    pub fn trim(&mut self, bytes: u64) {
        let surplus = self.bytes().saturating_sub(bytes);
        let released = usize::try_from(surplus)
            .ok()
            .and_then(|surplus| self.permit.split(surplus));
        if released.is_some() {
            self.metrics.inflight_sub(self.flow, surplus);
        }
    }
}

impl Drop for InflightPermit {
    fn drop(&mut self) {
        self.metrics.inflight_sub(self.flow, self.bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn cidr(text: &str) -> Cidr {
        Cidr::parse(text).unwrap()
    }

    fn known(text: &str) -> Client {
        Client::Known(ClientKey::of(ip(text)))
    }

    fn proxies(networks: &[&str]) -> TrustedProxies {
        TrustedProxies::List(networks.iter().map(|text| cidr(text)).collect())
    }

    const NO_HEADER: [&str; 0] = [];

    // ----- CIDR -----

    #[test]
    fn cidr_parses_and_prints_canonically() {
        for (text, shown) in [
            ("10.0.0.0/8", "10.0.0.0/8"),
            ("192.168.1.0/24", "192.168.1.0/24"),
            ("192.168.1.7/32", "192.168.1.7/32"),
            ("192.168.1.7", "192.168.1.7/32"),
            ("128.0.0.0/1", "128.0.0.0/1"),
            ("2001:db8::/32", "2001:db8::/32"),
            ("2001:0db8:0000::/48", "2001:db8::/48"),
            ("fd00::/8", "fd00::/8"),
            ("::1", "::1/128"),
            ("::1/128", "::1/128"),
            ("8000::/1", "8000::/1"),
        ] {
            assert_eq!(cidr(text).to_string(), shown, "{text}");
        }
    }

    #[test]
    fn cidr_rejects_malformed_text() {
        for text in [
            "",
            "/",
            "/8",
            "10.0.0.0/",
            "10.0.0.0/33",
            "10.0.0.0/+8",
            "10.0.0.0/-8",
            "10.0.0.0/8/8",
            "10.0.0.0/eight",
            "10.0.0.0/4294967304",
            "10.0.0/8",
            "10.0.0.0.0/8",
            "010.0.0.0/8",
            " 10.0.0.0/8",
            "10.0.0.0/8 ",
            "10.0.0.0 /8",
            "example.com/8",
            "2001:db8::/129",
            "2001:db8::/",
            "[2001:db8::]/32",
            "none",
        ] {
            assert_eq!(Cidr::parse(text), Err(CidrError::Syntax), "{text:?}");
        }
    }

    #[test]
    fn cidr_rejects_slash_zero() {
        for text in [
            "0.0.0.0/0",
            "10.0.0.0/0",
            "::/0",
            "2001:db8::/0",
            "0.0.0.0/00",
        ] {
            assert_eq!(
                Cidr::parse(text),
                Err(CidrError::MatchesEverything),
                "{text}"
            );
        }
    }

    #[test]
    fn cidr_rejects_host_bits_and_ipv4_mapped_networks() {
        for text in [
            "10.0.0.1/8",
            "192.168.1.1/24",
            "2001:db8::1/32",
            "128.0.0.1/1",
        ] {
            assert_eq!(Cidr::parse(text), Err(CidrError::HostBits), "{text}");
        }
        for text in ["::ffff:10.0.0.0/104", "::ffff:10.0.0.1", "::ffff:0:0/96"] {
            assert_eq!(Cidr::parse(text), Err(CidrError::Ipv4Mapped), "{text}");
        }
    }

    #[test]
    fn cidr_matching() {
        let v4 = cidr("10.1.0.0/16");
        assert!(v4.contains(ip("10.1.0.0")));
        assert!(v4.contains(ip("10.1.255.255")));
        assert!(!v4.contains(ip("10.0.255.255")));
        assert!(!v4.contains(ip("10.2.0.0")));
        assert!(!v4.contains(ip("::1")));
        // An IPv4-mapped address is the IPv4 address.
        assert!(v4.contains(ip("::ffff:10.1.2.3")));
        assert!(!v4.contains(ip("::ffff:10.2.2.3")));

        let host = cidr("192.0.2.7");
        assert!(host.contains(ip("192.0.2.7")));
        assert!(!host.contains(ip("192.0.2.6")));
        assert!(!host.contains(ip("192.0.2.8")));

        let v6 = cidr("2001:db8:aa00::/40");
        assert!(v6.contains(ip("2001:db8:aa00::")));
        assert!(v6.contains(ip("2001:db8:aaff:ffff:ffff:ffff:ffff:ffff")));
        assert!(!v6.contains(ip("2001:db8:ab00::")));
        assert!(!v6.contains(ip("2001:db8:a9ff:ffff:ffff:ffff:ffff:ffff")));
        assert!(!v6.contains(ip("32.1.13.184")));

        assert!(cidr("128.0.0.0/1").contains(ip("255.255.255.255")));
        assert!(!cidr("128.0.0.0/1").contains(ip("127.255.255.255")));
        assert!(cidr("::1").contains(ip("::1")));
        assert!(!cidr("::1").contains(ip("::2")));
    }

    // ----- client address -----

    #[test]
    fn without_proxies_the_peer_is_the_client_and_the_header_is_ignored() {
        let resolved = resolve_client(
            ip("203.0.113.9"),
            ["198.51.100.1", "10.0.0.1"],
            &TrustedProxies::Unset,
        );
        assert_eq!(
            resolved,
            Resolved {
                address: ip("203.0.113.9"),
                client: known("203.0.113.9"),
                unresolved: false,
            }
        );
    }

    #[test]
    fn a_spoofed_header_from_an_untrusted_peer_is_ignored() {
        let trusted = proxies(&["10.0.0.0/8"]);
        // The peer is not a proxy, so the address it claims counts for nothing,
        // even when it claims to be a trusted proxy or a neighbour of one.
        for header in ["198.51.100.1", "10.0.0.1", "127.0.0.1, 10.0.0.1"] {
            let resolved = resolve_client(ip("203.0.113.9"), [header], &trusted);
            assert_eq!(resolved.address, ip("203.0.113.9"), "{header}");
            assert_eq!(resolved.client, known("203.0.113.9"), "{header}");
            assert!(!resolved.unresolved, "{header}");
        }
    }

    #[test]
    fn a_trusted_proxy_names_the_client() {
        let trusted = proxies(&["10.0.0.0/8"]);
        let resolved = resolve_client(ip("10.0.0.1"), ["203.0.113.7"], &trusted);
        assert_eq!(resolved.address, ip("203.0.113.7"));
        assert_eq!(resolved.client, known("203.0.113.7"));
        assert!(!resolved.unresolved);
    }

    #[test]
    fn chains_are_walked_right_to_left_through_trusted_proxies() {
        let trusted = proxies(&["10.0.0.0/8", "192.168.0.0/16"]);
        // client -> 192.168.0.5 -> 10.0.0.2 -> us (peer 10.0.0.1). The
        // leftmost entry is whatever the client chose to send and is ignored.
        let resolved = resolve_client(
            ip("10.0.0.1"),
            ["198.51.100.99, 203.0.113.7, 192.168.0.5, 10.0.0.2"],
            &trusted,
        );
        assert_eq!(resolved.address, ip("203.0.113.7"));
        assert_eq!(resolved.client, known("203.0.113.7"));
        assert!(!resolved.unresolved);

        // A client that forges a trusted-looking prefix gains nothing either.
        let resolved = resolve_client(ip("10.0.0.1"), ["10.9.9.9, 203.0.113.7"], &trusted);
        assert_eq!(resolved.address, ip("203.0.113.7"));
    }

    #[test]
    fn several_header_lines_are_joined_in_arrival_order() {
        let trusted = proxies(&["10.0.0.0/8"]);
        let expected = resolve_client(
            ip("10.0.0.1"),
            ["198.51.100.99, 203.0.113.7, 10.0.0.3, 10.0.0.2"],
            &trusted,
        );
        assert_eq!(expected.address, ip("203.0.113.7"));
        for lines in [
            vec!["198.51.100.99", "203.0.113.7", "10.0.0.3", "10.0.0.2"],
            vec!["198.51.100.99, 203.0.113.7", "10.0.0.3, 10.0.0.2"],
            vec!["198.51.100.99", "203.0.113.7,10.0.0.3", "10.0.0.2"],
            vec!["198.51.100.99,\t203.0.113.7 ,  10.0.0.3", " 10.0.0.2\t"],
        ] {
            assert_eq!(
                resolve_client(ip("10.0.0.1"), &lines, &trusted),
                expected,
                "{lines:?}"
            );
        }
        // Order matters: the last line is the nearest hop.
        let reversed = resolve_client(ip("10.0.0.1"), ["203.0.113.7", "198.51.100.99"], &trusted);
        assert_eq!(reversed.address, ip("198.51.100.99"));
    }

    #[test]
    fn an_unparsable_entry_makes_the_last_trusted_hop_the_client() {
        let trusted = proxies(&["10.0.0.0/8"]);
        // Everything left of the bad entry is unreachable, including a
        // perfectly good client address.
        let resolved = resolve_client(
            ip("10.0.0.1"),
            ["203.0.113.7, not-an-address, 10.0.0.3, 10.0.0.2"],
            &trusted,
        );
        assert_eq!(
            resolved,
            Resolved {
                address: ip("10.0.0.3"),
                client: known("10.0.0.3"),
                unresolved: true,
            }
        );

        // With nothing parsed, the last trusted hop is the peer itself.
        let peer_is_the_client = Resolved {
            address: ip("10.0.0.1"),
            client: known("10.0.0.1"),
            unresolved: true,
        };
        for bad in [
            "garbage",
            "",
            "203.0.113.7,",
            "203.0.113.7, ",
            "203.0.113.7:",
            "203.0.113.7:port",
            "203.0.113.7:99999",
            "[2001:db8::1]",
            "2001:db8::1:4711:1:1:1:1:1",
            "[203.0.113.7]:4711",
            "203.0.113.7;10.0.0.2",
            "unknown",
            "203.0.113.7 10.0.0.2",
        ] {
            let resolved = resolve_client(ip("10.0.0.1"), [bad], &trusted);
            assert_eq!(resolved, peer_is_the_client, "{bad:?}");
        }

        // Bytes that are not text are just another unparsable entry.
        let lines: [&[u8]; 1] = [b"203.0.113.7, \xff\xfe"];
        assert_eq!(
            resolve_client(ip("10.0.0.1"), lines, &trusted),
            peer_is_the_client
        );
        // An empty second line is an empty entry, not an absent one.
        let resolved = resolve_client(ip("10.0.0.1"), ["203.0.113.7", ""], &trusted);
        assert_eq!(resolved, peer_is_the_client);
    }

    #[test]
    fn an_entry_may_carry_a_port() {
        // Some balancers append `address:port` instead of the bare address.
        let trusted = proxies(&["10.0.0.0/8"]);
        for (entry, client) in [
            ("203.0.113.7:4711", "203.0.113.7"),
            (" 203.0.113.7:0\t", "203.0.113.7"),
            ("[2001:db8::1]:4711", "2001:db8::1"),
            ("[::ffff:203.0.113.7]:4711", "203.0.113.7"),
        ] {
            let resolved = resolve_client(ip("10.0.0.1"), [entry], &trusted);
            assert_eq!(resolved, Resolved::known(ip(client)), "{entry:?}");
        }
        // A hop written that way is still recognised as a trusted proxy.
        let resolved = resolve_client(
            ip("10.0.0.1"),
            ["198.51.100.99, 203.0.113.7:1, 10.0.0.2:2"],
            &trusted,
        );
        assert_eq!(resolved, Resolved::known(ip("203.0.113.7")));
    }

    #[tokio::test(start_paused = true)]
    async fn an_unreadable_header_does_not_switch_the_limits_off() {
        let trusted = proxies(&["10.0.0.0/8"]);
        let behind_proxy =
            |header: &'static str| resolve_client(ip("10.0.0.1"), [header], &trusted).client;
        let limits = RateLimits::new(64 * KIB, 1);
        let transfers = ClientCounters::new(1);

        // Whoever is behind an entry that cannot be read shares the bucket
        // and the transfer slots of the proxy that forwarded it.
        assert_eq!(limits.reveal(behind_proxy("203.0.113.7:port")), Ok(()));
        assert_eq!(limits.reveal(behind_proxy("unknown")), Err(RetryAfter(60)));
        let upload = limits.reserve_upload(behind_proxy("garbage"), 29).unwrap();
        assert!(limits.reserve_upload(behind_proxy(""), 29).is_err());
        let _held = transfers
            .try_acquire(behind_proxy("[203.0.113.8]"))
            .unwrap();
        assert!(transfers.try_acquire(behind_proxy("unknown")).is_none());
        upload.keep();

        // A client the same proxy names properly has its own allowance.
        assert_eq!(limits.reveal(behind_proxy("203.0.113.7")), Ok(()));
        assert!(transfers.try_acquire(behind_proxy("203.0.113.7")).is_some());

        // No header at all names nobody: only the global caps apply.
        for _ in 0..3 {
            let nobody = resolve_client(ip("10.0.0.1"), NO_HEADER, &trusted).client;
            assert_eq!(nobody, Client::Unknown);
            assert_eq!(limits.reveal(nobody), Ok(()));
        }
    }

    #[test]
    fn header_values_are_taken_straight_from_a_header_map() {
        use axum::http::{HeaderMap, HeaderValue, header::HeaderName};

        let name = HeaderName::from_static("x-forwarded-for");
        let mut headers = HeaderMap::new();
        headers.append(
            &name,
            HeaderValue::from_static("198.51.100.99, 203.0.113.7"),
        );
        headers.append("x-other", HeaderValue::from_static("192.0.2.1"));
        headers.append(&name, HeaderValue::from_static("10.0.0.2"));
        let trusted = proxies(&["10.0.0.0/8"]);
        let resolved = resolve_client(ip("10.0.0.1"), headers.get_all(&name), &trusted);
        assert_eq!(resolved.address, ip("203.0.113.7"));
        assert_eq!(resolved.client, known("203.0.113.7"));

        // A value that is not text is an unparsable entry like any other.
        headers.append(&name, HeaderValue::from_bytes(b"\xff").unwrap());
        let resolved = resolve_client(ip("10.0.0.1"), headers.get_all(&name), &trusted);
        assert!(resolved.unresolved);
        assert_eq!(resolved.address, ip("10.0.0.1"));
        assert_eq!(resolved.client, known("10.0.0.1"));

        // No such header at all.
        let resolved = resolve_client(ip("10.0.0.1"), HeaderMap::new().get_all(&name), &trusted);
        assert!(resolved.unresolved);
        assert_eq!(resolved.client, Client::Unknown);
    }

    /// What a trusted peer's request resolves to when its header names no
    /// client: every row is unresolved, and only the request without a
    /// header is without a client.
    #[test]
    fn a_trusted_peer_without_a_usable_header_is_unresolved() {
        let trusted = proxies(&["10.0.0.0/8", "2001:db8:ffff::/48"]);
        let peer = "10.0.0.1";
        // (the header lines, and the address that the limits apply to)
        let rows: [(&[&str], Option<&str>); 16] = [
            // No header: nobody is named, and nobody is limited.
            (&[], None),
            // One trusted entry: that address is the client.
            (&["10.0.0.2"], Some("10.0.0.2")),
            (&["10.1.2.3"], Some("10.1.2.3")),
            // Also where it is the peer's own.
            (&["10.0.0.1"], Some("10.0.0.1")),
            // Several trusted entries: the walk goes on to the leftmost.
            (&["10.0.0.4, 10.0.0.3"], Some("10.0.0.4")),
            (&["10.0.0.5, 10.0.0.4, 10.0.0.3"], Some("10.0.0.5")),
            (&["10.0.0.5", "10.0.0.4", "10.0.0.3"], Some("10.0.0.5")),
            (&["10.0.0.5,10.0.0.4", " 10.0.0.3\t"], Some("10.0.0.5")),
            // In every spelling that an entry may have.
            (&["10.0.0.6:4711, 10.0.0.3"], Some("10.0.0.6")),
            (&["[::ffff:10.0.0.6]:4711"], Some("10.0.0.6")),
            (&["2001:db8:ffff::7, 10.0.0.3"], Some("2001:db8:ffff::7")),
            // An entry that cannot be read ends the walk at the last one
            // that could be, which is a trusted one here as well.
            (&["garbage, 10.0.0.4, 10.0.0.3"], Some("10.0.0.4")),
            (&["203.0.113.7, unknown, 10.0.0.3"], Some("10.0.0.3")),
            // A header line that is empty is not a missing header. It is an
            // entry that cannot be read, and nothing was read before it.
            (&[""], Some(peer)),
            (&["", ""], Some(peer)),
            (&[" ", "\t"], Some(peer)),
        ];
        for (lines, limited) in rows {
            let resolved = resolve_client(ip(peer), lines, &trusted);
            let expected = Resolved {
                address: ip(limited.unwrap_or(peer)),
                client: limited.map_or(Client::Unknown, known),
                unresolved: true,
            };
            assert_eq!(resolved, expected, "{lines:?}");
        }
        // An entry to the left that is no trusted proxy is the client, and
        // that is no row of this table: it is resolved.
        let named = resolve_client(ip(peer), ["203.0.113.7, 10.0.0.4, 10.0.0.3"], &trusted);
        assert_eq!(named, Resolved::known(ip("203.0.113.7")));
    }

    /// A client whose own address lies inside the list of proxies has the
    /// limits of one client like every other: its address is its key.
    #[tokio::test(start_paused = true)]
    async fn a_header_of_trusted_addresses_does_not_switch_the_limits_off() {
        let trusted = proxies(&["10.0.0.0/8"]);
        let behind_proxy =
            |header: &'static str| resolve_client(ip("10.0.0.1"), [header], &trusted).client;
        let limits = RateLimits::new(64 * KIB, 2);
        let transfers = ClientCounters::new(1);

        assert_eq!(limits.reveal(behind_proxy("10.1.2.3")), Ok(()));
        // The same client through one proxy more, and with a port.
        assert_eq!(
            limits.reveal(behind_proxy("10.1.2.3:4711, 10.0.0.2")),
            Ok(())
        );
        assert_eq!(limits.reveal(behind_proxy("10.1.2.3")), Err(RetryAfter(30)));
        let upload = limits.reserve_upload(behind_proxy("10.1.2.3"), 29).unwrap();
        assert!(limits.reserve_upload(behind_proxy("10.1.2.3"), 29).is_err());
        let _held = transfers.try_acquire(behind_proxy("10.1.2.3")).unwrap();
        assert!(transfers.try_acquire(behind_proxy("10.1.2.3")).is_none());
        upload.keep();

        // Another address inside the list is another client.
        assert_eq!(limits.reveal(behind_proxy("10.1.2.4")), Ok(()));
        assert!(limits.reserve_upload(behind_proxy("10.1.2.4"), 29).is_ok());
        assert!(transfers.try_acquire(behind_proxy("10.1.2.4")).is_some());
        // What stands to the left of it is the leftmost, and the client.
        assert_eq!(limits.reveal(behind_proxy("10.1.2.5, 10.1.2.3")), Ok(()));
    }

    #[test]
    fn ipv4_mapped_addresses_are_ipv4_everywhere() {
        let trusted = proxies(&["10.0.0.0/8"]);
        // A dual-stack listener reports an IPv4 proxy as ::ffff:a.b.c.d.
        let resolved = resolve_client(ip("::ffff:10.0.0.1"), ["::ffff:203.0.113.7"], &trusted);
        assert_eq!(resolved.address, ip("203.0.113.7"));
        assert_eq!(resolved.client, known("203.0.113.7"));

        // A mapped entry for a trusted proxy is recognised as that proxy.
        let resolved = resolve_client(
            ip("::ffff:10.0.0.1"),
            ["203.0.113.7, ::ffff:10.0.0.2"],
            &trusted,
        );
        assert_eq!(resolved.address, ip("203.0.113.7"));

        // Without proxies, a mapped peer is still the IPv4 client.
        let resolved = resolve_client(ip("::ffff:203.0.113.9"), NO_HEADER, &TrustedProxies::Unset);
        assert_eq!(resolved.address, ip("203.0.113.9"));
        assert_eq!(resolved.client, known("203.0.113.9"));

        // And a mapped untrusted peer does not pass for a proxy.
        let resolved = resolve_client(ip("::ffff:203.0.113.9"), ["198.51.100.1"], &trusted);
        assert_eq!(resolved.address, ip("203.0.113.9"));
    }

    #[test]
    fn none_means_no_client_identity_and_no_warning() {
        for header in [vec![], vec!["203.0.113.7"]] {
            let resolved = resolve_client(ip("10.0.0.1"), &header, &TrustedProxies::None);
            assert_eq!(
                resolved,
                Resolved {
                    address: ip("10.0.0.1"),
                    client: Client::Unknown,
                    unresolved: false,
                }
            );
        }
    }

    #[test]
    fn ipv6_clients_behind_a_proxy_are_resolved() {
        let trusted = proxies(&["2001:db8:ffff::/48", "10.0.0.0/8"]);
        let resolved = resolve_client(
            ip("2001:db8:ffff::1"),
            ["2001:db8:1:2:3:4:5:6, 10.0.0.2"],
            &trusted,
        );
        assert_eq!(resolved.address, ip("2001:db8:1:2:3:4:5:6"));
        assert_eq!(resolved.client, known("2001:db8:1:2::"));
    }

    #[test]
    fn the_connection_cap_applies_to_direct_peers_only() {
        let trusted = proxies(&["10.0.0.0/8"]);
        assert_eq!(trusted.peer_client(ip("203.0.113.9")), known("203.0.113.9"));
        assert_eq!(trusted.peer_client(ip("10.0.0.1")), Client::Unknown);
        assert_eq!(trusted.peer_client(ip("::ffff:10.0.0.1")), Client::Unknown);
        assert_eq!(
            TrustedProxies::Unset.peer_client(ip("10.0.0.1")),
            known("10.0.0.1")
        );
        assert_eq!(
            TrustedProxies::None.peer_client(ip("203.0.113.9")),
            Client::Unknown
        );
    }

    #[test]
    fn allow_lists_admit_only_identified_clients() {
        let allowed = [cidr("203.0.113.0/24"), cidr("2001:db8::/32")];
        let trusted = proxies(&["10.0.0.0/8"]);
        let inside = resolve_client(ip("10.0.0.1"), ["203.0.113.7"], &trusted);
        assert!(inside.admitted_by(&allowed));
        let inside_v6 = resolve_client(ip("10.0.0.1"), ["2001:db8::7"], &trusted);
        assert!(inside_v6.admitted_by(&allowed));
        let outside = resolve_client(ip("10.0.0.1"), ["198.51.100.7"], &trusted);
        assert!(!outside.admitted_by(&allowed));
        assert!(!inside.admitted_by(&[]));

        // An unidentified client is refused even if the proxy's own address
        // happens to be on the list.
        let proxy_listed = [cidr("10.0.0.0/8")];
        let unresolved = resolve_client(ip("10.0.0.1"), NO_HEADER, &trusted);
        assert!(!unresolved.admitted_by(&proxy_listed));
        let hidden = resolve_client(ip("10.0.0.1"), NO_HEADER, &TrustedProxies::None);
        assert!(!hidden.admitted_by(&proxy_listed));
        // The same when the limits are keyed by the proxy's address because
        // the header could not be read: it is still not the client's.
        let unreadable = resolve_client(ip("10.0.0.1"), ["203.0.113.7:port"], &trusted);
        assert_eq!(unreadable.client, known("10.0.0.1"));
        assert!(!unreadable.admitted_by(&proxy_listed));
        // And when the header names only addresses of the proxies' list: an
        // address inside that list is limited as a client, and is never
        // admitted as one on its own word.
        let trusted_only = resolve_client(ip("10.0.0.1"), ["10.1.2.3, 10.0.0.2"], &trusted);
        assert_eq!(trusted_only.client, known("10.1.2.3"));
        assert!(!trusted_only.admitted_by(&proxy_listed));
        assert!(!trusted_only.admitted_by(&[cidr("10.1.2.3")]));
    }

    // ----- client keys -----

    #[test]
    fn ipv6_clients_are_keyed_by_their_slash_64() {
        let key = |text| ClientKey::of(ip(text));
        assert_eq!(
            key("2001:db8:1:2::1"),
            key("2001:db8:1:2:ffff:ffff:ffff:ffff")
        );
        assert_eq!(key("2001:db8:1:2::1"), key("2001:db8:1:2::"));
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db9:1:2::1"));
    }

    #[test]
    fn ipv4_clients_are_keyed_by_the_whole_address() {
        let key = |text| ClientKey::of(ip(text));
        assert_ne!(key("192.0.2.1"), key("192.0.2.2"));
        assert_eq!(key("192.0.2.1"), key("192.0.2.1"));
        // An IPv4-mapped address is that IPv4 client, not an IPv6 network.
        assert_eq!(key("::ffff:192.0.2.1"), key("192.0.2.1"));
        assert_ne!(key("::ffff:192.0.2.1"), key("::ffff:192.0.2.2"));
        assert_ne!(key("192.0.2.1"), key("::192.0.2.1"));
    }

    // ----- rate limits -----

    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;

    async fn advance(seconds: u64) {
        tokio::time::advance(Duration::from_secs(seconds)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn reveals_are_limited_per_minute_and_refill_continuously() {
        let limits = RateLimits::new(0, 60);
        let client = known("203.0.113.7");
        for _ in 0..60 {
            assert_eq!(limits.reveal(client), Ok(()));
        }
        // One token per second at 60 per minute.
        assert_eq!(limits.reveal(client), Err(RetryAfter(1)));
        // A refused attempt costs nothing.
        assert_eq!(limits.reveal(client), Err(RetryAfter(1)));

        tokio::time::advance(Duration::from_millis(999)).await;
        assert_eq!(limits.reveal(client), Err(RetryAfter(1)));
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(limits.reveal(client), Ok(()));
        assert_eq!(limits.reveal(client), Err(RetryAfter(1)));

        advance(10).await;
        for _ in 0..10 {
            assert_eq!(limits.reveal(client), Ok(()));
        }
        assert_eq!(limits.reveal(client), Err(RetryAfter(1)));

        // A long pause refills to the capacity, not beyond it.
        advance(3600).await;
        for _ in 0..60 {
            assert_eq!(limits.reveal(client), Ok(()));
        }
        assert_eq!(limits.reveal(client), Err(RetryAfter(1)));
    }

    #[tokio::test(start_paused = true)]
    async fn retry_after_is_the_wait_rounded_up() {
        // 6 per minute: one token every 10 seconds.
        let limits = RateLimits::new(0, 6);
        let client = known("203.0.113.7");
        for _ in 0..6 {
            assert_eq!(limits.reveal(client), Ok(()));
        }
        assert_eq!(limits.reveal(client), Err(RetryAfter(10)));
        tokio::time::advance(Duration::from_millis(2500)).await;
        assert_eq!(limits.reveal(client), Err(RetryAfter(8)));
        tokio::time::advance(Duration::from_millis(7400)).await;
        assert_eq!(limits.reveal(client), Err(RetryAfter(1)));
        tokio::time::advance(Duration::from_millis(100)).await;
        assert_eq!(limits.reveal(client), Ok(()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_limit_that_does_not_divide_the_window_still_admits_all_of_it() {
        // 7 per minute: a token takes 8.571428571... s. Its price is rounded
        // down, so seven of them fit into the minute; rounded up, the seventh
        // would not.
        let limits = RateLimits::new(0, 7);
        let client = known("203.0.113.7");
        for _ in 0..7 {
            assert_eq!(limits.reveal(client), Ok(()));
        }
        assert_eq!(limits.reveal(client), Err(RetryAfter(9)));
    }

    #[tokio::test(start_paused = true)]
    async fn clients_have_separate_buckets() {
        let limits = RateLimits::new(0, 2);
        let first = known("203.0.113.7");
        let second = known("203.0.113.8");
        assert_eq!(limits.reveal(first), Ok(()));
        assert_eq!(limits.reveal(first), Ok(()));
        assert_eq!(limits.reveal(first), Err(RetryAfter(30)));
        assert_eq!(limits.reveal(second), Ok(()));
        // The whole IPv6 /64 is one client.
        assert_eq!(limits.reveal(known("2001:db8::1")), Ok(()));
        assert_eq!(limits.reveal(known("2001:db8::2")), Ok(()));
        assert_eq!(limits.reveal(known("2001:db8::3")), Err(RetryAfter(30)));
        assert_eq!(limits.reveal(known("2001:db8:0:1::3")), Ok(()));
    }

    #[tokio::test(start_paused = true)]
    async fn uploads_are_limited_in_bytes_per_hour() {
        let limits = RateLimits::new(40 * MIB, 0);
        let client = known("203.0.113.7");
        for _ in 0..4 {
            limits.reserve_upload(client, 10 * MIB).unwrap().keep();
        }
        // 10 MiB at 40 MiB per hour takes a quarter of an hour.
        assert_eq!(
            limits.reserve_upload(client, 10 * MIB).err(),
            Some(RetryAfter(900))
        );
        // The smallest charge is 64 KiB, which takes 5.625 s to earn.
        assert_eq!(limits.reserve_upload(client, 1).err(), Some(RetryAfter(6)));

        advance(450).await;
        assert_eq!(
            limits.reserve_upload(client, 10 * MIB).err(),
            Some(RetryAfter(450))
        );
        limits.reserve_upload(client, 5 * MIB).unwrap().keep();
        advance(450).await;
        limits.reserve_upload(client, 5 * MIB).unwrap().keep();
        assert!(limits.reserve_upload(client, 5 * MIB).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn small_uploads_are_charged_at_least_64_kib() {
        let limits = RateLimits::new(128 * KIB, 0);
        let client = known("203.0.113.7");
        limits.reserve_upload(client, 29).unwrap().keep();
        limits.reserve_upload(client, 64 * KIB).unwrap().keep();
        // 128 KiB per hour: 64 KiB is half an hour away.
        assert_eq!(
            limits.reserve_upload(client, 1).err(),
            Some(RetryAfter(1800))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_upload_reservation_is_refunded_unless_kept() {
        let limits = RateLimits::new(20 * MIB, 0);
        let client = known("203.0.113.7");

        // Dropped (the create failed or the request was cancelled): no cost.
        for _ in 0..5 {
            let reservation = limits.reserve_upload(client, 20 * MIB).unwrap();
            assert!(limits.reserve_upload(client, MIB).is_err());
            drop(reservation);
        }
        assert!(lock(&limits.uploads.table).full_at.is_empty());

        // Kept (the create succeeded): the charge stands.
        limits.reserve_upload(client, 20 * MIB).unwrap().keep();
        assert_eq!(
            limits.reserve_upload(client, 10 * MIB).err(),
            Some(RetryAfter(1800))
        );

        // A refund that arrives later gives back exactly what was taken.
        advance(1800).await;
        let half = limits.reserve_upload(client, 10 * MIB).unwrap();
        advance(900).await;
        drop(half);
        // 1800 s + 900 s of refill since the kept 20 MiB: 15 MiB are back.
        limits.reserve_upload(client, 15 * MIB).unwrap().keep();
        assert_eq!(
            limits.reserve_upload(client, MIB).err(),
            Some(RetryAfter(180))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_small_reservation_gets_its_whole_minimum_charge_back() {
        // Room for exactly one minimum charge.
        let limits = RateLimits::new(64 * KIB, 0);
        let client = known("203.0.113.7");

        // 29 bytes are charged as 64 KiB, and that is what the refund returns:
        // refunding only the declared length would leave the bucket short.
        let reservation = limits.reserve_upload(client, 29).unwrap();
        assert_eq!(
            limits.reserve_upload(client, 29).err(),
            Some(RetryAfter(3600))
        );
        drop(reservation);
        assert!(lock(&limits.uploads.table).full_at.is_empty());
        limits.reserve_upload(client, 29).unwrap().keep();
    }

    #[tokio::test(start_paused = true)]
    async fn zero_turns_a_limit_off() {
        let limits = RateLimits::new(0, 0);
        let client = known("203.0.113.7");
        for _ in 0..1000 {
            assert_eq!(limits.reveal(client), Ok(()));
            limits.reserve_upload(client, 100 * MIB).unwrap().keep();
        }
        assert!(lock(&limits.reveals.table).full_at.is_empty());
        assert!(lock(&limits.uploads.table).full_at.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn unknown_clients_are_not_rate_limited() {
        let limits = RateLimits::new(MIB, 1);
        for _ in 0..1000 {
            assert_eq!(limits.reveal(Client::Unknown), Ok(()));
            limits.reserve_upload(Client::Unknown, MIB).unwrap().keep();
        }
        assert!(lock(&limits.reveals.table).full_at.is_empty());
        // And they do not use up anyone else's budget.
        assert_eq!(limits.reveal(known("203.0.113.7")), Ok(()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_charge_larger_than_the_bucket_is_refused_without_state() {
        let limits = RateLimits::new(MIB, 0);
        let client = known("203.0.113.7");
        assert_eq!(
            limits.reserve_upload(client, 2 * MIB).err(),
            Some(RetryAfter(3600))
        );
        assert!(lock(&limits.uploads.table).full_at.is_empty());
        limits.reserve_upload(client, MIB).unwrap().keep();
    }

    #[tokio::test(start_paused = true)]
    async fn clients_beyond_the_table_share_the_overflow_bucket() {
        let limits = RateLimits::with_table_size(0, 2, 2);
        let (a, b) = (known("203.0.113.1"), known("203.0.113.2"));
        let (c, d) = (known("203.0.113.3"), known("203.0.113.4"));
        assert_eq!(limits.reveal(a), Ok(()));
        assert_eq!(limits.reveal(b), Ok(()));
        assert_eq!(lock(&limits.reveals.table).full_at.len(), 2);

        // The table is full of active buckets: c and d share one bucket of 2.
        assert_eq!(limits.reveal(c), Ok(()));
        assert_eq!(limits.reveal(d), Ok(()));
        assert_eq!(limits.reveal(c), Err(RetryAfter(30)));
        assert_eq!(limits.reveal(d), Err(RetryAfter(30)));
        assert_eq!(lock(&limits.reveals.table).full_at.len(), 2);

        // Clients that have their own bucket are unaffected by the overflow.
        assert_eq!(limits.reveal(a), Ok(()));
        assert_eq!(limits.reveal(a), Err(RetryAfter(30)));
        assert_eq!(limits.reveal(b), Ok(()));
    }

    #[tokio::test(start_paused = true)]
    async fn idle_full_buckets_are_evicted_to_make_room() {
        let limits = RateLimits::with_table_size(0, 2, 2);
        let (a, b, c) = (
            known("203.0.113.1"),
            known("203.0.113.2"),
            known("203.0.113.3"),
        );
        assert_eq!(limits.reveal(a), Ok(()));
        assert_eq!(limits.reveal(a), Ok(()));
        assert_eq!(limits.reveal(b), Ok(()));

        // b has refilled after 30 s; a needs 60 s.
        advance(30).await;
        assert_eq!(limits.reveal(c), Ok(()));
        {
            let table = lock(&limits.reveals.table);
            assert_eq!(table.full_at.len(), 2);
            assert!(
                table
                    .full_at
                    .contains_key(&ClientKey::of(ip("203.0.113.1")))
            );
            assert!(
                !table
                    .full_at
                    .contains_key(&ClientKey::of(ip("203.0.113.2")))
            );
            assert!(
                table
                    .full_at
                    .contains_key(&ClientKey::of(ip("203.0.113.3")))
            );
        }
        // c got a bucket of its own, not the shared one.
        assert_eq!(limits.reveal(c), Ok(()));
        assert_eq!(limits.reveal(c), Err(RetryAfter(30)));
        // Eviction changed nothing for a: still half refilled.
        assert_eq!(limits.reveal(a), Ok(()));
        assert_eq!(limits.reveal(a), Err(RetryAfter(30)));
        // b lost only an entry that said "full".
        advance(60).await;
        assert_eq!(limits.reveal(b), Ok(()));
        assert_eq!(limits.reveal(b), Ok(()));
        assert_eq!(limits.reveal(b), Err(RetryAfter(30)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_table_is_swept_at_most_once_a_second() {
        // 60 per minute: a bucket is idle again one second after one reveal.
        let limits = RateLimits::with_table_size(0, 60, 1);
        let holds = |text| {
            let table = lock(&limits.reveals.table);
            assert_eq!(table.full_at.len(), 1);
            table.full_at.contains_key(&ClientKey::of(ip(text)))
        };
        assert_eq!(limits.reveal(known("203.0.113.1")), Ok(()));

        // First sweep: .1 is still refilling, so .2 goes to the overflow bucket.
        tokio::time::advance(Duration::from_millis(500)).await;
        let first_sweep = Instant::now();
        assert_eq!(limits.reveal(known("203.0.113.2")), Ok(()));
        assert_eq!(lock(&limits.reveals.table).swept, Some(first_sweep));
        assert!(holds("203.0.113.1"));

        // .1 is idle now, but the table was swept 0.6 s ago: no second scan.
        tokio::time::advance(Duration::from_millis(600)).await;
        assert_eq!(limits.reveal(known("203.0.113.3")), Ok(()));
        assert_eq!(lock(&limits.reveals.table).swept, Some(first_sweep));
        assert!(holds("203.0.113.1"));

        // A full second after the first sweep the idle bucket makes room.
        tokio::time::advance(Duration::from_millis(400)).await;
        assert_eq!(limits.reveal(known("203.0.113.4")), Ok(()));
        assert_eq!(lock(&limits.reveals.table).swept, Some(Instant::now()));
        assert!(holds("203.0.113.4"));
    }

    #[tokio::test(start_paused = true)]
    async fn refunds_return_to_the_bucket_that_was_charged() {
        let limits = RateLimits::with_table_size(256 * KIB, 0, 1);
        let (a, b) = (known("203.0.113.1"), known("203.0.113.2"));
        limits.reserve_upload(a, 64 * KIB).unwrap().keep();

        // b is charged in the overflow bucket and refunded there.
        let reservation = limits.reserve_upload(b, 256 * KIB).unwrap();
        assert!(limits.reserve_upload(b, 64 * KIB).is_err());
        drop(reservation);
        limits.reserve_upload(b, 256 * KIB).unwrap().keep();
        assert!(limits.reserve_upload(b, 64 * KIB).is_err());

        // a kept its own bucket throughout.
        limits.reserve_upload(a, 192 * KIB).unwrap().keep();
        assert!(limits.reserve_upload(a, 64 * KIB).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn the_table_holds_one_hundred_thousand_clients() {
        assert_eq!(MAX_TRACKED_CLIENTS, 100_000);
        let limits = RateLimits::new(0, 1);
        let client = |n: u32| Client::Known(ClientKey::of(IpAddr::V4(Ipv4Addr::from(n))));
        for n in 0..100_000 {
            assert_eq!(limits.reveal(client(n)), Ok(()));
        }
        assert_eq!(lock(&limits.reveals.table).full_at.len(), 100_000);
        // The next two clients share the overflow bucket of one token.
        assert_eq!(limits.reveal(client(100_000)), Ok(()));
        assert_eq!(limits.reveal(client(100_001)), Err(RetryAfter(60)));
        assert_eq!(lock(&limits.reveals.table).full_at.len(), 100_000);

        // A minute later every bucket is idle, and one sweep clears them all.
        advance(60).await;
        assert_eq!(limits.reveal(client(100_001)), Ok(()));
        assert_eq!(lock(&limits.reveals.table).full_at.len(), 1);
    }

    // ----- per-client counters -----

    /// One client may hold an eighth of a listener's places, at least 8 and
    /// at most 64, and never more than the listener has: the table, written
    /// out a second time. The three listeners of a service with the default
    /// settings have 512, 64 and 16 places.
    #[test]
    fn one_client_may_hold_an_eighth_of_a_listeners_places() {
        for (places, cap) in [
            (512, 64),
            (64, 8),
            (16, 8),
            // Never more than the listener has: with eight places or fewer
            // the share is all of them.
            (0, 0),
            (1, 1),
            (2, 2),
            (5, 5),
            (7, 7),
            (8, 8),
            // Never less than eight where the listener has as many.
            (9, 8),
            (15, 8),
            (17, 8),
            (48, 8),
            (63, 8),
            (71, 8),
            // An eighth, rounded down.
            (72, 9),
            (79, 9),
            (80, 10),
            (100, 12),
            (256, 32),
            (511, 63),
            // And never more than 64, whatever the listener has.
            (513, 64),
            (520, 64),
            (4096, 64),
            (65_535, 64),
            (usize::MAX, 64),
        ] {
            assert_eq!(connections_per_client(places), cap, "{places} places");
        }
        for places in 0..=1024_usize {
            let cap = usize::try_from(connections_per_client(places)).unwrap();
            // Never more than the places, and never fewer than the smaller
            // of 8 and the places: what a browser needs, where the
            // listener has it.
            assert!(cap <= places, "{places} places");
            assert!(cap >= places.min(8), "{places} places");
            // Never more than an eighth of a listener of 64 places or more,
            // so that it takes eight addresses to fill one, and never more
            // than 64.
            assert!(places < 64 || cap * 8 <= places, "{places} places");
            assert!(cap <= 64, "{places} places");
        }
    }

    /// The counters of a listener hold each client to that share of its
    /// places, and the transfers of a client are capped at 4.
    #[test]
    fn the_caps_are_a_share_of_the_connections_and_4_transfers() {
        let client = known("203.0.113.7");
        let rows = [
            (512, 64),
            (72, 9),
            (64, 8),
            (16, 8),
            (8, 8),
            (5, 5),
            (1, 1),
            (65_535, 64),
        ];
        for (places, cap) in rows {
            let connections = ClientCounters::connections(places);
            let held: Vec<_> = (0..cap)
                .map(|_| connections.try_acquire(client).unwrap())
                .collect();
            assert!(connections.try_acquire(client).is_none(), "{places}");
            // Another client has a share of its own.
            assert!(connections.try_acquire(known("203.0.113.8")).is_some());
            drop(held);
            assert!(connections.try_acquire(client).is_some(), "{places}");
        }

        let transfers = ClientCounters::transfers();
        let held: Vec<_> = (0..4)
            .map(|_| transfers.try_acquire(client).unwrap())
            .collect();
        assert!(transfers.try_acquire(client).is_none());
        drop(held);
    }

    #[test]
    fn counters_release_on_drop_and_forget_idle_clients() {
        let counters = ClientCounters::new(2);
        let (a, b) = (known("203.0.113.1"), known("203.0.113.2"));
        let first = counters.try_acquire(a).unwrap();
        let second = counters.try_acquire(a).unwrap();
        assert!(counters.try_acquire(a).is_none());
        // A refusal neither counts nor leaves anything behind.
        assert!(counters.try_acquire(a).is_none());
        assert_eq!(
            lock(&counters.counts).get(&ClientKey::of(ip("203.0.113.1"))),
            Some(&2)
        );

        // Another client has its own count.
        let other = counters.try_acquire(b).unwrap();
        assert_eq!(lock(&counters.counts).len(), 2);

        drop(first);
        assert_eq!(
            lock(&counters.counts).get(&ClientKey::of(ip("203.0.113.1"))),
            Some(&1)
        );
        let third = counters.try_acquire(a).unwrap();
        assert!(counters.try_acquire(a).is_none());

        drop(second);
        drop(third);
        assert_eq!(lock(&counters.counts).len(), 1);
        drop(other);
        assert!(lock(&counters.counts).is_empty());
    }

    #[test]
    fn counters_key_ipv6_clients_by_network() {
        let counters = ClientCounters::new(1);
        let _held = counters.try_acquire(known("2001:db8::1")).unwrap();
        assert!(counters.try_acquire(known("2001:db8::2")).is_none());
        assert!(counters.try_acquire(known("2001:db8:0:1::2")).is_some());
    }

    #[test]
    fn unknown_clients_are_not_counted() {
        let counters = ClientCounters::new(1);
        let held: Vec<_> = (0..100)
            .map(|_| counters.try_acquire(Client::Unknown).unwrap())
            .collect();
        assert!(lock(&counters.counts).is_empty());
        drop(held);
        assert!(lock(&counters.counts).is_empty());
    }

    #[test]
    fn a_guard_outlives_its_counter_set() {
        let counters = ClientCounters::new(1);
        let guard = counters.try_acquire(known("203.0.113.7")).unwrap();
        let counts = Arc::clone(&counters.counts);
        drop(counters);
        assert_eq!(lock(&counts).len(), 1);
        drop(guard);
        assert!(lock(&counts).is_empty());
    }

    // ----- in-flight budget -----

    fn budget(upload: u64, reveal: u64, max_secret: u64) -> (Inflight, &'static Metrics) {
        let metrics: &'static Metrics = Box::leak(Box::new(Metrics::new()));
        (
            Inflight::with_metrics(upload, reveal, max_secret, metrics),
            metrics,
        )
    }

    fn gauge(metrics: &Metrics, direction: &str) -> u64 {
        let prefix = format!("secrets_transfer_inflight_bytes{{direction=\"{direction}\"}} ");
        let text = metrics.render();
        let line = text.lines().find(|line| line.starts_with(&prefix)).unwrap();
        line[prefix.len()..].parse().unwrap()
    }

    #[test]
    fn uploads_reserve_their_declared_length_and_never_wait() {
        let (inflight, metrics) = budget(100, 50, 30);
        let first = inflight.try_upload(60).unwrap();
        assert_eq!(first.bytes(), 60);
        assert_eq!(gauge(metrics, "upload"), 60);
        assert!(inflight.try_upload(41).is_none());
        let second = inflight.try_upload(40).unwrap();
        assert_eq!(gauge(metrics, "upload"), 100);
        assert!(inflight.try_upload(1).is_none());

        drop(first);
        assert_eq!(gauge(metrics, "upload"), 40);
        let third = inflight.try_upload(60).unwrap();
        drop(second);
        drop(third);
        assert_eq!(gauge(metrics, "upload"), 0);
        // More than the whole budget is refused outright.
        assert!(inflight.try_upload(101).is_none());
        assert!(inflight.try_upload(u64::MAX).is_none());
        assert!(inflight.try_upload(100).is_some());
        assert_eq!(gauge(metrics, "upload"), 0);
    }

    #[test]
    fn a_reveal_reserves_the_size_cap_and_is_trimmed_to_the_stored_size() {
        let (inflight, metrics) = budget(100, 50, 30);
        let mut first = inflight.try_reveal().unwrap();
        assert_eq!(first.bytes(), 30);
        assert_eq!(gauge(metrics, "reveal"), 30);
        // 20 bytes are left: not enough for another worst case.
        assert!(inflight.try_reveal().is_none());

        // The stored blob turns out to be 10 bytes.
        first.trim(10);
        assert_eq!(first.bytes(), 10);
        assert_eq!(gauge(metrics, "reveal"), 10);
        let mut second = inflight.try_reveal().unwrap();
        assert_eq!(gauge(metrics, "reveal"), 40);

        // Trimming never grows a permit, and trimming twice is harmless.
        second.trim(1000);
        assert_eq!(second.bytes(), 30);
        first.trim(10);
        first.trim(25);
        assert_eq!(first.bytes(), 10);
        assert_eq!(gauge(metrics, "reveal"), 40);

        second.trim(0);
        assert_eq!(second.bytes(), 0);
        assert_eq!(gauge(metrics, "reveal"), 10);
        drop(second);
        assert_eq!(gauge(metrics, "reveal"), 10);
        drop(first);
        assert_eq!(gauge(metrics, "reveal"), 0);
        assert_eq!(inflight.reveals.permits.available_permits(), 50);
    }

    #[test]
    fn uploads_and_reveals_have_separate_budgets() {
        let (inflight, metrics) = budget(40, 30, 30);
        let _upload = inflight.try_upload(40).unwrap();
        assert!(inflight.try_upload(1).is_none());
        let _reveal = inflight.try_reveal().unwrap();
        assert!(inflight.try_reveal().is_none());
        assert_eq!(gauge(metrics, "upload"), 40);
        assert_eq!(gauge(metrics, "reveal"), 30);
    }

    #[test]
    fn a_permit_holds_its_bytes_until_dropped_even_after_the_budget_is_gone() {
        let (inflight, metrics) = budget(10, 10, 10);
        let permit = inflight.try_reveal().unwrap();
        drop(inflight);
        assert_eq!(gauge(metrics, "reveal"), 10);
        drop(permit);
        assert_eq!(gauge(metrics, "reveal"), 0);
    }

    #[test]
    fn an_oversized_budget_is_clamped_instead_of_panicking() {
        let (inflight, _) = budget(u64::MAX, u64::MAX, 1024);
        assert!(inflight.try_upload(1024).is_some());
        assert!(inflight.try_reveal().is_some());
    }
}
