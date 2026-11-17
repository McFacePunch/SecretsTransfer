//! Core value types.
//!
//! A secret id is a capability: whoever holds it can read or destroy the item.
//! It exists only at the HTTP edge. Everything below the edge works with
//! [`StoreKey`] (a hash of the id), and log lines carry only [`ItemTag`] (a
//! short hash of that hash), so neither storage nor logs can give a link away.

use std::{fmt, num::NonZeroU8};

use aws_lc_rs::{digest, rand};
use serde::de::{Deserialize, Deserializer, Error, Visitor};

/// Domain separation for [`StoreKey`]. Part of the `st1` storage format:
/// changing it orphans every stored item.
const STORE_KEY_DOMAIN: &[u8] = b"secrets-transfer v1 store key\0";

/// Domain separation for [`ItemTag`], so a tag is not a prefix of the storage key.
const ITEM_TAG_DOMAIN: &[u8] = b"secrets-transfer v1 item tag\0";

/// The one message for every id that fails to parse. It never quotes the input.
const INVALID_ID: &str = "invalid secret id";

fn sha256(domain: &[u8], input: &[u8]) -> [u8; 32] {
    let mut context = digest::Context::new(&digest::SHA256);
    context.update(domain);
    context.update(input);
    let mut out = [0; 32];
    // A SHA-256 digest is exactly 32 bytes, so the zip covers `out` completely.
    for (to, from) in out.iter_mut().zip(context.finish().as_ref()) {
        *to = *from;
    }
    out
}

pub(crate) fn write_hex(out: &mut impl fmt::Write, bytes: &[u8]) -> fmt::Result {
    bytes.iter().try_for_each(|byte| write!(out, "{byte:02x}"))
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    // Writing to a `String` cannot fail.
    let _ = write_hex(&mut text, bytes);
    text
}

/// Lowercase only: an id has exactly one spelling, so it has exactly one hash.
fn hex_digit(character: u8) -> Option<u8> {
    match character {
        b'0'..=b'9' => Some(character - b'0'),
        b'a'..=b'f' => Some(character - b'a' + 10),
        _ => None,
    }
}

/// The system CSPRNG failed, so nothing was generated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RandomFailure;

impl fmt::Display for RandomFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the system random number generator failed")
    }
}

impl std::error::Error for RandomFailure {}

/// The capability that names one stored item: 16 random bytes, written as 32
/// lowercase hex characters.
///
/// It deliberately has no `Display` and no `Serialize`, and its `Debug` is
/// redacted, so an id cannot reach a log line, an error or a response by
/// accident. The only way out is [`SecretId::expose_hex`].
pub struct SecretId([u8; SecretId::BYTES]);

impl SecretId {
    const BYTES: usize = 16;

    /// A fresh id from the system CSPRNG.
    pub fn generate() -> Result<Self, RandomFailure> {
        let mut bytes = [0; Self::BYTES];
        rand::fill(&mut bytes).map_err(|_| RandomFailure)?;
        Ok(Self(bytes))
    }

    /// Accepts exactly 32 lowercase hex characters and nothing else.
    pub fn parse(text: &str) -> Option<Self> {
        let (pairs, rest) = text.as_bytes().as_chunks::<2>();
        if pairs.len() != Self::BYTES || !rest.is_empty() {
            return None;
        }
        let mut bytes = [0; Self::BYTES];
        for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
            *byte = (hex_digit(*high)? << 4) | hex_digit(*low)?;
        }
        Some(Self(bytes))
    }

    /// The id as text. Call this in exactly one place: the body of a
    /// successful create response.
    pub fn expose_hex(&self) -> String {
        hex(&self.0)
    }

    /// The key this item is stored under.
    pub fn store_key(&self) -> StoreKey {
        StoreKey(sha256(STORE_KEY_DOMAIN, &self.0))
    }
}

impl fmt::Debug for SecretId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretId(<redacted>)")
    }
}

impl<'de> Deserialize<'de> for SecretId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct IdVisitor;

        impl Visitor<'_> for IdVisitor {
            type Value = SecretId;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a secret id")
            }

            fn visit_str<E: Error>(self, text: &str) -> Result<SecretId, E> {
                SecretId::parse(text).ok_or_else(|| E::custom(INVALID_ID))
            }
        }

        // Every failure is replaced by one fixed message. serde's own type
        // errors quote the offending value, and here that value is a
        // capability or a near miss of one.
        deserializer
            .deserialize_str(IdVisitor)
            .map_err(|_| D::Error::custom(INVALID_ID))
    }
}

/// Where an item lives in the store: SHA-256 over a fixed prefix and the id.
///
/// The store never sees the id, so a dump of the store (or of its key space)
/// contains no working link.
///
/// The keys have an order because the memory store keeps its index sorted.
/// The order means nothing beyond that.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreKey([u8; 32]);

impl StoreKey {
    /// 64 lowercase hex characters, for building the Redis key. Not for logs:
    /// use [`StoreKey::item_tag`] there.
    pub fn hex(&self) -> String {
        hex(&self.0)
    }

    /// The loggable tag of this item.
    pub fn item_tag(&self) -> ItemTag {
        let [a, b, c, d, e, f, ..] = sha256(ITEM_TAG_DOMAIN, &self.0);
        ItemTag([a, b, c, d, e, f])
    }
}

impl fmt::Debug for StoreKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StoreKey(item={})", self.item_tag())
    }
}

/// Twelve hex characters that follow one item through its lifecycle in the
/// logs. This is the only per-item value that may ever be logged: it is a
/// one-way function of the storage key, so it opens nothing.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ItemTag([u8; 6]);

impl fmt::Display for ItemTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(f, &self.0)
    }
}

impl fmt::Debug for ItemTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ItemTag({self})")
    }
}

/// A finite number of reads: 1 to 254.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReadCount(NonZeroU8);

impl ReadCount {
    /// One read: the default, a one-time secret.
    pub const ONE: ReadCount = ReadCount(NonZeroU8::MIN);

    /// The largest finite count. 255 is taken by [`Reads::Unlimited`].
    pub const MAX: u8 = 254;

    pub fn new(count: u8) -> Option<Self> {
        if count > Self::MAX {
            return None;
        }
        NonZeroU8::new(count).map(Self)
    }

    pub fn get(self) -> u8 {
        self.0.get()
    }
}

/// How many reveals an item allows.
///
/// Stored as one byte: 1 to 254, or 255 for unlimited. Byte 0 is never
/// written and never valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reads {
    Limited(ReadCount),
    /// Any number of reveals until the item expires.
    Unlimited,
}

/// What one reveal does to a stored read counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Consumed {
    /// The stored byte is not a read count. Destroy the item and report it
    /// missing: a corrupt counter must never grant a read.
    Invalid,
    /// That was the last read: deliver the blob and delete the item.
    Last,
    /// Deliver the blob; this is what is left and what must now be stored.
    Left(Reads),
}

impl Reads {
    const UNLIMITED_BYTE: u8 = 255;
    const UNLIMITED_WORD: &'static str = "unlimited";

    /// The stored form.
    pub fn to_byte(self) -> u8 {
        match self {
            Reads::Limited(count) => count.get(),
            Reads::Unlimited => Self::UNLIMITED_BYTE,
        }
    }

    /// Decodes the stored form; `None` for the invalid byte 0.
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            Self::UNLIMITED_BYTE => Some(Reads::Unlimited),
            count => ReadCount::new(count).map(Reads::Limited),
        }
    }

    /// The `reads` query value: a decimal number from 1 to 254, or `unlimited`.
    pub fn parse(text: &str) -> Option<Self> {
        if text == Self::UNLIMITED_WORD {
            return Some(Reads::Unlimited);
        }
        // `u8::from_str` alone would also accept a leading `+`.
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        ReadCount::new(text.parse().ok()?).map(Reads::Limited)
    }

    /// The single rule for what a reveal does to the stored counter byte:
    /// delete at 1, decrement above 1, unlimited stays.
    ///
    /// Every store goes through here, so no backend can turn a spent or
    /// corrupt counter into more reads: a counter only ever goes down, and
    /// anything that is not a counter is [`Consumed::Invalid`].
    pub fn consume(stored: u8) -> Consumed {
        match stored {
            0 => Consumed::Invalid,
            1 => Consumed::Last,
            Self::UNLIMITED_BYTE => Consumed::Left(Reads::Unlimited),
            count => match ReadCount::new(count - 1) {
                Some(left) => Consumed::Left(Reads::Limited(left)),
                None => Consumed::Invalid,
            },
        }
    }
}

impl fmt::Display for Reads {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Reads::Limited(count) => write!(f, "{}", count.get()),
            Reads::Unlimited => f.write_str(Self::UNLIMITED_WORD),
        }
    }
}

/// Correlates one request's response header with its log line: 8 random
/// bytes, shown as 16 hex characters. It identifies nothing else.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RequestId([u8; 8]);

impl RequestId {
    /// A fresh id. If the CSPRNG fails the id is all zeros: a request id only
    /// labels log lines, and the same failure makes [`SecretId::generate`]
    /// return an error where it matters.
    pub fn generate() -> Self {
        let mut bytes = [0; 8];
        let _ = rand::fill(&mut bytes);
        Self(bytes)
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(f, &self.0)
    }
}

impl fmt::Debug for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RequestId({self})")
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    const ID_HEX: &str = "000102030405060708090a0b0c0d0e0f";

    fn is_lower_hex(text: &str, len: usize) -> bool {
        text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        id: SecretId,
    }

    #[test]
    fn generated_ids_are_32_lowercase_hex_and_differ() {
        let first = SecretId::generate().unwrap().expose_hex();
        let second = SecretId::generate().unwrap().expose_hex();
        assert!(is_lower_hex(&first, 32), "{first}");
        assert!(is_lower_hex(&second, 32), "{second}");
        assert_ne!(first, second);
    }

    #[test]
    fn id_round_trips_through_its_hex_form() {
        let id = SecretId::parse(ID_HEX).unwrap();
        assert_eq!(id.expose_hex(), ID_HEX);
        let generated = SecretId::generate().unwrap();
        let reparsed = SecretId::parse(&generated.expose_hex()).unwrap();
        assert_eq!(reparsed.store_key(), generated.store_key());
    }

    #[test]
    fn id_parse_accepts_only_32_lowercase_hex() {
        let rejected = [
            "",
            "0",
            "000102030405060708090a0b0c0d0e0",   // 31
            "000102030405060708090a0b0c0d0e0f0", // 33
            "000102030405060708090A0B0C0D0E0F",  // uppercase
            "000102030405060708090a0b0c0d0e0g",  // not hex
            " 00102030405060708090a0b0c0d0e0f",  // leading space
            "000102030405060708090a0b0c0d0e0 ",  // trailing space
            "0x0102030405060708090a0b0c0d0e0f",
            "+00102030405060708090a0b0c0d0e0f",
            "00010203-0405-0607-0809-0a0b0c0d", // uuid-like, 32 bytes
            "ééééééééééééééééé",                // 34 bytes of non-ASCII
            "éééééééééééééééé",                 // exactly 32 bytes of non-ASCII
        ];
        for text in rejected {
            assert!(SecretId::parse(text).is_none(), "accepted {text:?}");
        }
        assert!(SecretId::parse("ffffffffffffffffffffffffffffffff").is_some());
    }

    #[test]
    fn id_debug_is_redacted() {
        let id = SecretId::parse(ID_HEX).unwrap();
        assert_eq!(format!("{id:?}"), "SecretId(<redacted>)");
        assert_eq!(format!("{id:#?}"), "SecretId(<redacted>)");
        let body: Body = serde_json::from_str(&format!(r#"{{"id":"{ID_HEX}"}}"#)).unwrap();
        assert!(!format!("{body:?}").contains(ID_HEX));
    }

    /// Compiles only while `SecretId` implements neither `Display` nor
    /// `Serialize`. With either of them a second `Ambiguous` impl would apply
    /// to it, and the marker left open below could no longer be inferred.
    #[test]
    fn the_id_has_no_display_and_no_serialize() {
        trait Ambiguous<Marker> {
            fn check() {}
        }
        enum ViaDisplay {}
        enum ViaSerialize {}
        impl<T> Ambiguous<()> for T {}
        impl<T: fmt::Display> Ambiguous<ViaDisplay> for T {}
        impl<T: serde::Serialize> Ambiguous<ViaSerialize> for T {}

        let _: fn() = <SecretId as Ambiguous<_>>::check;
    }

    #[test]
    fn id_deserializes_from_a_json_string() {
        let body: Body = serde_json::from_str(&format!(r#"{{"id":"{ID_HEX}"}}"#)).unwrap();
        assert_eq!(body.id.expose_hex(), ID_HEX);
        // The same through an owned, non-borrowing source.
        let body: Body =
            serde_json::from_reader(format!(r#"{{"id":"{ID_HEX}"}}"#).as_bytes()).unwrap();
        assert_eq!(body.id.expose_hex(), ID_HEX);
    }

    #[test]
    fn id_deserialize_errors_never_echo_the_input() {
        // Each input carries a marker that must not come back in the error.
        let inputs = [
            r#"{"id":"CANARY0102030405060708090a0b0c0d"}"#, // 32 chars, not hex
            r#"{"id":"canary"}"#,
            r#"{"id":"000102030405060708090A0B0C0D0E0F"}"#, // uppercase
            r#"{"id":"000102030405060708090a0b0c0d0e0f00"}"#, // too long
            r#"{"id":31337421337}"#,
            r#"{"id":-31337421337}"#,
            r#"{"id":3.1337421337}"#,
            r#"{"id":true}"#,
            r#"{"id":null}"#,
            r#"{"id":["000102030405060708090a0b0c0d0e0f"]}"#,
            r#"{"id":{"canary":"000102030405060708090a0b0c0d0e0f"}}"#,
        ];
        let markers = [
            "CANARY",
            "canary",
            "0A0B0C",
            "0a0b0c",
            "31337",
            "1337421337",
            "true",
            "null",
        ];
        for input in inputs {
            let error = serde_json::from_str::<Body>(input).unwrap_err();
            let shown = format!("{error} {error:?}");
            assert!(shown.contains(INVALID_ID), "{input}: {shown}");
            for marker in markers {
                assert!(!shown.contains(marker), "{input}: leaked {marker}: {shown}");
            }
        }
    }

    #[test]
    fn store_key_matches_the_known_answer() {
        // Independently computed: SHA-256("secrets-transfer v1 store key\0" || id).
        let key = SecretId::parse(ID_HEX).unwrap().store_key();
        assert_eq!(
            key.hex(),
            "188582a916ae0688bd62977c7d4ce99fec4477e95181cd19938818378817c235"
        );
        // And it is not the bare hash of the id.
        assert_ne!(
            key.hex(),
            "be45cb2605bf36bebde684841a28f0fd43c69850a3dce5fedba69928ee3a8991"
        );
    }

    #[test]
    fn item_tag_matches_the_known_answer_and_reveals_no_key_prefix() {
        // Independently computed: SHA-256("secrets-transfer v1 item tag\0" || store key)[..6].
        let key = SecretId::parse(ID_HEX).unwrap().store_key();
        let tag = key.item_tag().to_string();
        assert_eq!(tag, "afd7f3e19279");
        assert!(!key.hex().contains(&tag));
        assert_eq!(format!("{:?}", key.item_tag()), "ItemTag(afd7f3e19279)");
    }

    #[test]
    fn store_key_debug_shows_only_the_item_tag() {
        let key = SecretId::parse(ID_HEX).unwrap().store_key();
        let shown = format!("{key:?}");
        assert_eq!(shown, "StoreKey(item=afd7f3e19279)");
        assert!(!shown.contains(&key.hex()[..16]));
    }

    #[test]
    fn different_ids_get_different_keys_and_tags() {
        let a = SecretId::parse(ID_HEX).unwrap().store_key();
        let b = SecretId::parse("000102030405060708090a0b0c0d0e10")
            .unwrap()
            .store_key();
        assert_ne!(a, b);
        assert_ne!(a.item_tag(), b.item_tag());
    }

    #[test]
    fn read_count_is_1_to_254() {
        assert!(ReadCount::new(0).is_none());
        assert_eq!(ReadCount::new(1).unwrap().get(), 1);
        assert_eq!(ReadCount::new(1), Some(ReadCount::ONE));
        assert_eq!(ReadCount::new(254).unwrap().get(), 254);
        assert!(ReadCount::new(255).is_none());
        assert!(ReadCount::new(2).unwrap() < ReadCount::new(3).unwrap());
    }

    #[test]
    fn reads_byte_encoding() {
        assert_eq!(Reads::from_byte(0), None);
        assert_eq!(Reads::from_byte(255), Some(Reads::Unlimited));
        assert_eq!(Reads::Unlimited.to_byte(), 255);
        for byte in 1..=254u8 {
            let reads = Reads::from_byte(byte).unwrap();
            assert_eq!(reads, Reads::Limited(ReadCount::new(byte).unwrap()));
            assert_eq!(reads.to_byte(), byte);
        }
    }

    #[test]
    fn reads_parse_from_the_query_value() {
        let limited = |count| Some(Reads::Limited(ReadCount::new(count).unwrap()));
        assert_eq!(Reads::parse("1"), limited(1));
        assert_eq!(Reads::parse("100"), limited(100));
        assert_eq!(Reads::parse("254"), limited(254));
        assert_eq!(Reads::parse("007"), limited(7));
        assert_eq!(Reads::parse("unlimited"), Some(Reads::Unlimited));
        for text in [
            "",
            "0",
            "255",
            "256",
            "99999999999999999999",
            "+1",
            "-1",
            "1.0",
            " 1",
            "1 ",
            "0x1",
            "one",
            "Unlimited",
            "UNLIMITED",
            "unlimited ",
            "١", // a non-ASCII digit
        ] {
            assert_eq!(Reads::parse(text), None, "accepted {text:?}");
        }
    }

    #[test]
    fn reads_display_is_the_inverse_of_parse() {
        for text in ["1", "42", "254", "unlimited"] {
            assert_eq!(Reads::parse(text).unwrap().to_string(), text);
        }
    }

    #[test]
    fn consume_covers_every_stored_byte() {
        assert_eq!(Reads::consume(0), Consumed::Invalid);
        assert_eq!(Reads::consume(1), Consumed::Last);
        assert_eq!(Reads::consume(255), Consumed::Left(Reads::Unlimited));
        for stored in 2..=254u8 {
            let Consumed::Left(left) = Reads::consume(stored) else {
                panic!("byte {stored} did not leave reads");
            };
            // One fewer, never unlimited, never the invalid byte.
            assert_eq!(left.to_byte(), stored - 1);
            assert_ne!(left, Reads::Unlimited);
        }
    }

    #[test]
    fn a_limited_counter_reaches_zero_reads_in_exactly_n_steps() {
        for start in [1u8, 2, 3, 100, 254] {
            let mut stored = start;
            let mut delivered = 0u32;
            loop {
                match Reads::consume(stored) {
                    Consumed::Last => {
                        delivered += 1;
                        break;
                    }
                    Consumed::Left(left) => {
                        delivered += 1;
                        stored = left.to_byte();
                    }
                    Consumed::Invalid => panic!("counter became invalid"),
                }
            }
            assert_eq!(delivered, u32::from(start));
        }
    }

    #[test]
    fn request_ids_are_16_hex_and_differ() {
        let first = RequestId::generate();
        let second = RequestId::generate();
        assert!(is_lower_hex(&first.to_string(), 16));
        assert_ne!(first, second);
        assert_eq!(format!("{first:?}"), format!("RequestId({first})"));
    }
}
