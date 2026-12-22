#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
//! Log hygiene: nothing that a client sends reaches the log, and nothing
//! that names a secret.
//!
//! The service runs here as it does in production: the accept loop of
//! `server::serve_with_client_cap` over the router of `app::router`, on a
//! loopback socket, spoken to in raw HTTP/1.1, with every client held to its
//! share of the listener's connections. Its log goes through the production
//! formatter into a buffer. The subscriber is installed for the whole
//! process and admits every target down to TRACE, which is more than
//! production lets through: a line of a dependency would show up here as
//! well.
//!
//! The test puts a canary, a marker that occurs nowhere else, into every
//! place of a request that a client controls, and into the settings. It then
//! drives every route, and every refusal that a client can cause over a
//! socket without waiting for a deadline, and it holds connections that
//! make no request until the listener lets go of them. At the end the
//! service runs with a certificate of its own, and what must stay out of the
//! log then is the two files: where they are, what is in them, and what is
//! in the damaged ones that the reloader is made to find. The log is held to
//! three rules:
//!
//! - every event that those requests must cause was logged, so the test
//!   cannot pass because nothing was written;
//! - every line is one flat JSON object with allow-listed field names;
//! - no canary and no id of a stored secret is in any line: not as it is,
//!   not in another letter case, not as hex, not as the decimal numbers of
//!   its bytes, not as the one whole number that the bytes of an id are,
//!   not as base64 in either alphabet at any alignment, not
//!   percent-encoded, not broken up by punctuation, and not cut down to a
//!   piece of it.
//!
//! The log is not all that a service gives out. Whoever can reach the
//! listener of its metrics reads what it has counted, and that listener
//! asks for no login. So the metrics of the run are held to the third rule
//! as well, as they are rendered when all of it is over.
//!
//! A second run has a Redis or Valkey server for its store, the one that
//! `TEST_REDIS_URL` names, and holds its log and its metrics to the same
//! rules. What must stay out of them there is the URL of the server: the
//! user name and the password above all, of the server as it is and of a
//! login that the server refuses. That run has a process of its own, so
//! that everything which the process writes to its standard error can be
//! held to the third rule as well. Without the variable the run says in one
//! line that it was skipped, and where `CI` is set that is a failure.

mod hidden;

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write as _},
    net::SocketAddr,
    os::unix::fs::DirBuilderExt as _,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use aws_lc_rs::digest;
use hidden::{
    Hidden, PIECE, STANDARD, URL_SAFE, base64, decimal, found_in, hex, pem_body, percent_encoded,
    squeezed, unhex, whole_number,
};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use secrets_transfer::{
    app::{AppState, router},
    assets,
    config::{Config, ConfigError, TlsFiles},
    server::{ClientCap, Limits, TlsConfig, serve_with_client_cap},
    store::{MemoryStore, RedisStore, Store, Unfit, memory::CHUNK_BYTES},
    telemetry::{self, LOG_KEYS, StoreWarning},
    tls::{self, Reloader},
};
use serde_json::{Map, Value};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    sync::{Notify, oneshot},
    task::JoinHandle,
};
use tokio_rustls::TlsConnector;

/// No step below takes a second. This only keeps a broken one from hanging
/// the test run.
const PATIENCE: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------
// What must stay out of the log
// ---------------------------------------------------------------------------

/// The canaries and ids of one test run.
#[derive(Default)]
struct Secrets(Vec<Hidden>);

impl Secrets {
    fn hide(&mut self, place: &str, bytes: Vec<u8>) {
        assert!(bytes.len() >= PIECE, "{place}: too short to be told apart");
        self.0.push(Hidden {
            place: place.to_owned(),
            bytes,
        });
    }

    /// A canary for `place`: 32 letters and digits that look random and are
    /// the same on every run, so that a failure can be repeated.
    fn canary(&mut self, place: &str) -> String {
        assert!(
            self.0.iter().all(|hidden| hidden.place != place),
            "{place} has a canary already"
        );
        let seed = digest::digest(&digest::SHA256, format!("canary for {place}").as_bytes());
        let letters = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        let text: String = seed
            .as_ref()
            .iter()
            .map(|byte| char::from(letters[usize::from(*byte) % letters.len()]))
            .collect();
        self.hide(place, text.clone().into_bytes());
        text
    }

    /// A canary that has the shape of an id: 32 lowercase hex characters.
    fn id_shaped_canary(&mut self, place: &str) -> String {
        let seed = digest::digest(&digest::SHA256, format!("id for {place}").as_bytes());
        let id = hex(&seed.as_ref()[..16]);
        self.id(place, &id);
        id
    }

    /// An id: neither its text nor the sixteen bytes it stands for may be
    /// logged in any form.
    fn id(&mut self, place: &str, id: &str) {
        assert_eq!(id.len(), 32, "{place}");
        self.hide(place, id.as_bytes().to_vec());
        self.hide(&format!("the bytes of {place}"), unhex(id));
    }
}

/// The search is what the test rests on, so it is tried on values that are
/// known to be there, in every form, and on text that holds none.
#[test]
fn the_search_finds_a_hidden_value_in_every_form() {
    // RFC 4648, section 10, without the padding.
    for (bytes, encoded) in [
        ("", ""),
        ("f", "Zg"),
        ("fo", "Zm8"),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg"),
        ("fooba", "Zm9vYmE"),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64(bytes.as_bytes(), STANDARD), encoded);
    }
    assert_eq!(base64(&[0xfb, 0xff, 0xbf], STANDARD), "+/+/");
    assert_eq!(base64(&[0xfb, 0xff, 0xbf], URL_SAFE), "-_-_");
    assert_eq!(unhex("000fa0ff"), [0x00, 0x0f, 0xa0, 0xff]);
    assert_eq!(hex(&[0x00, 0x0f, 0xa0, 0xff]), "000fa0ff");

    let mut secrets = Secrets::default();
    let canary = secrets.canary("a header");
    let id = secrets.id_shaped_canary("an id");
    assert_eq!(canary.len(), 32);
    assert!(canary.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    assert_ne!(canary, Secrets::default().canary("another header"));
    assert_eq!(id.len(), 32);
    assert!(
        id.bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );
    let hidden = &secrets.0;
    let found = |text: &str| found_in(text, hidden);

    // A log that holds none of them, though it holds much that looks alike.
    let innocent = r#"{"timestamp":"2026-11-15T08:12:34.123456Z","level":"INFO","event":"request","request_id":"597f15378d2359e9","item":"0f1e2d3c4b5a","assets_sha256":"f9c6f871e41c80bab96432490ecf6d465f88fe9a99121b0d474053d8b41b0b96","client":"127.0.0.1"}"#;
    assert_eq!(found(innocent), [] as [&str; 0]);

    let line = |value: &str| format!(r#"{{"event":"request","leak":"{value}"}}"#);
    // As it is, in another case, and cut down to a piece from its start,
    // its middle or its end.
    assert_eq!(found(&line(&canary)), ["a header (as it is)"]);
    assert_eq!(
        found(&line(&canary.to_lowercase())),
        ["a header (as it is)"]
    );
    for piece in [&canary[..12], &canary[..15], &canary[13..31], &canary[20..]] {
        assert_eq!(found(&line(piece)), ["a header (as it is)"], "{piece}");
    }
    // A piece that is too short to mean anything is not reported.
    assert_eq!(found(&line(&canary[..11])), [] as [&str; 0]);
    // What is reported is where a value was put and the form that it was
    // found in, and never the value.
    assert!(!found(&line(&canary)).concat().contains(&canary[..PIECE]));
    // Broken up by something that is neither a letter nor a digit.
    let dashed: Vec<&str> = (0..canary.len())
        .step_by(4)
        .map(|at| &canary[at..at + 4])
        .collect();
    assert_eq!(found(&line(&dashed.join("-"))), ["a header (as it is)"]);
    // In hex, in either case, and percent-encoded.
    assert_eq!(found(&line(&hex(canary.as_bytes()))), ["a header (in hex)"]);
    assert_eq!(
        found(&line(&hex(canary.as_bytes()).to_uppercase())),
        ["a header (in hex)"]
    );
    let every_byte_encoded: String = canary.bytes().map(|byte| format!("%{byte:02X}")).collect();
    assert_eq!(found(&line(&every_byte_encoded)), ["a header (in hex)"]);
    // The way bytes are formatted for debugging: as numbers.
    assert_eq!(
        found(&line(&format!("{:?}", canary.as_bytes()))),
        ["a header (as decimal numbers)"]
    );
    assert_eq!(
        found(&line(&format!("{:02x?}", &canary.as_bytes()[..10]))),
        ["a header (in hex)"]
    );
    // In base64, wherever it stands within what was encoded.
    for before in ["", "x", "xy", "xyz", "Cookie: session="] {
        let wrapped = format!("{before}{canary}; path=/");
        for (alphabet, form) in [
            (STANDARD, "a header (in base64)"),
            (URL_SAFE, "a header (in URL-safe base64)"),
        ] {
            let encoded = base64(wrapped.as_bytes(), alphabet);
            let found = found(&line(&encoded));
            assert!(found.contains(&form.to_owned()), "{before:?}: {found:?}");
        }
    }

    // An id is looked for as its text and as the bytes it stands for.
    assert_eq!(
        found(&line(&id)),
        ["an id (as it is)", "the bytes of an id (in hex)"]
    );
    assert_eq!(
        found(&line(&id.to_uppercase())),
        ["an id (as it is)", "the bytes of an id (in hex)"]
    );
    let in_base64 = found(&line(&base64(&unhex(&id), STANDARD)));
    assert!(in_base64.contains(&"the bytes of an id (in base64)".to_owned()));
    let in_base64 = found(&line(&base64(id.as_bytes(), URL_SAFE)));
    assert!(in_base64.contains(&"an id (in URL-safe base64)".to_owned()));
    // The first and the last twelve characters of an id are found, and so
    // is an id that is written like a UUID.
    let both = ["an id (as it is)", "the bytes of an id (in hex)"];
    assert_eq!(found(&line(&id[..12])), both);
    assert_eq!(found(&line(&id[20..])), both);
    assert_eq!(found(&line(&id[..11])), [] as [&str; 0]);
    let like_a_uuid = [&id[..8], &id[8..12], &id[12..16], &id[16..20], &id[20..]].join("-");
    assert_eq!(found(&line(&like_a_uuid)), both);
    // Its sixteen bytes, formatted for debugging, in decimal and in hex.
    let bytes = unhex(&id);
    assert_eq!(
        found(&line(&format!("{bytes:?}"))),
        ["the bytes of an id (as decimal numbers)"]
    );
    assert_eq!(found(&line(&format!("{bytes:02x?}"))), both);
    assert_eq!(found(&line(&format!("{bytes:02X?}"))), both);
    assert_eq!(decimal(&[0, 7, 42, 255]), "0742255");
    assert_eq!(squeezed("[De, AD]-%be:ef\n"), "deadbeef");

    // Sixteen bytes are also one whole number to a program that holds them
    // as that, read from the first byte on or from the last, and a number is
    // written in decimal: here by the formatter of the language itself.
    assert_eq!(whole_number([0x01, 0x00, 0xff].iter()), "65791");
    let number = u128::from_str_radix(&id, 16).unwrap();
    assert_eq!(
        found(&line(&number.to_string())),
        ["the bytes of an id (as one whole number)"]
    );
    assert_eq!(
        found(&line(&number.swap_bytes().to_string())),
        ["the bytes of an id (as one whole number, its last byte first)"]
    );
    // And so are eight. These values and their numbers are written out in
    // the test of the other search as well (`tests/e2e.mjs`), which has to
    // find the same, and to call it the same.
    let sixteen = "fedcba98765432100123456789abcdef";
    let eight = "8899aabbccddeeff";
    let numbers = [
        Hidden {
            place: "sixteen bytes".to_owned(),
            bytes: unhex(sixteen),
        },
        Hidden {
            place: "eight bytes".to_owned(),
            bytes: unhex(eight),
        },
    ];
    let found = |text: &str| found_in(text, &numbers);
    for (number, form) in [
        (
            "338770000845734292516042252062085074415",
            "sixteen bytes (as one whole number)",
        ),
        (
            "318753391026855559373308068574770420990",
            "sixteen bytes (as one whole number, its last byte first)",
        ),
        ("9843086184167632639", "eight bytes (as one whole number)"),
        (
            "18441921395520346504",
            "eight bytes (as one whole number, its last byte first)",
        ),
    ] {
        assert_eq!(found(&line(number)), [form]);
        // As a number stands in a line of JSON, and with its digits in
        // groups of three.
        assert_eq!(found(&format!(r#"{{"size":{number},"reads":1}}"#)), [form]);
        let groups = number.as_bytes().chunks(3);
        let groups: Vec<&str> = groups
            .map(|group| std::str::from_utf8(group).unwrap())
            .collect();
        assert_eq!(found(&line(&groups.join(","))), [form]);
        // By any twelve of its digits, and not by eleven.
        assert_eq!(found(&line(&number[..12])), [form]);
        assert_eq!(found(&line(&number[number.len() - 12..])), [form]);
        assert_eq!(found(&line(&number[..11])), [] as [&str; 0]);
    }
    // Eight bytes are hidden for the number that they are. Their hex has a
    // piece and is found, and so have the numbers of the single bytes
    // here; their base64 has none, and is not looked for.
    assert_eq!(found(&line(eight)), ["eight bytes (in hex)"]);
    assert_eq!(
        found(&line(&format!("{:?}", unhex(eight)))),
        ["eight bytes (as decimal numbers)"]
    );
    assert_eq!(
        found(&line(&base64(&unhex(eight), STANDARD))),
        [] as [&str; 0]
    );
    assert_eq!(found(innocent), [] as [&str; 0]);
    // Nor is their text, where eight bytes happen to be text: a name of
    // eight letters is not hidden by this.
    let letters = [Hidden {
        place: "eight letters".to_owned(),
        bytes: b"abcdefgh".to_vec(),
    }];
    assert_eq!(found_in(&line("abcdefgh"), &letters), [] as [&str; 0]);
    assert_eq!(
        found_in(&line(&hex(b"abcdefgh")), &letters),
        ["eight letters (in hex)"]
    );
    // A number of fewer digits than a piece has is not looked for: such a
    // number is in any line. Here it is 2164392959, the first byte first.
    let small = [Hidden {
        place: "a small number".to_owned(),
        bytes: unhex("000000000000000000000000810203ff"),
    }];
    assert_eq!(whole_number(small[0].bytes.iter()), "2164392959");
    assert_eq!(found_in(&line("2164392959"), &small), [] as [&str; 0]);
    assert_eq!(
        found_in(&line("338968766600981323716796789322147692544"), &small),
        ["a small number (as one whole number, its last byte first)"]
    );

    // What stands in a URL is percent-encoded there: a password with a
    // character in it that a URL has another use for, above all. It is
    // found as it is, and as a URL spells it, in either case of the hex.
    assert_eq!(percent_encoded(b"Az09-._~"), "Az09-._~");
    assert_eq!(
        percent_encoded(b"a b@c:d/e?f#g%h"),
        "a%20b%40c%3Ad%2Fe%3Ff%23g%25h"
    );
    assert_eq!(percent_encoded("\u{e9}\n".as_bytes()), "%C3%A9%0A");
    let password = "p@ss:w/rd?of#a%server&more=+ok";
    let hidden = [Hidden {
        place: "a password".to_owned(),
        bytes: password.as_bytes().to_vec(),
    }];
    let found = |text: &str| found_in(text, &hidden);
    let encoded = percent_encoded(password.as_bytes());
    assert_eq!(encoded, "p%40ss%3Aw%2Frd%3Fof%23a%25server%26more%3D%2Bok");
    assert_eq!(found(&line(&encoded)), ["a password (percent-encoded)"]);
    assert_eq!(
        found(&line(&encoded.to_lowercase())),
        ["a password (percent-encoded)"]
    );
    let in_a_url = format!("redis://the-user:{encoded}@valkey.internal:6379/0");
    assert_eq!(found(&line(&in_a_url)), ["a password (percent-encoded)"]);
    // A piece of it, from where it was cut off.
    assert_eq!(
        found(&line(&encoded[..20])),
        ["a password (percent-encoded)"]
    );
    assert_eq!(found(&line(&encoded[..9])), [] as [&str; 0]);
    // As it is, it is found as that: by its letters and digits, and by its
    // characters as they are written. No piece of twelve letters and digits
    // is the same in both spellings here, so each is found by its own.
    assert_eq!(
        found(&line(password)),
        ["a password (as it is)", "a password (as written)"]
    );
    // In another case it is the same by its letters and digits alone.
    assert_eq!(
        found(&line(&password.to_uppercase())),
        ["a password (as it is)"]
    );
    assert_eq!(found(innocent), [] as [&str; 0]);
    // Text of letters and digits is its own percent-encoding, and is found
    // as it is wherever it is written: it is not reported a second time
    // for either. Nor is what is no text at all.
    assert_eq!(
        found_in(&line(&canary), &secrets.0),
        ["a header (as it is)"]
    );
    assert!(std::str::from_utf8(&unhex(&id)).is_err());

    // Text is compared by its letters and digits, and some text has fewer
    // of them than a piece, or is not ASCII. Such text is found as it is
    // written, character for character, and by nothing else. One of the
    // texts is as long as a piece and no longer: the shortest that can be
    // found so. These texts are written out in the test of the other
    // search as well.
    let not_ascii = "p\u{e4}ssw\u{f6}rter f\u{fc}r die \u{dc}bergabe";
    let hide = |place: &str, text: &str| {
        [Hidden {
            place: place.to_owned(),
            bytes: text.as_bytes().to_vec(),
        }]
    };
    for (place, text) in [
        ("a text of punctuation and few letters", "--a-b-c-d-e-f--"),
        ("an address with dots", "198.51.100.11"),
        ("an address of twelve characters", "198.51.100.7"),
        ("a text that is not ASCII", not_ascii),
    ] {
        let hidden = hide(place, text);
        let found = |text: &str| found_in(text, &hidden);
        let as_written = [format!("{place} (as written)")];
        assert_eq!(found(&line(text)), as_written);
        // By any twelve of its characters, and not by eleven.
        let characters: Vec<char> = text.chars().collect();
        let run = |characters: &[char]| line(&characters.iter().collect::<String>());
        let last_twelve = &characters[characters.len() - 12..];
        assert_eq!(found(&run(&characters[..12])), as_written);
        assert_eq!(found(&run(last_twelve)), as_written);
        assert_eq!(found(&run(&characters[..11])), [] as [&str; 0]);
        assert_eq!(found(innocent), [] as [&str; 0]);
    }
    // Another address that begins with eleven of its characters is not it.
    let address = hide("an address with dots", "198.51.100.11");
    assert_eq!(found_in(&line("198.51.100.22"), &address), [] as [&str; 0]);
    // What is not ASCII is found percent-encoded as well, as a URL spells
    // its bytes.
    let encoded = "p%C3%A4ssw%C3%B6rter%20f%C3%BCr%20die%20%C3%9Cbergabe";
    assert_eq!(percent_encoded(not_ascii.as_bytes()), encoded);
    assert_eq!(
        found_in(&line(encoded), &hide("a text that is not ASCII", not_ascii)),
        ["a text that is not ASCII (percent-encoded)"]
    );
    // A text that is not ASCII can have the bytes of a piece in fewer
    // characters than a piece has. It is taken, and is not looked for as it
    // is written: it is found by its bytes alone, here as a URL spells
    // them. Nor is it refused, as the ten letters below are: the sixteen
    // bytes of an id are such a text once in a long while, and a search
    // that refused them would fail a test for no fault of the service.
    let short = "J\u{f6}rg M\u{fc}ller";
    let hidden = hide("a short text that is not ASCII", short);
    assert_eq!(found_in(&line(short), &hidden), [] as [&str; 0]);
    assert_eq!(
        found_in(&line("J%C3%B6rg%20M%C3%BCller"), &hidden),
        ["a short text that is not ASCII (percent-encoded)"]
    );
    // A text that is too short to be told apart is not passed over for
    // that: to hide ten letters is a fault of the test that does.
    let ten_letters = hide("ten letters", "abcdefghij");
    assert!(std::panic::catch_unwind(|| found_in(innocent, &ten_letters)).is_err());
}

// ---------------------------------------------------------------------------
// The log
// ---------------------------------------------------------------------------

/// What the production formatter wrote.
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

type Line = Map<String, Value>;

/// The name of the event that `line` reports. Every line of this crate has
/// one. A line without one is a line of somebody else's, which the log of
/// this service must not hold.
fn event_of(line: &Line) -> &str {
    line.get("event")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("a line that reports no event: {line:?}"))
}

/// The lines of a log, each of which has to be one JSON object.
fn lines_of(text: &str) -> Vec<Line> {
    assert!(text.is_empty() || text.ends_with('\n'));
    text.lines()
        .map(|line| {
            serde_json::from_str::<Line>(line)
                .unwrap_or_else(|_| panic!("not a JSON object: {line}"))
        })
        .collect()
}

impl Log {
    /// Sends every line of this process to a new buffer, whatever thread
    /// writes it. This can be done once in a process, which is why the whole
    /// run is one test.
    fn of_the_process() -> Self {
        let log = Self::default();
        let writer = log.clone();
        // Every target at TRACE, and a budget that suppresses nothing.
        let subscriber = telemetry::capture(move || writer.clone(), u32::MAX);
        tracing::subscriber::set_global_default(subscriber)
            .expect("no other logger is installed in this process");
        log
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).expect("the log is UTF-8")
    }

    fn lines(&self) -> Vec<Line> {
        lines_of(&self.text())
    }

    fn events(&self, event: &str) -> Vec<Line> {
        let mut lines = self.lines();
        lines.retain(|line| event_of(line) == event);
        lines
    }

    /// The names of the events that were logged so far.
    fn names(&self) -> BTreeSet<String> {
        let lines = self.lines();
        lines.iter().map(|line| event_of(line).to_owned()).collect()
    }

    /// The access-log line of the request that was answered last.
    fn last_request(&self) -> Line {
        self.events("request").pop().expect("a request was logged")
    }

    /// Waits until `holds` of the log. The line of a request is written
    /// before its answer is sent, but what a store task logs, and the line
    /// of a request that got no answer, come when they come.
    async fn until(&self, what: &str, holds: impl Fn(&Self) -> bool) {
        let waiting = async {
            while !holds(self) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(PATIENCE, waiting)
            .await
            .unwrap_or_else(|_| panic!("never logged: {what}\n{}", self.text()));
    }
}

// ---------------------------------------------------------------------------
// The metrics
// ---------------------------------------------------------------------------

/// How many requests the metrics of `exposition` count under `route`,
/// whatever became of them.
fn requests_counted(exposition: &str, route: &str) -> u64 {
    let series = format!("secrets_transfer_requests_total{{route=\"{route}\",");
    let counts = exposition.lines().filter(|line| line.starts_with(&series));
    counts
        .map(|line| line.rsplit_once(' ').unwrap().1.parse::<u64>().unwrap())
        .sum()
}

/// The metrics of this process as they are rendered now, which is what the
/// listener of `ST_METRICS_LISTEN` serves, held to the third rule: nothing
/// of `hidden` is in them, in any form.
///
/// `lines` is the log of the run. The metrics are those of the same run,
/// so the test cannot pass because nothing was counted: under each route
/// they count every request that the log has a line of. A failure says
/// which value was found and in which form, and shows nothing of the
/// metrics: the run with a server searches them for more, which must not
/// be printed on the way.
#[track_caller]
fn metrics_that_hold_none(lines: &[Line], hidden: &[Hidden]) -> String {
    let metrics = telemetry::metrics().render();
    let mut logged: BTreeMap<&str, u64> = BTreeMap::new();
    for line in lines.iter().filter(|line| event_of(line) == "request") {
        *logged.entry(line["route"].as_str().unwrap()).or_default() += 1;
    }
    assert!(!logged.is_empty());
    for (route, requests) in logged {
        assert!(requests_counted(&metrics, route) >= requests, "{route}");
    }
    let leaked = found_in(&metrics, hidden);
    assert!(leaked.is_empty(), "the metrics hold {leaked:?}");
    metrics
}

// ---------------------------------------------------------------------------
// The service and its clients
// ---------------------------------------------------------------------------

/// One instance of the service on a loopback port of its own.
struct Instance {
    address: SocketAddr,
    state: Arc<AppState>,
    stop: oneshot::Sender<()>,
    served: JoinHandle<()>,
}

impl Instance {
    /// An instance that is spoken to in plain HTTP.
    async fn start(settings: &[(&str, &str)]) -> Self {
        Self::start_with(settings, None).await
    }

    /// An instance that serves with the certificate of `tls`, if that is one.
    /// Its store is the memory store, opened as the service opens its
    /// store, and with the warning of it that the service writes then.
    async fn start_with(settings: &[(&str, &str)], tls: Option<TlsConfig>) -> Self {
        let config = Config::load(None, settings.iter().copied()).unwrap();
        let Ok((store, warnings)) = Store::open(&config).await else {
            panic!("a memory store is there as soon as it is made");
        };
        assert_eq!(warnings, [StoreWarning::LostOnRestart]);
        warnings.into_iter().for_each(telemetry::store_warning);
        Self::serving(config, store, tls).await
    }

    /// An instance with these settings and this store.
    async fn serving(config: Config, store: Store, tls: Option<TlsConfig>) -> Self {
        let limits = Limits::from_config(&config);
        Self::serving_within(config, store, tls, limits).await
    }

    /// The same, with `limits` in the place of those that the settings
    /// make: for the one step that has to see a time limit run out, and
    /// cannot wait for as long as the service gives a client.
    async fn serving_within(
        config: Config,
        store: Store,
        tls: Option<TlsConfig>,
        limits: Limits,
    ) -> Self {
        // What the service tells its listener of its clients.
        let proxies = config.trusted_proxies.clone();
        let logging = config.client_logging();
        let state = AppState::new(config, store);
        let clients = ClientCap {
            proxies,
            connections: state.connections(),
            logging,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let app = router(Arc::clone(&state));
        let stopped = async move {
            let _ = stopped.await;
        };
        let served = tokio::spawn(serve_with_client_cap(
            listener, app, tls, clients, limits, stopped,
        ));
        Self {
            address,
            state,
            stop,
            served,
        }
    }

    /// Sends `request` whole and returns what came back.
    async fn send(&self, request: &[u8]) -> Wire {
        let mut stream = TcpStream::connect(self.address).await.unwrap();
        stream.write_all(request).await.unwrap();
        Wire::read(&mut stream).await
    }

    /// The same over TLS, as `client`.
    async fn send_over(&self, client: &TlsConnector, request: &[u8]) -> Wire {
        let mut stream = handshake(client, self.address, "localhost")
            .await
            .expect("the client accepts the certificate that is served");
        stream.write_all(request).await.unwrap();
        Wire::read(&mut stream).await
    }

    /// Sends the head of an upload that waits to be asked for its body, and
    /// returns once the server has asked. It asks when the handler starts
    /// to read, so from then on the upload is admitted and in progress.
    async fn begin_upload(&self, head: &[u8]) -> TcpStream {
        let mut stream = TcpStream::connect(self.address).await.unwrap();
        stream.write_all(head).await.unwrap();
        let mut interim = [0_u8; 25];
        tokio::time::timeout(PATIENCE, stream.read_exact(&mut interim))
            .await
            .expect("the server asks for the body")
            .unwrap();
        assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
        stream
    }

    /// Stops the listener and waits for every connection to end, so that
    /// every request has written its line.
    async fn stop(self) {
        self.stop.send(()).unwrap();
        tokio::time::timeout(PATIENCE, self.served)
            .await
            .expect("the instance drains")
            .unwrap();
    }
}

/// What came back on a connection, up to its end.
struct Wire {
    status: u16,
    /// The header lines, in lower case.
    head: String,
    body: Vec<u8>,
}

impl Wire {
    /// Reads until the server closes the connection, which it does after
    /// every response.
    async fn read(stream: &mut (impl AsyncRead + Unpin)) -> Self {
        let mut received = Vec::new();
        tokio::time::timeout(PATIENCE, stream.read_to_end(&mut received))
            .await
            .expect("the server answers")
            .unwrap();
        let end = received
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("a complete response head");
        let head = String::from_utf8(received[..end].to_vec())
            .unwrap()
            .to_lowercase();
        let status = head
            .strip_prefix("http/1.1 ")
            .and_then(|rest| rest.get(..3))
            .expect("a status line")
            .parse()
            .unwrap();
        Self {
            status,
            head,
            body: received[end + 4..].to_vec(),
        }
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.head
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
    }

    /// The id that a create answered with.
    #[track_caller]
    fn id(&self) -> String {
        assert_eq!(self.status, 201);
        let body: Value = serde_json::from_slice(&self.body).unwrap();
        body["id"].as_str().unwrap().to_owned()
    }

    /// The answer is the API's refusal `code` and nothing else.
    #[track_caller]
    fn assert_error(&self, status: u16, code: &str) {
        assert_eq!(
            (self.status, String::from_utf8_lossy(&self.body).as_ref()),
            (status, format!(r#"{{"error":"{code}"}}"#).as_str())
        );
    }
}

const OCTET_STREAM: &str = "Content-Type: application/octet-stream";
const JSON: &str = "Content-Type: application/json";
const CHUNKED: &str = "Transfer-Encoding: chunked";

/// The headers that every request of the test carries, whatever it is
/// about: each of them holds a canary, and none of them is the server's
/// business.
#[derive(Clone)]
struct Carrier(String);

impl Carrier {
    fn new(secrets: &mut Secrets) -> Self {
        let mut headers = String::new();
        for (name, before, place) in [
            ("Host", "", "the Host header"),
            ("User-Agent", "Mozilla/5.0 ", "the User-Agent header"),
            ("Cookie", "session=", "the Cookie header"),
            ("Authorization", "Bearer ", "the Authorization header"),
            ("Referer", "https://example.com/s#1.", "the Referer header"),
            ("Origin", "https://", "the Origin header"),
            ("Accept-Language", "", "the Accept-Language header"),
            ("X-Api-Key", "", "the value of a header of the client's own"),
        ] {
            let canary = secrets.canary(place);
            headers.push_str(&format!("{name}: {before}{canary}\r\n"));
        }
        let name = secrets.canary("the name of a header of the client's own");
        headers.push_str(&format!("X-{name}: 1\r\n"));
        Self(headers)
    }

    /// The same headers and `line` as one more.
    fn with(&self, line: &str) -> Self {
        Self(format!("{}{line}\r\n", self.0))
    }

    /// `method target` with the carried headers, the header lines of
    /// `more`, and `body` as it is. The request says nothing about its body
    /// that `more` does not say.
    fn request(&self, method: &str, target: &str, more: &[&str], body: &[u8]) -> Vec<u8> {
        let mut head = format!("{method} {target} HTTP/1.1\r\n{}", self.0);
        for line in more {
            head.push_str(line);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        let mut request = head.into_bytes();
        request.extend_from_slice(body);
        request
    }

    fn get(&self, target: &str) -> Vec<u8> {
        self.request("GET", target, &[], b"")
    }

    /// A POST to `target` whose head says `more` about `body`, true or not.
    fn post(&self, target: &str, more: &[&str], body: &[u8]) -> Vec<u8> {
        self.request("POST", target, more, body)
    }

    /// A create as a client sends it: `blob` with its type and its length.
    fn create(&self, query: &str, blob: &[u8]) -> Vec<u8> {
        let target = format!("/api/v1/secrets{query}");
        let length = format!("Content-Length: {}", blob.len());
        self.post(&target, &[OCTET_STREAM, &length], blob)
    }

    /// A reveal or a delete as a client sends it: `body` as JSON, with its
    /// length.
    fn ask(&self, target: &str, body: &str) -> Vec<u8> {
        let length = format!("Content-Length: {}", body.len());
        self.post(target, &[JSON, &length], body.as_bytes())
    }

    fn reveal(&self, id: &str) -> Vec<u8> {
        self.ask(REVEAL, &format!(r#"{{"id":"{id}"}}"#))
    }

    fn delete(&self, id: &str) -> Vec<u8> {
        self.ask(DELETE, &format!(r#"{{"id":"{id}"}}"#))
    }
}

const CREATE: &str = "/api/v1/secrets";
const REVEAL: &str = "/api/v1/secrets/reveal";
const DELETE: &str = "/api/v1/secrets/delete";

/// A blob of `len` bytes that the server accepts, with a canary in it.
fn blob(secrets: &mut Secrets, place: &str, len: usize) -> Vec<u8> {
    let canary = secrets.canary(place);
    let mut blob = vec![0x01];
    blob.extend_from_slice(canary.as_bytes());
    assert!(blob.len() <= len);
    blob.resize(len, 0x5a);
    blob
}

// ---------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------

/// Every event that the run below has to cause, and no event besides them
/// may be logged: a `panic`, a `store_error` or an `accept_error` would
/// mean that something went wrong on the way.
const EXPECTED_EVENTS: [&str; 14] = [
    "startup",
    "config_error",
    "request",
    "secret_created",
    "secret_revealed",
    "reveal_miss",
    "secret_deleted",
    "rate_limited",
    "connection_dropped",
    "store_full",
    "store_warning",
    "client_ip_unresolved",
    "tls_loaded",
    "tls_reload_failed",
];

/// Every refusal of the API that a client can cause over a socket without
/// waiting for a deadline. `timeout` is left to the tests that can stop the
/// clock, and `internal` to those that can break the store.
const EXPECTED_REFUSALS: [&str; 12] = [
    "bad_request",
    "forbidden",
    "create_not_allowed",
    "not_found",
    "method_not_allowed",
    "length_required",
    "too_large",
    "unsupported_media_type",
    "rate_limited",
    "busy",
    "unavailable",
    "storage_full",
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_a_client_sends_and_no_id_reaches_the_log() {
    let log = Log::of_the_process();
    let mut secrets = Secrets::default();
    let carrier = Carrier::new(&mut secrets);

    what_the_settings_put_into_a_line(&mut secrets);
    an_open_instance(&log, &carrier, &mut secrets).await;
    what_hyper_refuses_itself(&carrier, &mut secrets).await;
    connections_without_a_request(&log, &carrier, &mut secrets).await;
    rate_limits(&carrier, &mut secrets).await;
    a_full_store(&carrier, &mut secrets).await;
    behind_a_proxy(&log, &carrier, &mut secrets).await;
    with_a_certificate(&log, &carrier, &mut secrets).await;

    // What a store task logs comes after the answer that the test waited
    // for, so the last of those lines may still be on its way.
    let expected: BTreeSet<String> = EXPECTED_EVENTS.map(str::to_owned).into();
    let all_logged = |log: &Log| log.names().is_superset(&expected);
    log.until("every expected event", all_logged).await;
    // One reading of the log, for all three rules.
    let text = log.text();
    let lines = lines_of(&text);

    // Rule 1: every expected event was logged, and nothing else was.
    let logged: BTreeSet<String> = lines.iter().map(|line| event_of(line).to_owned()).collect();
    assert_eq!(logged, expected);
    // The lines are about the requests that were sent: every refusal is
    // among them, and every route under its fixed name.
    let requests = lines.iter().filter(|line| event_of(line) == "request");
    let requests: Vec<&Line> = requests.collect();
    let field = |name: &'static str| -> BTreeSet<&str> {
        let values = requests.iter().filter_map(|line| line.get(name)?.as_str());
        values.collect()
    };
    let mut refusals = field("error");
    // The request whose client went away may have had no answer at all.
    refusals.remove("cancelled");
    assert_eq!(refusals, BTreeSet::from(EXPECTED_REFUSALS));
    let routes = [
        "static",
        "unmatched",
        "/api/v1/config",
        CREATE,
        REVEAL,
        DELETE,
        "/healthz",
        "/readyz",
    ];
    assert_eq!(field("route"), BTreeSet::from(routes));

    // Rule 2: every line is one flat JSON object with allow-listed fields.
    for line in &lines {
        for (key, value) in line {
            assert!(LOG_KEYS.contains(&key.as_str()), "{key} is not allowed");
            let plain = value.is_string() || value.is_number() || value.is_boolean();
            assert!(plain, "{key} is not a plain value");
        }
        assert_eq!(line["target"], "secrets_transfer");
    }

    // Rule 3: no canary and no id is in any line, in any form.
    // About a hundred values: every step above hid at least one.
    let hidden = &secrets.0;
    assert!(hidden.len() > 80);
    let leaked = found_in(&text, hidden);
    assert!(leaked.is_empty(), "the log holds {leaked:?}\n{text}");
    // And none is in what the service has counted of all this.
    metrics_that_hold_none(&lines, hidden);
}

/// The settings are the operator's, and some of them are credentials or
/// say where credentials are. The two kinds of line that are made from
/// settings hold none of their text.
fn what_the_settings_put_into_a_line(secrets: &mut Secrets) {
    // Settings that are refused: the errors name the setting, never a value.
    let value = secrets.canary("a value in the config file");
    let no_name = secrets.canary("a line of the config file that names no setting");
    let name = secrets.canary("a name in the config file that is no setting's");
    let name = name.to_uppercase();
    let user = secrets.canary("the user name in a refused Redis URL");
    let password = secrets.canary("the password in a refused Redis URL");
    let file = format!(
        "ST_LISTEN={value}\n{no_name}={value}\nST_{name}=1\n\
         ST_REDIS_URL=redis://{user}:{password}@valkey.internal:6379/x\n"
    );
    let name = secrets.canary("a name in the environment that is no setting's");
    let value = secrets.canary("a value in the environment");
    let environment = [
        ("ST_MAX_SECRET_BYTES".to_owned(), value.clone()),
        (format!("ST_{}", name.to_uppercase()), value),
    ];
    let errors = Config::load(Some(&file), environment).unwrap_err();
    assert_eq!(errors.len(), 6);
    for error in &errors {
        error.log();
    }

    // Settings that are accepted: the startup line says what is in effect
    // in numbers, flags and fixed words.
    let certificate = secrets.canary("the path of the certificate");
    let key = secrets.canary("the path of the key");
    let origin = secrets.canary("the public origin");
    let user = secrets.canary("the user name in the Redis URL");
    let password = secrets.canary("the password in the Redis URL");
    let host = secrets.canary("the host in the Redis URL");
    let authority = secrets.canary("the path of the Redis CA");
    let settings = [
        ("ST_LISTEN", "0.0.0.0:443".to_owned()),
        ("ST_TLS_CERT", format!("/etc/{certificate}/fullchain.pem")),
        ("ST_TLS_KEY", format!("/etc/{key}/privkey.pem")),
        ("ST_HTTP_REDIRECT_LISTEN", "0.0.0.0:80".to_owned()),
        ("ST_PUBLIC_ORIGIN", format!("https://{origin}.example")),
        (
            "ST_REDIS_URL",
            format!("rediss://{user}:{password}@{host}.internal:6380/0"),
        ),
        ("ST_REDIS_CA_FILE", format!("/etc/{authority}/ca.pem")),
        ("ST_CONTACT", secrets.canary("the contact")),
    ];
    let config = Config::load(None, settings).unwrap();
    telemetry::startup(&config.startup(assets::manifest_sha256()));
}

/// An instance with the default settings, where the peer is the client:
/// every route, and every refusal that needs no special setting.
async fn an_open_instance(log: &Log, carrier: &Carrier, secrets: &mut Secrets) {
    let instance = Instance::start(&[]).await;
    // The peer is no proxy, so what it says about its address is ignored.
    let forwarded = secrets.canary("X-Forwarded-For from a peer that is no proxy");
    let carrier = carrier.with(&format!("X-Forwarded-For: {forwarded}, 192.0.2.99"));

    // ----- what is read -----
    for path in [
        "/",
        "/s",
        "/generate",
        "/about",
        "/robots.txt",
        "/favicon.ico",
        "/assets/app.css",
        "/assets/crypto.mjs",
        "/healthz",
        "/readyz",
        "/api/v1/config",
    ] {
        // A query is the client's text as well, and is never read here.
        let query = secrets.canary(&format!("the query of GET {path}"));
        let target = format!("{path}?{query}={query}&ttl={query}");
        let reply = instance.send(&carrier.get(&target)).await;
        assert_eq!(reply.status, 200, "{path}");
        let head = carrier.request("HEAD", &target, &[], b"");
        assert_eq!(instance.send(&head).await.status, 200, "{path}");
    }
    // Of those, only the settings are written: twice, by their fixed name.
    let line = log.last_request();
    assert_eq!(line["route"], "/api/v1/config");
    assert_eq!(line["method"], "HEAD");
    assert_eq!(line["client"], "127.0.0.1");
    assert_eq!(log.events("request").len(), 2);

    // ----- what is not there -----
    let page = secrets.canary("the path of a page that is not there");
    let target = format!("/{page}/{page}.html");
    let reply = instance.send(&carrier.get(&target)).await;
    assert_eq!(reply.status, 404);
    let html = Some("text/html; charset=utf-8");
    assert_eq!(reply.header("content-type"), html);
    assert_eq!(log.last_request()["route"], "unmatched");
    let path = secrets.canary("a path under /api/ that is not there");
    let query = secrets.canary("the query of a path that is not there");
    let target = format!("/api/v1/secrets/{path}?id={query}");
    let reply = instance.send(&carrier.get(&target)).await;
    reply.assert_error(404, "not_found");
    let id = secrets.canary("a body for a path that is not there");
    let request = carrier.ask(&target, &format!(r#"{{"id":"{id}"}}"#));
    let reply = instance.send(&request).await;
    reply.assert_error(404, "not_found");
    let line = log.last_request();
    assert_eq!(line["route"], "unmatched");
    assert_eq!(line["method"], "POST");

    // ----- another method -----
    let method = secrets.canary("the method");
    let request = carrier.request(&method, CREATE, &[], b"");
    let reply = instance.send(&request).await;
    reply.assert_error(405, "method_not_allowed");
    let line = log.last_request();
    assert_eq!(line["method"], "OTHER");
    assert_eq!(line["route"], CREATE);
    for (method, path) in [
        ("POST", "/"),
        ("PUT", "/assets/app.css"),
        ("DELETE", REVEAL),
        ("GET", DELETE),
        ("PATCH", "/healthz"),
        ("POST", "/readyz"),
    ] {
        let request = carrier.request(method, path, &[], b"");
        let reply = instance.send(&request).await;
        reply.assert_error(405, "method_not_allowed");
    }
    // A preflight, which is how a page of another site asks for permission.
    let asked = secrets.canary("Access-Control-Request-Headers");
    let asked = format!("Access-Control-Request-Headers: {asked}");
    let method = "Access-Control-Request-Method: POST";
    let preflight = carrier.request("OPTIONS", CREATE, &[method, &asked], b"");
    let reply = instance.send(&preflight).await;
    reply.assert_error(405, "method_not_allowed");

    // ----- create: refused by its head, and its body never sent -----
    let media_type = secrets.canary("the Content-Type of a create");
    let media_type = format!("Content-Type: text/{media_type}");
    let request = carrier.post(CREATE, &[&media_type, "Content-Length: 64"], b"");
    let reply = instance.send(&request).await;
    reply.assert_error(415, "unsupported_media_type");
    let request = carrier.post(CREATE, &[OCTET_STREAM], b"");
    let reply = instance.send(&request).await;
    reply.assert_error(411, "length_required");
    let chunk = secrets.canary("a chunked blob");
    let chunks = format!("20\r\n{chunk}\r\n0\r\n\r\n");
    let request = carrier.post(CREATE, &[OCTET_STREAM, CHUNKED], chunks.as_bytes());
    let reply = instance.send(&request).await;
    reply.assert_error(411, "length_required");
    let huge = "Content-Length: 99999999999";
    let request = carrier.post(CREATE, &[OCTET_STREAM, huge], b"");
    let reply = instance.send(&request).await;
    reply.assert_error(413, "too_large");

    // ----- create: refused after its body was read away -----
    let refused = blob(secrets, "a blob that is refused for its query", 1024);
    for (place, query) in [
        ("a lifetime that is no number", "?ttl={}"),
        ("a number of reads that is none", "?reads={}"),
        ("a parameter that there is none of", "?{}=1"),
        ("a second lifetime", "?ttl=600&ttl={}"),
        ("an encoded parameter", "?ttl=%36%30&x={}"),
    ] {
        let query = query.replace("{}", &secrets.canary(place));
        let reply = instance.send(&carrier.create(&query, &refused)).await;
        reply.assert_error(400, "bad_request");
        assert_eq!(log.last_request()["bytes_in"], 1024, "{place}");
    }
    // One byte less than the smallest blob there is.
    let reply = instance.send(&carrier.create("", &[0x01; 28])).await;
    reply.assert_error(400, "bad_request");
    let mut wrong_version = blob(secrets, "a blob of another version", 512);
    wrong_version[0] = 0x02;
    let reply = instance.send(&carrier.create("", &wrong_version)).await;
    reply.assert_error(400, "bad_request");

    // ----- create: a body that ends early -----
    let cut_short = blob(secrets, "a blob that is cut off", 4096);
    let declared = "Content-Length: 4096";
    let partial = carrier.post(CREATE, &[OCTET_STREAM, declared], &cut_short[..1000]);
    // The client says that it is done: the answer still reaches it.
    let mut stream = TcpStream::connect(instance.address).await.unwrap();
    stream.write_all(&partial).await.unwrap();
    stream.shutdown().await.unwrap();
    let reply = Wire::read(&mut stream).await;
    reply.assert_error(400, "bad_request");
    assert_eq!(log.last_request()["bytes_in"], 1000);
    // The client is gone altogether: there is nobody to answer, and the
    // request is logged all the same.
    let before = log.events("request").len();
    let mut stream = TcpStream::connect(instance.address).await.unwrap();
    stream.write_all(&partial).await.unwrap();
    drop(stream);
    let one_more = |log: &Log| log.events("request").len() > before;
    log.until("the request that was cut off", one_more).await;
    let line = log.last_request();
    assert_eq!(line["route"], CREATE);
    let refused_or_dropped =
        line.get("status") == Some(&400.into()) || line["error"] == "cancelled";
    assert!(refused_or_dropped, "{line:?}");

    // ----- a secret from its upload to its last read -----
    let content = blob(secrets, "a blob that is stored and read twice", 1053);
    let request = carrier.create("?ttl=600&reads=2", &content);
    let id = instance.send(&request).await.id();
    secrets.id("the id of a secret that is read twice", &id);
    for remaining in ["1", "0"] {
        let revealed = instance.send(&carrier.reveal(&id)).await;
        assert_eq!(revealed.status, 200);
        assert!(revealed.body == content);
        assert_eq!(revealed.header("x-reads-remaining"), Some(remaining));
    }
    // Gone: the id of a secret that was read is still an id.
    let reply = instance.send(&carrier.reveal(&id)).await;
    reply.assert_error(404, "not_found");

    // ----- reveal: what names nothing, and what is no request for an id -----
    let unknown = secrets.id_shaped_canary("an id that names nothing");
    let reply = instance.send(&carrier.reveal(&unknown)).await;
    reply.assert_error(404, "not_found");
    let malformed = secrets.canary("an id that is none");
    let reply = instance.send(&carrier.reveal(&malformed)).await;
    reply.assert_error(404, "not_found");
    let member = secrets.canary("a member that a reveal may not have");
    for body in [
        format!(r#"{{"id":"{unknown}","{member}":"{member}"}}"#),
        format!(r#"["{unknown}"]"#),
        format!(r#"{{"id":{{"{member}":1}}}}"#),
        format!(r#"{{"id":"{unknown}"#),
        secrets.canary("a body that is no JSON"),
    ] {
        let reply = instance.send(&carrier.ask(REVEAL, &body)).await;
        reply.assert_error(400, "bad_request");
    }
    let media_type = secrets.canary("the Content-Type of a reveal");
    let media_type = format!("Content-Type: text/{media_type}");
    let body = format!(r#"{{"id":"{unknown}"}}"#);
    let request = carrier.post(REVEAL, &[&media_type], body.as_bytes());
    let reply = instance.send(&request).await;
    reply.assert_error(415, "unsupported_media_type");
    // More than the 256 bytes that a request for an id may have: once with
    // its length declared, and once without.
    let long = secrets.canary("a body that is too long").repeat(10);
    let reply = instance.send(&carrier.ask(DELETE, &long)).await;
    reply.assert_error(413, "too_large");
    let chunks = format!("{:x}\r\n{long}\r\n0\r\n\r\n", long.len());
    let request = carrier.post(REVEAL, &[JSON, CHUNKED], chunks.as_bytes());
    let reply = instance.send(&request).await;
    reply.assert_error(413, "too_large");

    // ----- delete -----
    let content = blob(secrets, "a blob that is destroyed", 2048);
    let request = carrier.create("?reads=unlimited", &content);
    let id = instance.send(&request).await.id();
    secrets.id("the id of a secret that is destroyed", &id);
    let revealed = instance.send(&carrier.reveal(&id)).await;
    assert_eq!(revealed.header("x-reads-remaining"), Some("unlimited"));
    // Destroyed, destroyed again, and what never was: one answer.
    for id in [&id, &id, &unknown, &malformed] {
        let reply = instance.send(&carrier.delete(id)).await;
        assert_eq!((reply.status, reply.body.len()), (204, 0));
    }
    let reply = instance.send(&carrier.reveal(&id)).await;
    reply.assert_error(404, "not_found");

    // ----- requests from other sites -----
    let content = blob(secrets, "a blob that another site must not reach", 64);
    let id = instance.send(&carrier.create("", &content)).await.id();
    secrets.id("the id of a secret that another site asks for", &id);
    let site = secrets.canary("Sec-Fetch-Site");
    for site in ["cross-site", "same-site", site.as_str()] {
        let other = carrier.with(&format!("Sec-Fetch-Site: {site}"));
        let requests = [
            other.reveal(&id),
            other.delete(&id),
            other.create("", &content),
        ];
        for request in requests {
            let reply = instance.send(&request).await;
            reply.assert_error(403, "forbidden");
        }
    }
    // The same for a page that was loaded over plain HTTP under a name, by
    // what it says in `Origin`: here a second line of that header, beside
    // the one that every request of this test carries. Nothing of the name
    // or of the port is in any line.
    let name = secrets.canary("the host of an Origin that is refused");
    let port = secrets.canary("what stands in the place of a port in an Origin");
    for origin in [
        format!("http://{name}.example"),
        format!("HTTP://{name}:8080"),
        format!("http://localhost:{port}"),
        format!("http://127.0.0.1:8080@{name}"),
    ] {
        let other = carrier.with(&format!("Origin: {origin}"));
        let requests = [
            other.reveal(&id),
            other.delete(&id),
            other.create("", &content),
        ];
        for request in requests {
            let reply = instance.send(&request).await;
            reply.assert_error(403, "forbidden");
        }
    }
    // None of them used the read up or destroyed anything.
    let own_pages = carrier
        .with("Sec-Fetch-Site: same-origin")
        .with("Origin: http://127.0.0.1:8080");
    let revealed = instance.send(&own_pages.reveal(&id)).await;
    assert_eq!(revealed.status, 200);
    assert!(revealed.body == content);

    // ----- more transfers at once than one client may have -----
    let content = blob(secrets, "a blob of an upload that has to wait", 1024);
    let wait = "Expect: 100-continue";
    let head = carrier.post(CREATE, &[OCTET_STREAM, "Content-Length: 1024", wait], b"");
    let mut uploads = Vec::new();
    for _ in 0..4 {
        uploads.push(instance.begin_upload(&head).await);
    }
    // A fifth one has its body read away and is told to come back.
    let turned_away = blob(secrets, "a blob that finds the client busy", 1024);
    let reply = instance.send(&carrier.create("", &turned_away)).await;
    reply.assert_error(503, "busy");
    assert_eq!(reply.header("retry-after"), Some("2"));
    assert_eq!(log.last_request()["bytes_in"], 1024);
    // The four go through once their bodies arrive.
    for (number, mut upload) in uploads.into_iter().enumerate() {
        upload.write_all(&content).await.unwrap();
        let id = Wire::read(&mut upload).await.id();
        secrets.id(&format!("the id of upload {number} of four at once"), &id);
    }

    // ----- shutdown has begun -----
    instance.state.start_draining();
    let query = secrets.canary("the query of a readiness check that fails");
    let reply = instance
        .send(&carrier.get(&format!("/readyz?{query}")))
        .await;
    reply.assert_error(503, "unavailable");

    instance.stop().await;
}

/// Requests that never reach the application: hyper answers them itself,
/// and nothing of them is logged at all. They are counted, each under the
/// kind of what was wrong with it.
async fn what_hyper_refuses_itself(carrier: &Carrier, secrets: &mut Secrets) {
    let instance = Instance::start(&[]).await;

    // A request line that is none.
    let garbage = secrets.canary("a request line that is none");
    let request = format!("{garbage}\r\n\r\n");
    assert_eq!(instance.send(request.as_bytes()).await.status, 400);
    let path = secrets.canary("the path of a request in no known version");
    let request = format!("GET /{path} HTTP/9.9\r\nHost: test\r\n\r\n");
    assert_eq!(instance.send(request.as_bytes()).await.status, 400);
    let name = secrets.canary("a header line without a colon");
    let request = format!("GET / HTTP/1.1\r\n{name}\r\n\r\n");
    assert_eq!(instance.send(request.as_bytes()).await.status, 400);
    // A length that is no number.
    let length = secrets.canary("a Content-Length that is no number");
    let length = format!("Content-Length: {length}");
    let request = carrier.post(CREATE, &[OCTET_STREAM, &length], b"");
    assert_eq!(instance.send(&request).await.status, 400);

    // A head that has not ended when the 16 KiB that a head may have are
    // used up. It is sent to exactly that length: the server has then read
    // all of it, and the answer is not lost to a connection reset.
    let name = secrets.canary("the name of a header in an oversized head");
    let value = secrets.canary("the value of a header in an oversized head");
    let mut head = carrier.get("/");
    head.truncate(head.len() - 2);
    head.extend_from_slice(format!("X-{name}: ").as_bytes());
    while head.len() < 16 * 1024 {
        head.extend_from_slice(value.as_bytes());
    }
    head.truncate(16 * 1024);
    assert_eq!(instance.send(&head).await.status, 431);

    // Every connection has ended, and has been counted, when this returns.
    instance.stop().await;
    // Nothing else in this process sends what is no HTTP, so these counts
    // are those of the five requests above.
    let counted = |kind: &str| -> u64 {
        let series = format!("secrets_transfer_connections_failed_total{{kind=\"{kind}\"}} ");
        let metrics = telemetry::metrics().render();
        let line = metrics.lines().find(|line| line.starts_with(&series));
        line.unwrap()[series.len()..].parse().unwrap()
    };
    assert_eq!(counted("malformed"), 4);
    assert_eq!(counted("head_too_large"), 1);
}

/// Connections that never get as far as a request. A listener lets go of
/// them, and each has a line in the log for it: one that is turned away
/// because its client has as many as one client may have, and one whose
/// request head does not come in time. The line says why and from where,
/// and nothing of what the client had sent by then.
async fn connections_without_a_request(log: &Log, carrier: &Carrier, secrets: &mut Secrets) {
    let dropped = |log: &Log| log.events("connection_dropped");
    assert!(dropped(log).is_empty());
    // Sixteen connections at a time, of which one client may have eight.
    let settings = [("ST_MAX_CONNECTIONS", "16")];

    // Eight connections of this host that say nothing, and stay: the service
    // gives a head ten seconds. The ninth is closed as soon as it is taken,
    // without a byte.
    let instance = Instance::start(&settings).await;
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(TcpStream::connect(instance.address).await.unwrap());
    }
    let mut ninth = TcpStream::connect(instance.address).await.unwrap();
    let mut sent = Vec::new();
    tokio::time::timeout(PATIENCE, ninth.read_to_end(&mut sent))
        .await
        .expect("a client at its cap is turned away")
        .unwrap();
    assert_eq!(sent, b"");
    let turned_away = |log: &Log| dropped(log).len() == 1;
    log.until("the connection that was turned away", turned_away)
        .await;
    drop(held);
    instance.stop().await;

    // A request that stops in the middle of its head, with a canary in
    // every place of it that a client fills, and then nothing more. Here a
    // head has a fifth of a second, so that the run need not wait for the
    // ten of the service: the connection is cut when that time is over.
    let config = Config::load(None, settings).unwrap();
    let limits = Limits {
        request_head: Duration::from_millis(200),
        ..Limits::from_config(&config)
    };
    let store = Store::Memory(MemoryStore::new(config.memory_max_bytes));
    let instance = Instance::serving_within(config, store, None, limits).await;
    let path = secrets.canary("the path of a request whose head does not end");
    let query = secrets.canary("the query of a request whose head does not end");
    let name = secrets.canary("the name of a header that is cut off");
    let mut head = carrier.get(&format!("/{path}?{query}"));
    // Without the empty line that ends a head, and with the beginning of
    // one more header.
    head.truncate(head.len() - 2);
    head.extend_from_slice(format!("X-{name}: ").as_bytes());
    let mut halfway = TcpStream::connect(instance.address).await.unwrap();
    halfway.write_all(&head).await.unwrap();
    let mut sent = Vec::new();
    // An error is a connection that the server has reset.
    let _ = tokio::time::timeout(PATIENCE, halfway.read_to_end(&mut sent))
        .await
        .expect("a head that does not end is not waited for without an end");
    assert_eq!(sent, b"");
    let cut = |log: &Log| dropped(log).len() == 2;
    log.until("the connection that was cut", cut).await;
    instance.stop().await;

    // Each line has the reason and the peer, and no other field.
    let lines = dropped(log);
    for (line, reason) in lines.iter().zip(["client_cap", "head_timeout"]) {
        assert_eq!(line["reason"], reason);
        assert_eq!(line["peer"], "127.0.0.1");
        assert_eq!(line.len(), 6, "{line:?}");
    }
}

/// One upload an hour and one reveal a minute: the second of each is
/// refused, and the refusal is logged with the limit and the client.
async fn rate_limits(carrier: &Carrier, secrets: &mut Secrets) {
    let instance = Instance::start(&[
        ("ST_MAX_SECRET_BYTES", "1024"),
        ("ST_UPLOAD_BYTES_PER_HOUR", "65536"),
        ("ST_REVEALS_PER_MIN", "1"),
    ])
    .await;

    let content = blob(secrets, "a blob that uses the hour's uploads up", 1024);
    let id = instance.send(&carrier.create("", &content)).await.id();
    secrets.id("the id of a secret behind a rate limit", &id);
    let refused = blob(secrets, "a blob that is refused by the upload limit", 1024);
    let reply = instance.send(&carrier.create("", &refused)).await;
    reply.assert_error(429, "rate_limited");
    assert!(reply.header("retry-after").is_some());

    let unknown = secrets.id_shaped_canary("an id that is asked for too often");
    let reply = instance.send(&carrier.reveal(&unknown)).await;
    reply.assert_error(404, "not_found");
    // Reveal and delete share the limit, and neither gets as far as the id.
    for request in [carrier.reveal(&id), carrier.delete(&id)] {
        let reply = instance.send(&request).await;
        reply.assert_error(429, "rate_limited");
        assert!(reply.header("retry-after").is_some());
    }

    instance.stop().await;
}

/// A store with room for one secret: the second is refused, and nothing is
/// dropped to make room for it.
async fn a_full_store(carrier: &Carrier, secrets: &mut Secrets) {
    // What one secret of the largest size is charged: one chunk.
    let quota = CHUNK_BYTES.to_string();
    let instance = Instance::start(&[
        ("ST_MAX_SECRET_BYTES", "1024"),
        ("ST_MAX_INFLIGHT_BYTES", "2048"),
        ("ST_MEMORY_MAX_BYTES", &quota),
        ("ST_UPLOAD_BYTES_PER_HOUR", "0"),
    ])
    .await;

    let content = blob(secrets, "the blob that fills the store", 1024);
    let id = instance.send(&carrier.create("", &content)).await.id();
    secrets.id("the id of the secret that fills the store", &id);
    let refused = blob(secrets, "a blob that finds the store full", 1024);
    for _ in 0..2 {
        let reply = instance.send(&carrier.create("", &refused)).await;
        reply.assert_error(507, "storage_full");
    }
    // What is stored is still there.
    let revealed = instance.send(&carrier.reveal(&id)).await;
    assert_eq!(revealed.status, 200);
    assert!(revealed.body == content);

    instance.stop().await;
}

/// Behind a proxy that is trusted, the client is whom the proxy names in
/// `X-Forwarded-For`. That address is logged, as an address. Nothing else
/// of the header is, whatever the client wrote into it.
async fn behind_a_proxy(log: &Log, carrier: &Carrier, secrets: &mut Secrets) {
    let instance = Instance::start(&[
        ("ST_TRUSTED_PROXIES", "127.0.0.1/32"),
        ("ST_CREATE_ALLOW_CIDRS", "192.0.2.0/24"),
    ])
    .await;
    let unknown = secrets.id_shaped_canary("an id that is asked for through a proxy");

    // The proxy names nobody: the client cannot be told, which is logged
    // as a fault of the proxy the first time it matters.
    let reply = instance.send(&carrier.reveal(&unknown)).await;
    reply.assert_error(404, "not_found");
    assert_eq!(log.events("client_ip_unresolved").len(), 1);
    // The proxy names someone, to the right of what the client wrote.
    let spoofed = secrets.canary("X-Forwarded-For to the left of the proxy's entry");
    let named = carrier.with(&format!("X-Forwarded-For: {spoofed}, 203.0.113.50"));
    let reply = instance.send(&named.reveal(&unknown)).await;
    reply.assert_error(404, "not_found");
    assert_eq!(log.last_request()["client"], "203.0.113.50");
    // Two header lines, and the last entry cannot be read: the client is
    // not known, and the proxy's own address stands in for it.
    let garbage = secrets.canary("X-Forwarded-For that is no address");
    let unreadable = named.with(&format!("X-Forwarded-For: {garbage}"));
    let reply = instance.send(&unreadable.reveal(&unknown)).await;
    reply.assert_error(404, "not_found");
    assert_eq!(log.last_request()["client"], "127.0.0.1");

    // The allow-list: a client outside it, and two that cannot be told.
    let content = blob(secrets, "a blob from outside the allow-list", 512);
    for refused in [&named, &unreadable, carrier] {
        let reply = instance.send(&refused.create("", &content)).await;
        reply.assert_error(403, "create_not_allowed");
        assert_eq!(log.last_request()["bytes_in"], 512);
    }
    // And one inside it.
    let allowed = carrier.with(&format!("X-Forwarded-For: {spoofed}, 192.0.2.7"));
    let content = blob(secrets, "a blob from inside the allow-list", 512);
    let id = instance.send(&allowed.create("", &content)).await.id();
    secrets.id("the id of a secret that came through a proxy", &id);
    assert_eq!(log.last_request()["client"], "192.0.2.7");
    let settings = instance.send(&allowed.get("/api/v1/config")).await;
    assert_eq!(settings.status, 200);

    instance.stop().await;
}

// ---------------------------------------------------------------------------
// The service with a certificate of its own
// ---------------------------------------------------------------------------

/// A directory of this test's own, under the system's directory for
/// temporary files and so outside this checkout. It is removed with
/// everything in it when the test is done with it, also when the test fails.
struct Scratch(PathBuf);

impl Scratch {
    /// A new directory that has `name` in its name.
    fn new(name: &str) -> Self {
        // The canary is the same on every run, and the directory of a run
        // that was killed may still be there: so a tag of this run as well.
        let mut tag = [0_u8; 8];
        aws_lc_rs::rand::fill(&mut tag).unwrap();
        let path = std::env::temp_dir().join(format!("st-{name}-{}", hex(&tag)));
        // The files are keys, if only those of a test: nobody else's to
        // read. And the directory must be new.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(format!("{name}.pem"))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A PEM section between `first_line` and `last_line` that holds `bytes`.
fn armoured(first_line: &str, bytes: &[u8], last_line: &str) -> String {
    let mut encoded = base64(bytes, STANDARD);
    while !encoded.len().is_multiple_of(4) {
        encoded.push('=');
    }
    let lines: Vec<&str> = encoded
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    format!("{first_line}\n{}\n{last_line}\n", lines.join("\n"))
}

const CERTIFICATE_BEGINS: &str = "-----BEGIN CERTIFICATE-----";
const CERTIFICATE_ENDS: &str = "-----END CERTIFICATE-----";

/// A key and a certificate for `localhost` that is signed with that key.
struct Identity {
    key: rcgen::KeyPair,
    certificate: rcgen::Certificate,
}

impl Identity {
    /// A new pair. Nothing of it may reach the log: not the bytes of the
    /// key and of the certificate, and not the text that stands for them in
    /// their files.
    fn new(secrets: &mut Secrets, which: &str) -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let identity = Self { key, certificate };
        let of_the_pair = hidden::pair(
            which,
            &identity.certificate.pem(),
            identity.certificate.der(),
            &identity.key_pem(),
            &identity.key.serialize_der(),
        );
        for hidden in of_the_pair {
            secrets.hide(&hidden.place, hidden.bytes);
        }
        identity
    }

    fn key_pem(&self) -> String {
        self.key.serialize_pem()
    }

    /// The first and the last line of the key file, between which the key
    /// stands. They are taken from a file that was made when the test runs,
    /// so that the source of this project holds neither.
    fn key_lines(&self) -> (String, String) {
        let pem = self.key_pem();
        let mut lines = pem.lines().filter(|line| line.starts_with('-'));
        let (first, last) = (lines.next().unwrap(), lines.next().unwrap());
        (first.to_owned(), last.to_owned())
    }

    /// Writes the certificate and the key to `files`, in place of what was
    /// there.
    fn write(&self, files: &TlsFiles) {
        std::fs::write(&files.cert, self.certificate.pem()).unwrap();
        std::fs::write(&files.key, self.key_pem()).unwrap();
    }

    /// A client that trusts this certificate and nothing else, and offers
    /// `protocol`.
    fn client(&self, protocol: &str) -> TlsConnector {
        let mut roots = RootCertStore::empty();
        roots.add(self.certificate.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![protocol.as_bytes().to_vec()];
        TlsConnector::from(Arc::new(config))
    }
}

/// What a test puts in the place of one of the two files.
enum InPlace {
    /// The file as it should be.
    Itself,
    /// A file that holds this text.
    Text(String),
    /// Nothing: no file is there.
    Nothing,
}

/// The handshake of `client` with the listener at `address`, as a client
/// that asks for the host `name`. An error is a handshake that failed, on
/// either side.
async fn handshake(
    client: &TlsConnector,
    address: SocketAddr,
    name: &str,
) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let connection = TcpStream::connect(address).await?;
    let name = ServerName::try_from(name.to_owned()).unwrap();
    tokio::time::timeout(PATIENCE, client.connect(name, connection))
        .await
        .expect("a handshake ends, one way or the other")
}

/// The service with a certificate of its own. Where its two files are is
/// the operator's business, and what is in them is nobody's: the key least
/// of all. Neither is in a line when the files load, and neither when they
/// do not, which is when the PEM parser and the TLS library would quote
/// them.
async fn with_a_certificate(log: &Log, carrier: &Carrier, secrets: &mut Secrets) {
    let scratch = Scratch::new(&secrets.canary("the directory of the certificate files"));
    let files = TlsFiles {
        cert: scratch.file(&secrets.canary("the name of the certificate file")),
        key: scratch.file(&secrets.canary("the name of the key file")),
    };
    let first = Identity::new(secrets, "the first");
    let second = Identity::new(secrets, "the second");
    let (key_begins, key_ends) = first.key_lines();
    // The search finds a key file in a log that holds a line of it: as it
    // stands in the file, and as the PEM parser prints a line that it
    // cannot read, which is as the numbers of its bytes.
    let a_line = first.key_pem().lines().nth(1).unwrap().to_owned();
    for leaked in [a_line.clone(), format!("{:?}", a_line.as_bytes())] {
        let found = found_in(&leaked, &secrets.0);
        assert!(
            found.iter().any(|found| found.contains("the first key")),
            "{found:?}"
        );
    }

    // Every way in which the two files are no pair that can be served, with
    // a canary wherever a file is damaged or holds something else: what
    // stands in place of the certificate file and of the key file, and the
    // reason that is logged for it.
    let mut damaged = |place: &str| secrets.canary(place);
    let cut_short = key_begins.trim_end_matches('-');
    let mut broken: Vec<(InPlace, InPlace, &str)> = vec![
        (
            InPlace::Itself,
            InPlace::Text(format!(
                "{cut_short} {}---\n{}\n{key_ends}\n",
                damaged("a first line of the key file that is cut short"),
                pem_body(&first.key_pem())
            )),
            "key_malformed",
        ),
        (
            InPlace::Itself,
            InPlace::Text(format!(
                "{key_begins}\n{}!\n{}\n{key_ends}\n",
                damaged("a line of the key file that is no base64"),
                pem_body(&first.key_pem())
            )),
            "key_malformed",
        ),
        (
            InPlace::Itself,
            InPlace::Text(format!(
                "{key_begins}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,{}\n\n{}\n{key_ends}\n",
                damaged("the parameters of a key file that is encrypted"),
                pem_body(&first.key_pem())
            )),
            "key_malformed",
        ),
        (
            InPlace::Itself,
            InPlace::Text(format!(
                "-----BEGIN {}-----\nAAAA\n",
                damaged("a section of the key file that has no end")
            )),
            "key_malformed",
        ),
        (
            InPlace::Itself,
            InPlace::Text(armoured(
                &key_begins,
                damaged("bytes in the key file that are no key").as_bytes(),
                &key_ends,
            )),
            "key_invalid",
        ),
        (
            InPlace::Itself,
            InPlace::Text(damaged("a key file that holds no PEM at all")),
            "no_key",
        ),
        (
            InPlace::Itself,
            InPlace::Text(second.key_pem()),
            "key_mismatch",
        ),
        (
            InPlace::Text(format!(
                "{} {}---\n",
                CERTIFICATE_BEGINS.trim_end_matches('-'),
                damaged("a first line of the certificate file that is cut short")
            )),
            InPlace::Itself,
            "cert_malformed",
        ),
        (
            InPlace::Text(format!(
                "-----BEGIN {}-----\nAAAA\n",
                damaged("a section of the certificate file that has no end")
            )),
            InPlace::Itself,
            "cert_malformed",
        ),
        (
            InPlace::Text(format!(
                "{CERTIFICATE_BEGINS}\n{}!\n{CERTIFICATE_ENDS}\n",
                damaged("a line of the certificate file that is no base64")
            )),
            InPlace::Itself,
            "cert_malformed",
        ),
        (
            InPlace::Text(armoured(
                CERTIFICATE_BEGINS,
                damaged("bytes in the certificate file that are no certificate").as_bytes(),
                CERTIFICATE_ENDS,
            )),
            InPlace::Itself,
            "cert_invalid",
        ),
        (
            InPlace::Text(damaged("a certificate file that holds no PEM at all")),
            InPlace::Itself,
            "no_certificate",
        ),
    ];
    // What comes with an error of the system, and not of a parser: a file
    // that is not there, and one that is larger than is read. Such an error
    // names the file, and where the two files are is a canary as well.
    let too_large = "\n".repeat(1024 * 1024 + 1);
    broken.extend([
        (InPlace::Nothing, InPlace::Itself, "cert_unreadable"),
        (InPlace::Itself, InPlace::Nothing, "key_unreadable"),
        (
            InPlace::Text(too_large.clone()),
            InPlace::Itself,
            "cert_too_large",
        ),
        (InPlace::Itself, InPlace::Text(too_large), "key_too_large"),
    ]);
    // The files as the next entry of that list has them.
    let write = |certificates: &InPlace, key: &InPlace| {
        first.write(&files);
        for (path, stands) in [(&files.cert, certificates), (&files.key, key)] {
            match stands {
                InPlace::Itself => {}
                InPlace::Text(text) => std::fs::write(path, text).unwrap(),
                InPlace::Nothing => std::fs::remove_file(path).unwrap(),
            }
        }
    };

    // ----- the files do not load when the service starts -----
    // That is a mistake in the settings, and is logged as one: with the
    // setting to look at and a fixed sentence.
    for (certificates, key, reason) in &broken {
        write(certificates, key);
        let refused = tls::load(&files).expect_err("the files are no pair that can be served");
        assert_eq!(refused.label(), *reason);
        let errors = log.events("config_error").len();
        ConfigError::tls(refused).log();
        let line = log.events("config_error").pop().unwrap();
        assert_eq!(log.events("config_error").len(), errors + 1);
        let setting = if reason.contains("key") {
            "ST_TLS_KEY"
        } else {
            "ST_TLS_CERT"
        };
        assert_eq!(line["key"], setting, "{reason}");
    }

    // ----- the service starts, and serves -----
    first.write(&files);
    let settings = [
        ("ST_TLS_CERT", files.cert.to_str().unwrap()),
        ("ST_TLS_KEY", files.key.to_str().unwrap()),
    ];
    let config = Config::load(None, settings).unwrap();
    assert_eq!(config.tls.as_ref(), Some(&files));
    telemetry::startup(&config.startup(assets::manifest_sha256()));
    let loaded = tls::load(&files).unwrap();
    let (reloader, served) = Reloader::new(files.clone(), loaded);
    let told = Arc::new(Notify::new());
    let reloading = tokio::spawn(reloader.run(Arc::clone(&told)));
    let instance = Instance::start_with(&settings, Some(served)).await;

    // A secret from its upload to its only read, with a canary in every
    // header as before.
    let client = first.client("http/1.1");
    let content = blob(secrets, "a blob that is stored and read over TLS", 20_000);
    let created = instance
        .send_over(&client, &carrier.create("?reads=1", &content))
        .await;
    let id = created.id();
    secrets.id("the id of a secret that is stored and read over TLS", &id);
    let revealed = instance.send_over(&client, &carrier.reveal(&id)).await;
    assert_eq!(revealed.status, 200);
    assert!(revealed.body == content);
    let hsts = Some("max-age=63072000");
    assert_eq!(revealed.header("strict-transport-security"), hsts);
    assert_eq!(log.last_request()["route"], REVEAL);

    // What a client says before a word of HTTP: the name of the host that
    // it asks for, and the protocols that it speaks. Each of these
    // handshakes fails, and a handshake that fails is counted and not
    // logged. So is a request in plain HTTP on this port.
    let host = secrets.canary("the host name that a handshake asks for");
    let named = handshake(&client, instance.address, &format!("{host}.example")).await;
    assert!(named.is_err());
    let protocol = secrets.canary("the protocol that a handshake offers");
    let offered = first.client(&protocol);
    assert!(
        handshake(&offered, instance.address, "localhost")
            .await
            .is_err()
    );
    let query = secrets.canary("the query of a request in plain HTTP to the TLS port");
    let mut plain = TcpStream::connect(instance.address).await.unwrap();
    let request = carrier.get(&format!("/s?{query}"));
    plain.write_all(&request).await.unwrap();
    let mut answer = Vec::new();
    // An error is a connection that the server has reset.
    let _ = tokio::time::timeout(PATIENCE, plain.read_to_end(&mut answer))
        .await
        .expect("the server ends the connection");
    assert!(!answer.starts_with(b"HTTP/"), "{answer:?}");

    // ----- the files do not load while the service runs -----
    // The reloader is told after every change, as a SIGHUP tells it. Each
    // time it leaves in use what it has, and says why in one fixed word.
    for (number, (certificates, key, reason)) in broken.iter().enumerate() {
        write(certificates, key);
        told.notify_one();
        let failed = |log: &Log| log.events("tls_reload_failed").len() == number + 1;
        log.until("a reload that failed", failed).await;
        let line = log.events("tls_reload_failed").pop().unwrap();
        assert_eq!(line["reason"], *reason);
    }
    assert!(log.events("tls_loaded").is_empty());
    // Through all of it the first certificate was served, and is still.
    let health = instance.send_over(&client, &carrier.get("/healthz")).await;
    assert_eq!(health.status, 200);

    // ----- a pair that loads -----
    second.write(&files);
    told.notify_one();
    let loaded = |log: &Log| log.events("tls_loaded").len() == 1;
    log.until("the renewed certificate is loaded", loaded).await;
    let renewed = second.client("http/1.1");
    let settings = instance
        .send_over(&renewed, &carrier.get("/api/v1/config"))
        .await;
    assert_eq!(settings.status, 200);
    let stale = handshake(&client, instance.address, "localhost").await;
    assert!(stale.is_err());

    reloading.abort();
    instance.stop().await;
}

// ---------------------------------------------------------------------------
// The service with a server for its store
// ---------------------------------------------------------------------------

/// The variable that names the server of this run, as the user that the
/// service logs in as. The name is outside the `ST_` namespace on purpose:
/// a test run must not be able to pick up a setting of the service.
const SERVER: &str = "TEST_REDIS_URL";

/// Set in the process that the run with a server has to itself.
const WITH_A_SERVER: &str = "SECRETS_TRANSFER_TEST_WITH_A_SERVER";

/// Where the canary of a password stands that the server refuses.
const REFUSED_PASSWORD: &str = "a password that the server refuses";

/// The parts of `redis://[user[:password]@]host[:port]`, which is the form
/// that the URL of the tests' server has to have: the run puts a front of
/// its own before the server, and reads what passes through it.
#[derive(Clone)]
struct Login {
    user: String,
    password: String,
    host: String,
    port: u16,
}

impl Login {
    /// Nothing here shows the URL when it does not have that form.
    fn of(url: &str) -> Self {
        let rest = url
            .strip_prefix("redis://")
            .expect("TEST_REDIS_URL has to begin with redis://");
        let authority = rest.split('/').next().unwrap();
        let (login, endpoint) = authority.rsplit_once('@').unwrap_or(("", authority));
        let (user, password) = login.split_once(':').unwrap_or((login, ""));
        let (host, port) = match endpoint.rsplit_once(':') {
            Some((host, port)) if !port.ends_with(']') => (host, port.parse().unwrap()),
            _ => (endpoint, 6379),
        };
        Self {
            user: user.to_owned(),
            password: password.to_owned(),
            host: host.to_owned(),
            port,
        }
    }

    /// The setting `ST_REDIS_URL` of a service that is this user, for the
    /// server at `endpoint`.
    fn at(&self, endpoint: &str) -> String {
        if self.user.is_empty() && self.password.is_empty() {
            format!("redis://{endpoint}")
        } else {
            format!("redis://{}:{}@{endpoint}", self.user, self.password)
        }
    }

    fn url(&self) -> String {
        self.at(&format!("{}:{}", self.host, self.port))
    }
}

/// What `%41` and its like stand for in a URL.
fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut decoded = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let hex = text.get(at + 1..at + 3);
        match (
            bytes[at],
            hex.and_then(|hex| u8::from_str_radix(hex, 16).ok()),
        ) {
            (b'%', Some(byte)) => {
                decoded.push(byte);
                at += 3;
            }
            (byte, _) => {
                decoded.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

/// Whether `text` holds `word` as a word of its own: with nothing before
/// it and nothing behind it that could be a part of a name.
fn holds_the_word(text: &str, word: &str) -> bool {
    let of_a_name =
        |character: char| character.is_ascii_alphanumeric() || "-_.".contains(character);
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let behind = text[at + word.len()..].chars().next();
        !before.is_some_and(of_a_name) && !behind.is_some_and(of_a_name)
    })
}

/// What of the tests' server must be in nothing that a process writes: the
/// user name and the password of its URL, as they stand there and as the
/// server is told them, and the password that the run has the server
/// refuse.
///
/// What is long enough is looked for in every form that the shared search
/// knows, piece by piece: those are the first of the two lists. A name of
/// a few characters is in the second, and is looked for as a word of its
/// own: a piece of it would be found in any text.
fn of_the_server(server: &Login) -> (Vec<Hidden>, Vec<String>) {
    let (mut long, mut short) = (Vec::new(), Vec::new());
    let refused = Secrets::default().canary(REFUSED_PASSWORD);
    let parts = [
        ("the user name of the server's URL", server.user.clone()),
        ("the password of the server's URL", server.password.clone()),
        (REFUSED_PASSWORD, refused),
    ];
    for (place, part) in parts {
        let mut forms = vec![part.clone(), percent_decoded(&part)];
        forms.dedup();
        for form in forms {
            if squeezed(&form).len() >= PIECE {
                long.push(Hidden {
                    place: place.to_owned(),
                    bytes: form.into_bytes(),
                });
            } else if !form.is_empty() {
                short.push(form);
            }
        }
    }
    (long, short)
}

/// Fails if `text` gives anything of the server away. `stream` says what
/// the text is, and nothing of the text is shown but what was found in it.
#[track_caller]
fn assert_names_no_server(stream: &str, text: &str, server: &Login) {
    let (long, short) = of_the_server(server);
    let leaked = found_in(text, &long);
    assert!(leaked.is_empty(), "{stream} holds {leaked:?}");
    for word in short {
        assert!(
            !holds_the_word(text, &word),
            "{stream} holds a name of the server's URL as a word of its own"
        );
    }
}

/// A command as the store's connection carries its name: the question for
/// the server's settings, and the take.
const QUESTION: &[u8] = b"$6\r\nCONFIG\r\n";
const TAKE: &[u8] = b"$4\r\nEVAL\r\n";

/// Stands between a store and the tests' server and passes on every byte,
/// but for the two things that it can be told to do to the connection, as
/// a network does them: not to be there yet, and to lose it.
struct Front {
    address: SocketAddr,
    /// Whether the server can be reached. While it cannot, whoever
    /// connects is hung up on.
    up: Arc<AtomicBool>,
    accepting: JoinHandle<()>,
}

impl Drop for Front {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

impl Front {
    /// A front before `server`. With `loses`, it closes the connection on
    /// which that command arrives, in the place of passing the command on.
    async fn before(server: &Login, up: bool, loses: Option<&'static [u8]>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let up = Arc::new(AtomicBool::new(up));
        let (host, port) = (server.host.trim_matches(['[', ']']).to_owned(), server.port);
        let accepting = tokio::spawn({
            let up = Arc::clone(&up);
            async move {
                while let Ok((store, _)) = listener.accept().await {
                    if !up.load(Ordering::SeqCst) {
                        // Dropped, which hangs up.
                        continue;
                    }
                    let server = TcpStream::connect((host.as_str(), port))
                        .await
                        .expect("the tests' server should be there");
                    tokio::spawn(Self::pass_on(store, server, loses));
                }
            }
        });
        Self {
            address,
            up,
            accepting,
        }
    }

    /// One connection of the store, for as long as both of its ends are
    /// there. To return is to close both.
    async fn pass_on(mut store: TcpStream, mut server: TcpStream, loses: Option<&'static [u8]>) {
        let (mut asked, mut answered) = (vec![0; 64 * 1024], vec![0; 64 * 1024]);
        loop {
            tokio::select! {
                read = store.read(&mut asked) => {
                    let Ok(len @ 1..) = read else { return };
                    let said = &asked[..len];
                    let lost = loses.is_some_and(|command| {
                        said.windows(command.len()).any(|window| window == command)
                    });
                    if lost || server.write_all(said).await.is_err() {
                        return;
                    }
                }
                read = server.read(&mut answered) => {
                    let Ok(len @ 1..) = read else { return };
                    if store.write_all(&answered[..len]).await.is_err() {
                        return;
                    }
                }
            }
        }
    }

    fn come_up(&self) {
        self.up.store(true, Ordering::SeqCst);
    }
}

/// The settings of a service whose store is the server at `url`. A setting
/// that is refused is reported by its name and a fixed reason, so this
/// cannot show the URL.
fn with_the_store_at(url: &str) -> Config {
    Config::load(None, [("ST_REDIS_URL", url)]).expect("the settings of a test")
}

/// Every event that the run with a server has to cause, and no event
/// besides them may be logged.
const EXPECTED_WITH_A_SERVER: [&str; 12] = [
    "startup",
    "config_error",
    "request",
    "secret_created",
    "secret_revealed",
    "reveal_miss",
    "secret_deleted",
    "store_warning",
    "store_error",
    "store_unanswered",
    "store_down",
    "store_up",
];

/// The run with a server for the store. In the test run this starts a
/// process that has nothing else to do, and reads what that process wrote
/// to its two streams. In that process it is the run itself.
#[test]
fn nothing_of_the_url_of_its_server_reaches_the_log_or_standard_error() {
    let Some(url) = std::env::var(SERVER).ok().filter(|url| !url.is_empty()) else {
        assert!(
            std::env::var_os("CI").is_none(),
            "{SERVER} is not set, and in CI the run that needs it must not be skipped"
        );
        // Not through the macros that print: the test harness keeps their
        // output to itself for a test that passes, and this line is for
        // whoever reads the run.
        let _ = writeln!(
            io::stderr().lock(),
            "log_hygiene: {SERVER} is not set, so the run that needs it was skipped"
        );
        return;
    };
    let server = Login::of(&url);
    if std::env::var_os(WITH_A_SERVER).is_some() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(with_a_server(&server));
        return;
    }

    let name = "nothing_of_the_url_of_its_server_reaches_the_log_or_standard_error";
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env(WITH_A_SERVER, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    // First, so that a leak is reported as one and not printed as what a
    // failed run had to say.
    assert_names_no_server("standard error", &stderr, &server);
    assert_names_no_server("standard output", &stdout, &server);
    // "1 passed" shows that the process ran the test: a name that matches
    // nothing runs nothing and still succeeds.
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}{stderr}"
    );
}

/// The service with a server for its store: a login that the server
/// refuses, a server that is not there, a take whose connection is lost, a
/// server that is lost and found again, and a server that works, from the
/// checks at its start to the last read of a secret. The log is held to the three rules, with the
/// user name and the password of the server among what must stay out.
async fn with_a_server(server: &Login) {
    let log = Log::of_the_process();
    let mut secrets = Secrets::default();
    let carrier = Carrier::new(&mut secrets);
    let unknown = secrets.id_shaped_canary("an id that names nothing on the server");
    let create = |secrets: &mut Secrets, place: &str| {
        let content = blob(secrets, place, 1053);
        (carrier.create("?reads=2", &content), content)
    };

    // ----- a login that the server refuses -----
    let refused = Login {
        password: secrets.canary(REFUSED_PASSWORD),
        ..server.clone()
    };
    let config = with_the_store_at(&refused.url());
    telemetry::startup(&config.startup(assets::manifest_sha256()));
    // When the service starts, that is a mistake in the settings.
    let Err(Unfit::Refused(refusal)) = Store::open(&config).await else {
        panic!("the server took a password that is not the user's");
    };
    ConfigError::store(refusal).log();
    let line = log.events("config_error").pop().unwrap();
    assert_eq!(line["key"], "ST_REDIS_URL");
    // While it runs, every request is told that the store is not there,
    // and the store's maintenance ends, which is what ends the service.
    let store = RedisStore::new(config.redis.as_ref().unwrap(), config.store_timeout()).unwrap();
    let instance = Instance::serving(config, Store::Redis(store), None).await;
    let (request, _) = create(&mut secrets, "a blob for a server that refuses the login");
    for request in [request, carrier.reveal(&unknown), carrier.delete(&unknown)] {
        let reply = instance.send(&request).await;
        reply.assert_error(503, "unavailable");
    }
    tokio::time::timeout(PATIENCE, instance.state.store().run_maintenance())
        .await
        .expect("the maintenance of a store that is refused for good ends");
    let refusals = log.events("store_error");
    assert_eq!(refusals.len(), 3);
    for (line, op) in refusals.iter().zip(["put", "take", "delete"]) {
        assert_eq!(line["op"], op);
        assert_eq!(line["kind"], "auth");
        // Each names the item that it was about, by a tag that is no part
        // of an id: the search below holds every line to that.
        assert_eq!(line["item"].as_str().map(str::len), Some(12));
    }
    instance.stop().await;

    // ----- a port that nothing listens on -----
    // Port 0 is the one port that nothing can listen on, on any system.
    let config = with_the_store_at(&server.at("127.0.0.1:0"));
    let store = RedisStore::new(config.redis.as_ref().unwrap(), config.store_timeout()).unwrap();
    let instance = Instance::serving(config, Store::Redis(store), None).await;
    let reply = instance.send(&carrier.reveal(&unknown)).await;
    reply.assert_error(503, "unavailable");
    let line = log.events("store_error").pop().unwrap();
    assert_eq!(line["op"], "take");
    assert_eq!(line["kind"], "connection");
    instance.stop().await;

    // ----- a take whose connection is lost with the take on it -----
    // Nothing says what became of it, and the line that says so names its
    // item: it may be all that is ever known of a read.
    let front = Front::before(server, true, Some(TAKE)).await;
    let config = with_the_store_at(&server.at(&front.address.to_string()));
    let store = RedisStore::new(config.redis.as_ref().unwrap(), config.store_timeout()).unwrap();
    let instance = Instance::serving(config, Store::Redis(store), None).await;
    let reply = instance.send(&carrier.reveal(&unknown)).await;
    reply.assert_error(503, "unavailable");
    let lines = log.events("store_unanswered");
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["op"], "take");
    assert_eq!(lines[0]["kind"], "connection");
    assert_eq!(lines[0]["item"].as_str().map(str::len), Some(12));
    instance.stop().await;

    // ----- a server that is lost, and found again -----
    let front = Front::before(server, false, None).await;
    let config = with_the_store_at(&server.at(&front.address.to_string()));
    let store = RedisStore::new(config.redis.as_ref().unwrap(), config.store_timeout()).unwrap();
    let instance = Instance::serving(config, Store::Redis(store), None).await;
    let monitoring = tokio::spawn({
        let state = Arc::clone(&instance.state);
        async move { state.store().run_maintenance().await }
    });
    // The second ping that fails, five seconds after the first.
    let down = |log: &Log| !log.events("store_down").is_empty();
    log.until("the store is down", down).await;
    let reply = instance.send(&carrier.get("/readyz")).await;
    reply.assert_error(503, "unavailable");
    // The server is there again, and the first operation that succeeds
    // says so.
    front.come_up();
    let found_again = async {
        loop {
            let reply = instance.send(&carrier.reveal(&unknown)).await;
            if reply.status == 404 {
                break;
            }
            reply.assert_error(503, "unavailable");
        }
    };
    tokio::time::timeout(PATIENCE, found_again)
        .await
        .expect("the store is found again");
    assert_eq!(log.events("store_up").len(), 1);
    assert_eq!(instance.send(&carrier.get("/readyz")).await.status, 200);
    assert!(!monitoring.is_finished());
    monitoring.abort();
    instance.stop().await;

    // ----- a server that works -----
    // It is opened as the service opens it, with every check. The front
    // loses the one question that the service can do without, so that
    // there is something to warn of on a server that gives no reason.
    let front = Front::before(server, true, Some(QUESTION)).await;
    let config = with_the_store_at(&server.at(&front.address.to_string()));
    telemetry::startup(&config.startup(assets::manifest_sha256()));
    let Ok((store, warnings)) = Store::open(&config).await else {
        panic!("the tests' server should pass the checks of the service");
    };
    assert_eq!(warnings, [StoreWarning::PersistenceUnknown]);
    warnings.into_iter().for_each(telemetry::store_warning);
    let instance = Instance::serving(config, store, None).await;
    assert_eq!(instance.send(&carrier.get("/readyz")).await.status, 200);

    // A secret from its upload to its last read.
    let (request, content) = create(&mut secrets, "a blob that the server holds and hands out");
    let id = instance.send(&request).await.id();
    secrets.id("the id of a secret that the server holds", &id);
    for remaining in ["1", "0"] {
        let revealed = instance.send(&carrier.reveal(&id)).await;
        assert_eq!(revealed.status, 200);
        assert!(revealed.body == content);
        assert_eq!(revealed.header("x-reads-remaining"), Some(remaining));
    }
    let reply = instance.send(&carrier.reveal(&id)).await;
    reply.assert_error(404, "not_found");
    // And one that is destroyed.
    let (request, _) = create(&mut secrets, "a blob that is destroyed on the server");
    let id = instance.send(&request).await.id();
    secrets.id("the id of a secret that is destroyed on the server", &id);
    let reply = instance.send(&carrier.delete(&id)).await;
    assert_eq!((reply.status, reply.body.len()), (204, 0));
    instance.stop().await;

    // What a store task logs comes after the answer that the test waited
    // for, so the last of those lines may still be on its way.
    let expected: BTreeSet<String> = EXPECTED_WITH_A_SERVER.map(str::to_owned).into();
    let all_logged = |log: &Log| log.names().is_superset(&expected);
    log.until("every expected event", all_logged).await;
    let text = log.text();
    let lines = lines_of(&text);

    // Rule 1: every expected event was logged, and nothing else was.
    let logged: BTreeSet<String> = lines.iter().map(|line| event_of(line).to_owned()).collect();
    assert_eq!(logged, expected);
    // Rule 2: every line is one flat JSON object with allow-listed fields.
    for line in &lines {
        for (key, value) in line {
            assert!(LOG_KEYS.contains(&key.as_str()), "{key} is not allowed");
            let plain = value.is_string() || value.is_number() || value.is_boolean();
            assert!(plain, "{key} is not a plain value");
        }
        assert_eq!(line["target"], "secrets_transfer");
    }
    // Rule 3: no canary and no id is in any line, in any form, and nothing
    // of the server's URL.
    let leaked = found_in(&text, &secrets.0);
    assert!(leaked.is_empty(), "the log holds {leaked:?}");
    assert_names_no_server("the log", &text, server);
    // And none of it is in what the service has counted of all this.
    let metrics = metrics_that_hold_none(&lines, &secrets.0);
    assert_names_no_server("the metrics", &metrics, server);
    // What the search is given is what it finds: here in a line as the
    // client library would have written it, had it been allowed to.
    let given_away = format!("redis://{}:{}@valkey:6379", refused.user, refused.password);
    assert!(!found_in(&given_away, &of_the_server(server).0).is_empty());
}
