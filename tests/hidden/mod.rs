//! How a value that must stay hidden is looked for in what the service
//! gives out: its log, the two output streams of its binary, and its
//! metrics.
//!
//! A value does not have to stand in a line as it is to be given away. So
//! the search looks for every piece of it, of twelve characters, in every
//! form that a formatter could have put it in: as it is, in another letter
//! case, in hex, as the decimal numbers of its bytes, as the one whole
//! number that eight or sixteen bytes are, in base64 of either alphabet at
//! any alignment, percent-encoded as a URL has it, and broken up by
//! punctuation.
//!
//! `tests/support.mjs` has the same search for the tests that are written
//! in JavaScript, with the same names for what it finds. A form that is
//! added to one of the two belongs in the other.
//!
//! The test files that share this are each a program of their own, and
//! each takes from here what it needs. So what one of them does not use is
//! not dead, and is not to be reported as that.
#![allow(dead_code)]

/// How long a piece of a hidden value has to be for the search to report
/// it. Long enough that no piece occurs by chance, and short enough that a
/// value which was cut off on its way into a line is still found.
pub const PIECE: usize = 12;

pub const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
pub const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// The bytes as decimal numbers, one after the other.
pub fn decimal(bytes: &[u8]) -> String {
    bytes.iter().map(u8::to_string).collect()
}

/// The bytes as one whole number in decimal, the first of them the highest:
/// what is printed of an id that a program holds as a `u128`, or of a
/// request's random value as a `u64`. Up to sixteen bytes make such a
/// number.
pub fn whole_number<'a>(bytes: impl Iterator<Item = &'a u8>) -> String {
    let number = bytes.fold(0_u128, |number, byte| (number << 8) | u128::from(*byte));
    number.to_string()
}

/// Base64 without padding.
pub fn base64(bytes: &[u8], alphabet: &[u8; 64]) -> String {
    let mut text = String::new();
    for group in bytes.chunks(3) {
        let mut bits = 0_u32;
        for index in 0..3 {
            bits = (bits << 8) | u32::from(group.get(index).copied().unwrap_or(0));
        }
        // One byte fills two characters, two fill three, three fill four.
        for index in 0..=group.len() {
            let six = (bits >> (18 - 6 * index)) & 0x3f;
            text.push(char::from(alphabet[usize::try_from(six).unwrap()]));
        }
    }
    text
}

/// The base64 characters that `bytes` produce wherever they stand in a
/// longer run of bytes: one text for each of the three positions they can
/// have within a group of three. The characters at either end that also
/// depend on the neighbouring bytes are left out.
fn base64_at_any_alignment(bytes: &[u8], alphabet: &[u8; 64]) -> Vec<String> {
    (0..3)
        .map(|before| {
            let mut shifted = vec![0_u8; before];
            shifted.extend_from_slice(bytes);
            let encoded = base64(&shifted, alphabet);
            let first = (8 * before).div_ceil(6);
            let end = 8 * shifted.len() / 6;
            encoded[first..end].to_owned()
        })
        .collect()
}

/// `bytes` as a URL spells them where they are a part of it: a letter, a
/// digit and each of `-._~` as it is, and every other byte as a percent sign
/// and two hex digits.
pub fn percent_encoded(bytes: &[u8]) -> String {
    let mut text = String::new();
    for byte in bytes {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                text.push(char::from(*byte));
            }
            _ => text.push_str(&format!("%{byte:02X}")),
        }
    }
    text
}

/// `text` in lower case, with everything taken out that is neither a letter
/// nor a digit.
///
/// A value does not have to stand in a line in one piece. The bytes of an
/// id that are formatted for debugging are numbers with brackets, commas
/// and spaces between them, an id can be written with dashes like a UUID,
/// and a path can be percent-encoded. Without what stands in between, each
/// of these is the value again, in a form that the search knows.
pub fn squeezed(text: &str) -> String {
    text.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|character| character.to_ascii_lowercase())
        .collect()
}

/// One value that must not reach the log, and where the test put it.
pub struct Hidden {
    pub place: String,
    pub bytes: Vec<u8>,
}

/// Where a form of a hidden value is looked for.
#[derive(Clone, Copy)]
enum Haystack {
    /// The log as it is. Base64 means something only in its own letters.
    AsWritten,
    /// The log after [`squeezed`]: for what is spelled in letters and digits
    /// alone, in either case, and may be broken up by anything else.
    Squeezed,
}

/// Every form in which `hidden` could stand in a line, by name, and where
/// each is looked for.
fn forms(hidden: &Hidden) -> Vec<(&'static str, String, Haystack)> {
    let mut forms = Vec::new();
    // A header name is put into lower case by the HTTP library, and hex is
    // written in either case: both are found in the squeezed log.
    if let Ok(text) = std::str::from_utf8(&hidden.bytes)
        && text.is_ascii()
    {
        forms.push(("as it is", squeezed(text), Haystack::Squeezed));
    }
    forms.push(("in hex", hex(&hidden.bytes), Haystack::Squeezed));
    forms.push((
        "as decimal numbers",
        decimal(&hidden.bytes),
        Haystack::Squeezed,
    ));
    // Text that stands in a URL is percent-encoded there, and may be copied
    // from it as that: the password of a server is the case in point. For
    // letters and digits alone that is the text as it is, and where nothing
    // of it stays as it is, it is the hex: neither is looked for twice.
    if let Ok(text) = std::str::from_utf8(&hidden.bytes) {
        let encoded = squeezed(&percent_encoded(text.as_bytes()));
        if forms.iter().all(|(_, known, _)| *known != encoded) {
            forms.push(("percent-encoded", encoded, Haystack::Squeezed));
        }
    }
    for (name, alphabet) in [("in base64", STANDARD), ("in URL-safe base64", URL_SAFE)] {
        for text in base64_at_any_alignment(&hidden.bytes, alphabet) {
            forms.push((name, text, Haystack::AsWritten));
        }
    }
    // Eight bytes and sixteen are what a program can hold as one whole
    // number, read from the first byte on or from the last, and a number is
    // written in decimal. That has no piece in common with the hex of the
    // bytes, nor with the numbers of the single bytes. A number of fewer
    // digits than a piece has is left out: so small a number is in any log,
    // as a count or as a size.
    if matches!(hidden.bytes.len(), 8 | 16) {
        let bytes = hidden.bytes.iter();
        for (name, number) in [
            ("as one whole number", whole_number(bytes.clone())),
            (
                "as one whole number, its last byte first",
                whole_number(bytes.rev()),
            ),
        ] {
            if number.len() >= PIECE {
                forms.push((name, number, Haystack::Squeezed));
            }
        }
    }
    // Eight bytes are fewer than a piece, and are hidden for the number
    // that they are. Of such a value every form is looked for that has a
    // piece, as its hex always has. What is too short to be told apart,
    // its base64 among it, is left out. So is its text, where the bytes
    // happen to be text: a name of eight letters is not hidden by this,
    // and has to be looked for in another way.
    if hidden.bytes.len() == 8 {
        forms.retain(|(_, form, _)| form.len() >= PIECE);
    }
    forms
}

/// The hidden values of which `log` holds a piece, each with its place and
/// the form it was found in.
pub fn found_in(log: &str, hidden: &[Hidden]) -> Vec<String> {
    let squeezed = squeezed(log);
    let mut found = Vec::new();
    for value in hidden {
        for (form, needle, haystack) in forms(value) {
            let haystack = match haystack {
                Haystack::AsWritten => log,
                Haystack::Squeezed => squeezed.as_str(),
            };
            // A form that is shorter than a piece would be looked for
            // whole, and a few characters are found anywhere.
            assert!(needle.len() >= PIECE, "{}: too short {form}", value.place);
            // Every form is ASCII, so any window of it is text.
            let pieces = needle.as_bytes().windows(PIECE);
            let leaked = pieces
                .map(|piece| std::str::from_utf8(piece).unwrap())
                .any(|piece| haystack.contains(piece));
            if leaked {
                found.push(format!("{} ({form})", value.place));
            }
        }
    }
    found
}

/// Fails if `text` gives one of the hidden values away, in any form.
#[track_caller]
pub fn assert_holds_none(text: &str, hidden: &[Hidden]) {
    let found = found_in(text, hidden);
    assert!(found.is_empty(), "it holds {found:?}\n{text}");
}

/// A value that must stay hidden, and where it comes from.
pub fn hidden(place: &str, bytes: &[u8]) -> Hidden {
    Hidden {
        place: place.to_owned(),
        bytes: bytes.to_vec(),
    }
}

/// What a PEM file holds between the lines that begin with dashes: the
/// base64 of its sections, as one text.
pub fn pem_body(pem: &str) -> String {
    pem.lines().filter(|line| !line.starts_with('-')).collect()
}

/// Everything of a certificate and its key that must stay hidden: the
/// bytes of both, and the text that stands for them in their files. `whose`
/// says which pair it is, for the report of what was found.
pub fn pair(
    whose: &str,
    certificate_pem: &str,
    certificate_der: &[u8],
    key_pem: &str,
    key_der: &[u8],
) -> [Hidden; 4] {
    [
        hidden(&format!("the bytes of {whose} key"), key_der),
        hidden(
            &format!("the text of {whose} key file"),
            pem_body(key_pem).as_bytes(),
        ),
        hidden(
            &format!("the bytes of {whose} certificate"),
            certificate_der,
        ),
        hidden(
            &format!("the text of {whose} certificate file"),
            pem_body(certificate_pem).as_bytes(),
        ),
    ]
}
