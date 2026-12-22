//! The front end, compiled into the binary.
//!
//! The pages are the hand-written files under `web/`. Each one is embedded
//! and served exactly as it is in the repository: nothing is rendered,
//! minified or generated. So every visitor of every instance gets the same
//! bytes, and those bytes can be compared with the repository (see
//! [`manifest_sha256`]).
//!
//! The table below names every file. There is no build script and nothing
//! walks a directory at build time: a file that is not in the table is not
//! in the binary, and a test fails when table and directory disagree.

use std::sync::LazyLock;

use aws_lc_rs::digest;

use crate::types::write_hex;

const HTML: &str = "text/html; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";
const JAVASCRIPT: &str = "text/javascript; charset=utf-8";
const TEXT: &str = "text/plain; charset=utf-8";
const ICON: &str = "image/x-icon";
const PNG: &str = "image/png";

/// One embedded file.
pub struct Asset {
    /// Its path below `web/`.
    pub path: &'static str,
    /// The `Content-Type` it is served with.
    pub content_type: &'static str,
    /// Its bytes, exactly as they are in the repository.
    pub bytes: &'static [u8],
}

/// Declares every embedded file once: a name for the code that serves it,
/// and its row in [`ALL`]. A row cannot be in one and missing from the other.
macro_rules! assets {
    ($($name:ident: $path:literal, $content_type:ident;)+) => {
        $(
            #[doc = concat!("`web/", $path, "`")]
            pub static $name: Asset = Asset {
                path: $path,
                content_type: $content_type,
                bytes: include_bytes!(concat!("../web/", $path)),
            };
        )+

        /// Every embedded file.
        pub static ALL: &[&Asset] = &[$(&$name),+];
    };
}

assets! {
    INDEX: "index.html", HTML;
    REVEAL: "s.html", HTML;
    GENERATE: "generate.html", HTML;
    ABOUT: "about.html", HTML;
    NOT_FOUND: "404.html", HTML;
    ROBOTS: "robots.txt", TEXT;
    FAVICON: "favicon.ico", ICON;
    APP_CSS: "assets/app.css", CSS;
    CRYPTO_MJS: "assets/crypto.mjs", JAVASCRIPT;
    API_MJS: "assets/api.mjs", JAVASCRIPT;
    UI_MJS: "assets/ui.mjs", JAVASCRIPT;
    CREATE_MJS: "assets/create.mjs", JAVASCRIPT;
    REVEAL_MJS: "assets/reveal.mjs", JAVASCRIPT;
    GENERATE_MJS: "assets/generate.mjs", JAVASCRIPT;
    FAVICON_32: "assets/favicon-32x32.png", PNG;
    APPLE_TOUCH_ICON: "assets/apple-touch-icon.png", PNG;
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    // A SHA-256 digest is exactly 32 bytes, so the zip covers `out` completely.
    for (to, from) in out
        .iter_mut()
        .zip(digest::digest(&digest::SHA256, bytes).as_ref())
    {
        *to = *from;
    }
    out
}

/// One SHA-256 value that stands for the whole embedded front end.
///
/// It is the hash of a manifest with one line for each file, in byte-wise
/// ascending order of the paths:
///
/// ```text
/// <sha256 of the file, 64 hex characters><two spaces><path below web/>\n
/// ```
///
/// Those are the bytes that this prints in a checkout:
///
/// ```text
/// cd web && find . -type f | sed 's|^\./||' | LC_ALL=C sort | xargs shasum -a 256
/// ```
///
/// So appending `| shasum -a 256` gives the value that this binary reports
/// in `--version`, in its `startup` line and in `GET /api/v1/config`, and
/// anyone can check which front end a binary carries.
pub fn manifest_sha256() -> [u8; 32] {
    static MANIFEST: LazyLock<[u8; 32]> = LazyLock::new(|| {
        let mut files = ALL.to_vec();
        // `str` compares byte by byte, which is the order of `LC_ALL=C sort`.
        files.sort_unstable_by_key(|file| file.path);
        let mut manifest = String::new();
        for file in files {
            // Writing to a `String` cannot fail.
            let _ = write_hex(&mut manifest, &sha256(file.bytes));
            manifest.push_str("  ");
            manifest.push_str(file.path);
            manifest.push('\n');
        }
        sha256(manifest.as_bytes())
    });
    *MANIFEST
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        fmt::Write as _,
        path::{Path, PathBuf},
    };

    use super::*;

    fn hex(bytes: &[u8]) -> String {
        let mut text = String::new();
        for byte in bytes {
            write!(text, "{byte:02x}").unwrap();
        }
        text
    }

    /// Every file under `directory`, by its path below `root` with `/`
    /// between the parts.
    fn files_below(root: &Path, directory: &Path, found: &mut BTreeMap<String, Vec<u8>>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path: PathBuf = entry.unwrap().path();
            if path.is_dir() {
                files_below(root, &path, found);
            } else {
                let relative: Vec<&str> = path
                    .strip_prefix(root)
                    .unwrap()
                    .iter()
                    .map(|part| part.to_str().unwrap())
                    .collect();
                found.insert(relative.join("/"), std::fs::read(&path).unwrap());
            }
        }
    }

    /// `web/` as it is on disk now: a `BTreeMap` of `String`s iterates in
    /// byte-wise ascending order, which is the order of the manifest.
    fn on_disk() -> BTreeMap<String, Vec<u8>> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("web");
        let mut found = BTreeMap::new();
        files_below(&root, &root, &mut found);
        found
    }

    #[test]
    fn sha256_matches_the_published_test_vectors() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn the_table_and_the_directory_agree_file_for_file() {
        let disk = on_disk();
        let table: BTreeMap<String, Vec<u8>> = ALL
            .iter()
            .map(|file| (file.path.to_owned(), file.bytes.to_vec()))
            .collect();
        // No path is listed twice: the map would have swallowed one of them.
        assert_eq!(table.len(), ALL.len());
        assert_eq!(ALL.len(), 16);

        let listed: Vec<&String> = table.keys().collect();
        let present: Vec<&String> = disk.keys().collect();
        assert_eq!(listed, present, "the table and web/ name different files");
        for (path, bytes) in &table {
            assert!(
                disk[path] == *bytes,
                "{path} is not embedded as it is on disk"
            );
            assert!(!bytes.is_empty(), "{path} is empty");
        }
    }

    #[test]
    fn every_file_has_the_content_type_of_its_extension() {
        for file in ALL {
            let extension = file.path.rsplit_once('.').unwrap().1;
            let expected = match extension {
                "html" => "text/html; charset=utf-8",
                "css" => "text/css; charset=utf-8",
                "mjs" => "text/javascript; charset=utf-8",
                "txt" => "text/plain; charset=utf-8",
                "ico" => "image/x-icon",
                "png" => "image/png",
                other => panic!("{} has the unknown extension {other}", file.path),
            };
            assert_eq!(file.content_type, expected, "{}", file.path);
        }
    }

    /// The names that the route table and the 404 handler use.
    #[test]
    fn the_names_point_at_their_files() {
        let named = [
            (&NOT_FOUND, "404.html"),
            (&INDEX, "index.html"),
            (&REVEAL, "s.html"),
            (&GENERATE, "generate.html"),
            (&ABOUT, "about.html"),
            (&ROBOTS, "robots.txt"),
            (&FAVICON, "favicon.ico"),
            (&API_MJS, "assets/api.mjs"),
            (&APP_CSS, "assets/app.css"),
            (&APPLE_TOUCH_ICON, "assets/apple-touch-icon.png"),
            (&CREATE_MJS, "assets/create.mjs"),
            (&CRYPTO_MJS, "assets/crypto.mjs"),
            (&FAVICON_32, "assets/favicon-32x32.png"),
            (&GENERATE_MJS, "assets/generate.mjs"),
            (&REVEAL_MJS, "assets/reveal.mjs"),
            (&UI_MJS, "assets/ui.mjs"),
        ];
        let disk = on_disk();
        for (file, path) in named {
            assert_eq!(file.path, path);
            assert!(disk[path] == file.bytes, "{path}");
        }
    }

    /// The manifest, worked out again from the files on disk and with
    /// nothing of the table: the lines that `shasum -a 256` prints for the
    /// sorted paths, hashed.
    #[test]
    fn the_manifest_equals_an_independent_computation() {
        let mut lines = String::new();
        for (path, bytes) in on_disk() {
            let digest = digest::digest(&digest::SHA256, &bytes);
            writeln!(lines, "{}  {path}", hex(digest.as_ref())).unwrap();
        }
        // One line a file. `.` sorts before `l` and digits before letters,
        // as they do for `LC_ALL=C sort`.
        let paths: Vec<&str> = lines
            .lines()
            .map(|line| line.split_once("  ").unwrap().1)
            .collect();
        assert_eq!(paths.len(), 16);
        assert_eq!(paths[0], "404.html");
        assert_eq!(paths[3], "assets/app.css");
        assert_eq!(paths[4], "assets/apple-touch-icon.png");
        assert_eq!(paths[15], "s.html");

        let expected = digest::digest(&digest::SHA256, lines.as_bytes());
        assert_eq!(hex(&manifest_sha256()), hex(expected.as_ref()));
        // And it is one value, however often it is asked for.
        assert_eq!(manifest_sha256(), manifest_sha256());
    }
}
