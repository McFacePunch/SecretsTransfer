# SecretsTransfer protocol, version 1

This is the reference for anyone who writes an independent client or reviews the format. It describes the link, the encrypted blob, the plaintext frame inside the blob, and the HTTP API, as they are built in [`web/assets/crypto.mjs`](../web/assets/crypto.mjs) and [`web/assets/api.mjs`](../web/assets/api.mjs). A client written from this document alone interoperates in both directions with the web pages that the server serves (from here on: the pages). The pages open what it creates, and it opens what the pages create.

Conventions: byte offsets start at 0. Integers of more than one byte are big-endian (most significant byte first). Hex is lowercase. 1 KiB is 1024 bytes and 1 MiB is 1024 KiB. "Must" marks what a client has to do to interoperate or to keep what the format promises.

## 1. Scope and versions

Version 1 has three parts. Each has its own version marker, so one part can change without the others. A client must refuse a version it does not know, and show nothing.

| Part | Marker of version 1 | If the marker is anything else |
|---|---|---|
| Link ([section 3](#3-the-link)) | The fragment (the part of the link from the `#` on) starts with `#1.`, the version and a dot. | It is not a version 1 link. Refuse it and send nothing. |
| Blob, with the frame inside it (sections [4](#4-the-blob) to [7](#7-file-names)) | The first byte is `0x01`. | Do not decrypt or interpret it. `crypto.mjs` gives this a code of its own, `bad_version`, so that the user can be told that the secret is in a format this client cannot read, and not that it is damaged. The server of this version does not store such a blob. |
| HTTP API ([section 8](#8-the-http-api)) | Every path starts with `/api/v1`. | The server answers unknown paths under `/api/` with `404 not_found`. |

How the server stores items, what it logs and how it is deployed is not part of the protocol. It is in [OPERATIONS.md](OPERATIONS.md). What the design protects, and what it does not, is in [SECURITY.md](../SECURITY.md).

## 2. Overview

An *instance* is one running installation of the server. A *client* is whatever runs at the sender's or the recipient's end: the pages in a browser, the reference client [`examples/st.mjs`](../examples/st.mjs), or a program of your own. A *view* is one successful reveal; the API calls it a read.

1. **Create.** The sender's client asks the instance for its limits (`GET /api/v1/config`).
2. It builds the *frame*: the kind of item, the file name, the content and zero padding ([section 5](#5-the-frame)).
3. It makes a new random 32-byte key and a new random 12-byte IV (initialisation vector), and encrypts the frame with the cipher AES-256-GCM. A version byte, the IV, the ciphertext (the encrypted frame) and the authentication tag together are the *blob* ([section 4](#4-the-blob)).
4. It uploads the blob (`POST /api/v1/secrets`) and says how long the item may live and how many views it allows. The server stores the blob under a random 16-byte id of its own choosing and returns the id.
5. The client computes a 2-byte check value from id and key and puts all three into the link ([section 3](#3-the-link)). The sender passes the link to the recipient over a channel of their choice.
6. **Reveal.** The recipient's client reads id and key from the link and verifies the check value. A damaged link ends here: nothing is sent.
7. When the user asks for it, the client sends the id (`POST /api/v1/secrets/reveal`). The server returns the blob and counts one view in the same step.
8. The client decrypts the blob with the key from the link, checks the frame ([section 6](#6-opening)), and only then shows the text or offers the file.

The server gets the blob, the lifetime and the number of views, and later its own id again in reveal and delete requests. The blob holds the IV, and its length shows the size of the secret, rounded up to the next 1 KiB ([section 11](#11-what-version-1-does-not-do) has the exact rule). Like any server, it also sees the network address and the time of each request. The key, the check value and the unencrypted frame are never sent to it: stored secrets are unreadable to the server. That does not make the server harmless. Whoever controls the server, or a proxy in front of it, can serve altered JavaScript to browsers and capture secrets that are created or opened in a browser after that. A client that runs from its own copy of the code, such as the reference client, runs nothing the server sends. That helps only when both ends use such a client. [SECURITY.md](../SECURITY.md) lists the known limits.

## 3. The link

```text
<origin>/s#1.<id>.<key>.<check>
https://secrets.example/s#1.00112233445566778899aabbccddeeff.FX-aAx7nzjRl57CsJB6fuCo2sZZ5Ouir_BgJLYlLjYU.b66c
```

The parts after the `#` are joined by single dots. The *fragment* (the `#` and everything after it) is 84 characters long.

| Part | Text | Bytes | Made by |
|---|---|---|---|
| `<origin>` | scheme, host and (where it is not the default) port of the instance, for example `https://secrets.example`, with no slash at the end | – | the address of the instance |
| `/s` | the path of the reveal page | – | fixed |
| `1` | the link version | – | fixed |
| `<id>` | 32 characters from `0-9a-f` | 16 | the server, from a cryptographic random number generator |
| `<key>` | 43 characters from `A-Z a-z 0-9 - _`: base64url (base64 with `-` and `_` in place of `+` and `/`) without `=` padding | 32 | the sender's client, at random |
| `<check>` | 4 characters from `0-9a-f` | 2 | the sender's client, computed |

**One spelling per key.** 43 base64url characters hold 258 bits and the key has 256, so the last character carries two unused bits. They must be zero: the last character is one of `A E I M Q U Y c g k o s w 0 4 8`. A key that ends in any other character is refused, so that a key has exactly one spelling. A decoder that ignores those bits needs a check of its own, for example encoding the 32 bytes again and comparing.

**The check value** is the first two bytes of SHA-256 (a hash function: it turns any input into 32 bytes) over the text `<id>.<key>`, written as 4 lowercase hex characters. The input is the 76 ASCII characters exactly as they stand in the link: the 32 characters of the id, one dot, the 43 characters of the key. It is not the decoded bytes. The check catches a link that was cut off or mistyped before anything is sent. Without it, a link with a whole id and a damaged key would use up a view and then fail to decrypt. It is not a security feature: anyone can compute it, and it says nothing about who made the link. It has 16 bits: of the damaged links that still have the right shape, about one in 65,536 passes. Such a link then gets a 404 or fails to decrypt.

**Building** (`makeLink`). Take the origin of the instance that stored the blob (the pages use `location.origin`), remove any slashes from its end, and append `/s#1.`, the id, a dot, the key, a dot and the check. Build the link only after the create request has succeeded, with the id from its answer. `makeLink` refuses, with the code `bad_link`, an origin that is not a string, an id that is not 32 lowercase hex characters and a key that is not in its one spelling. It does not check that the origin is an origin: `https://secrets.example/sub/` gives a link that starts `https://secrets.example/sub/s#1.`.

**Parsing** (`parseLink`), in this order. Every failure means "not a complete, undamaged version 1 link", and nothing is sent.

1. Find the first `#` in the input. Without one there is no link. The parser ignores everything before it, so words in front of the link do no harm unless they contain a `#`.
2. From that `#` on, the text must match `^#1\.([0-9a-f]{32})\.([A-Za-z0-9_-]{43})\.([0-9a-f]{4})`. Upper-case hex is refused, in the id and in the check. So is a space, a tab or a line break inside the link.
3. The key must have the one spelling described above.
4. Compute the check from the id and the key as they stand in the link, and compare it with the 4 characters given.
5. Text after the check is ignored. A link that picked up a full stop, a bracket or more words from the message after it still parses.

The committed clients do not give `parseLink` a pasted text as it is. The reveal page gives it `location.hash`: the fragment of the address, as the browser parsed it. The reference client parses its whole input as a URL, which must be an `http:` or `https:` URL. It takes the origin for its API calls from that URL, does not look at the path, and gives `parseLink` the fragment. So the reference client differs from the steps above in two ways. A URL parser removes tabs and line breaks wherever they stand, so a link with a tab or a line break inside it opens there, although step 2 refuses it. (One exception: a link that the command line reads from standard input ends at its first line break.) And words before the link make the input no URL, so it is refused there, although step 1 allows them. In both clients nothing is sent unless `parseLink` accepts what it is given.

**Handling the fragment.** The fragment holds the key. Browsers do not send a fragment to the server, and a client must never send the key or the whole link to the server or anywhere else. The reveal page copies `location.hash` into memory and replaces the address with `/s` (`history.replaceState`) in its first two statements, before it looks at the link and before any request. If that fails, it stops. It then makes no API request, not even for the configuration, until the user presses Reveal: a program that only loads the page, such as a link preview, uses up no view. It uses the key for one decryption and then drops it, and it clears the page when the user leaves. The browser itself keeps the address that a document was opened with, the whole link, for as long as that document exists: `performance.getEntriesByType('navigation')[0].name` still gives it after the address was replaced, after the reveal and after the page was left (Chrome 157 and Firefox 160). So does `navigation.activation.entry.url` in Chrome 157, and in Firefox 160 where the page was reached from another page of its tab. For a page that is the first of its tab or window, which is how a link from a mail or chat program opens, `navigation.activation` is null in Firefox 160. No page can clear either of the two, and only script of the page's own origin or a person at the developer console can read them. A client of your own should treat the link like a password and keep it out of logs, error messages and command lines (the reference client can read it from standard input).

## 4. The blob

The *blob* is the encrypted item: what is uploaded, stored and handed out again. The server looks at its length and its first byte and treats the rest as opaque. A blob is 29 + F bytes long, where F is the length of the frame: 1053, 2077, 3101 and so on.

| Offset | Length | Field | Content |
|---|---|---|---|
| 0 | 1 | version | `0x01` |
| 1 | 12 | IV | random bytes, new for every blob |
| 13 | F | ciphertext | the encrypted frame; F is a multiple of 1024 |
| 13 + F | 16 | tag | the AES-GCM authentication tag |

- **Cipher.** AES-256-GCM with a 32-byte key, a 12-byte IV (other texts call it a nonce) and a 16-byte tag. GCM is authenticated encryption: with a wrong key or a changed blob, decryption fails instead of returning something else. The ciphertext is as long as the plaintext. The tag follows it directly, which is how WebCrypto (the cryptography built into browsers and into Node) returns the two; a library that returns the tag separately needs them joined in this order.
- **Additional authenticated data** (bytes that the tag covers but that are not encrypted): exactly one byte, `0x01`, the version byte. A blob that was sealed with other additional data, or with none, does not open.
- **Key and IV.** Both must come from a cryptographically secure random number generator (`crypto.getRandomValues` in the pages), and both are new for every blob. A key encrypts exactly one blob: never a second one, not even with a new IV. `seal()` in `crypto.mjs` makes both itself and accepts neither from its caller. There is no key derivation: the 32 random bytes are the AES key as they are.

## 5. The frame

The *frame* is the plaintext that is encrypted into the blob.

| Offset | Length | Field | Content |
|---|---|---|---|
| 0 | 1 | kind | `0x00` text, `0x01` file |
| 1 | 1 | N | length of the name in bytes, 0 to 255; always 0 for text |
| 2 | N | name | the file name in UTF-8 ([section 7](#7-file-names)) |
| 2 + N | 4 | L | length of the content in bytes, unsigned 32-bit, big-endian |
| 6 + N | L | content | text: the text in UTF-8; file: the bytes of the file |
| 6 + N + L | P | padding | P bytes of `0x00` |

- **Kinds and name.** A text item has no name (N = 0). Its content is the text in UTF-8, unchanged: no byte-order mark (U+FEFF) is added or removed, and line endings stay as they are. A file item has the bytes of the file as its content. Its name is valid UTF-8 of at most 255 bytes, the most that the one byte N can say. The name may be empty (N = 0): the recipient then uses the fallback name of section 7.
- **Length.** L counts the content only. The field allows up to 4294967295 bytes, and `seal()` refuses more with `too_large`; the limit that matters is the instance's `max_bytes`. L = 0 is valid. The pages and the reference client refuse to send an empty secret, a text or a file of 0 bytes, and the create page also refuses a text that holds white space only. That is their choice and not a rule of the format.
- **Padding.** P is the smallest number of zero bytes that brings the frame to a multiple of 1024: `P = (1024 - (6 + N + L) mod 1024) mod 1024`, which is 0 to 1023. The frame is then `F = ceil((6 + N + L) / 1024) * 1024` bytes long. When 6 + N + L is already a multiple of 1024 there is no padding at all. On opening, a frame with any other padding is refused: a padding byte that is not zero, or more padding than the rule gives, such as one more block of zeros. So an item (kind, name, content) has exactly one frame, and every client accepts the same frames.
- **Sizes.** The smallest frame is 1024 bytes and the smallest blob is 1053 bytes. One block holds up to 1018 bytes of name and content together. A text of 1018 bytes gives a frame of 1024 bytes without padding; a text of 1019 bytes gives a frame of 2048 bytes with 1023 bytes of padding.
- **What `seal()` writes.** `seal()` takes `{kind: 'text', text}` with a string, or `{kind: 'file', name, data}` with the bytes as a `Uint8Array` (JavaScript's byte array). For anything else it throws a `TypeError`, which has no code. Two of its results are easy to miss. First, a text is not always stored unchanged. A JavaScript string can hold an unpaired surrogate: one half of the pair of 16-bit units with which UTF-16 writes a character above U+FFFF. Such a string has no UTF-8 form. `seal()` writes U+FFFD, the replacement character, in place of the surrogate, as JavaScript's `TextEncoder` does, and the recipient gets a text that differs from the sender's. A client of your own may refuse such a text instead. It must not write the surrogate itself as three bytes: check 12 of [section 6](#6-opening) refuses such a frame, after the view is used. Second, `seal()` never writes N = 0 for a file. Its sanitiser ([section 7](#7-file-names)) has already turned an empty name into `download.bin` (N = 12), and those 12 bytes count against `content_max` below. A frame with N = 0 comes from another client, or from the vector `file-without-name`, and is valid.

**Largest content.** The instance's `max_bytes` ([section 8](#get-apiv1config)) limits the blob, not the content. `maxPlaintextBytes` derives the room for name and content together:

```text
frame_max   = floor((max_bytes - 29) / 1024) * 1024
content_max = max(0, frame_max - 6)                    and never more than 4294967295
```

A text may have up to `content_max` bytes of UTF-8, and a file up to `content_max - N` bytes. With the default `max_bytes` of 10485760 (10 MiB): floor(10485731 / 1024) = 10239 blocks, so `frame_max` = 10484736 and `content_max` = 10484730 bytes. The blob for that is 10484765 bytes long. Check the size before sealing, as the pages and the reference client do.

## 6. Opening

A client must make every check below before it shows, saves or passes on anything. If one fails, it shows nothing. `open()` in `crypto.mjs` makes them in this order, and the last column is the code it fails with. For a file, the name then goes through the sanitiser of [section 7](#7-file-names). The sanitiser removes path separators and certain other characters, turns a run of blanks into one space, shortens a long name and changes a name that Windows reserves. It does not make a name trustworthy.

| # | Check | Code |
|---|---|---|
| 1 | The key is 43 base64url characters in its one spelling ([section 3](#3-the-link)). | `bad_link` |
| 2 | The blob is not empty. | `corrupt` |
| 3 | Its first byte is `0x01`. | `bad_version` |
| 4 | It is at least 29 bytes long. | `corrupt` |
| 5 | AES-256-GCM decryption succeeds, with IV = bytes 1 to 12, additional data = the one byte `0x01`, tag = the last 16 bytes, and ciphertext = everything between. | `corrupt` |
| 6 | The frame is not empty, and its length is a multiple of 1024. | `corrupt` |
| 7 | kind is `0x00` or `0x01`. | `corrupt` |
| 8 | For text, N is 0. | `corrupt` |
| 9 | 6 + N + L is not larger than the frame. L can be as large as 4294967295, so compute the sum in more than 32 bits: in 32 bits it wraps around, and a hostile L passes this check. | `corrupt` |
| 10 | The length of the frame is exactly ceil((6 + N + L) / 1024) × 1024. | `corrupt` |
| 11 | Every byte after the content is `0x00`. | `corrupt` |
| 12 | For text, the content is valid UTF-8. For a file, the name is valid UTF-8. | `corrupt` |

- Check 3 comes before decryption, so that a blob in a later format is reported as that and not as damage. Check 5 fails for a wrong key, for a blob that was changed, cut short or extended, and for other additional data. These share one code on purpose: a client cannot tell them apart and should not guess.
- UTF-8 decoding is strict. An invalid sequence is an error and is not replaced: that includes overlong forms (a character written in more bytes than it needs), encoded surrogates (U+D800 to U+DFFF written as three bytes each, which UTF-8 does not allow) and values above U+10FFFF. A U+FEFF at the start of a text is content and stays. The content of a file is not decoded: any bytes are valid.
- Use no plaintext before the tag has been verified. WebCrypto returns nothing when the tag is wrong; a streaming decryptor may hand out unverified bytes first.
- When a client opens a blob, the server has already counted the view. A failure here does not give the view back.
- What comes out is still input from a sender who is not trusted. The pages put a text only into a text field. The reference client shows control characters as escapes such as `\x1b` when it prints a text to a terminal.

## 7. File names

A recipient must not trust the name in a frame. The sender is not trusted, and anyone can build a frame by hand that carries any name of up to 255 bytes of valid UTF-8: a path such as `../../x`, a hidden file, a name whose extension is reversed on screen by U+202E. A client must sanitise the name after decrypting, before it shows the name or saves under it. The frame carries no MIME type (a label such as `image/png` for the kind of data in a file): decide nothing from the name, and do not open or render a file because of it.

`sanitizeFileName` in `crypto.mjs` runs on both sides: at the sender before the name goes into the frame (inside `seal()`), and at the recipient after decryption (inside `open()`). The reveal page runs it once more where it shows the name, and the reference client once more where it reports the name. The sender's pass keeps odd names out of frames. Only the recipient's pass protects the recipient. Its rules, in order:

1. An input that is not a string counts as the empty name.
2. Remove these characters wherever they stand:
   - the control characters U+0000 to U+001F and U+007F to U+009F;
   - the path separators `/` and `\`;
   - `<` `>` `:` `"` `|` `?` `*`, which Windows reserves;
   - the bidirectional controls U+061C, U+200E, U+200F, U+202A to U+202E and U+2066 to U+2069, which can make `exe.txt` read as `txt.exe`;
   - U+2028, U+2029, U+206A to U+206F and U+FEFF;
   - unpaired UTF-16 surrogates (a decoded frame cannot contain one; a sender's string can).
3. Turn every run of blanks into one space (U+0020). A blank is a white-space character, or one of U+115F, U+1160, U+2800, U+3164 and U+FFA0, which are drawn as a blank without being white space. White space is what JavaScript's `\s` matches. After step 2 that is U+0020, U+00A0, U+1680, U+2000 to U+200A, U+202F, U+205F and U+3000. A run is one blank or more, so a single U+00A0 becomes a space as well, and from here on the only white space in a name is U+0020. A page shows a run of spaces as one space, and a list of files cuts a long name short: with a run of blanks in it, the name that is shown would not be the name that is saved. Characters without width, such as U+200B, U+200C, U+200D and U+2060, are not blanks and stay as they are: U+200C and U+200D are needed by some scripts and by emoji, and a character without width moves nothing that a reader sees.
4. Remove dots, white space, hyphens (U+002D) and tildes (U+007E) from the start, and dots and white space from the end, until neither end has one. A shell reads a name that starts with a hyphen as an option, and a tilde at the start as a home directory.
5. If the name has more than 100 characters or more than 255 bytes of UTF-8, shorten it. A character is a Unicode code point: every count of characters in this rule is a count of code points, not of the 16-bit units of a JavaScript string. An *extension* is a dot and after it 1 to 15 characters that are neither dots nor white space, at the very end of the name. Set the extension aside if there is one. Cut the rest to 100 characters minus the length of the extension, and that length includes the dot. Then drop characters from its end, but never its last one, until rest and extension together fit in 255 bytes. Remove dots and white space from both ends of the rest, and put the extension back.
6. If the result is a Windows device name (a name that Windows opens as a device instead of a file), put `_` in front and apply step 5 again. To decide, take the part before the first dot, drop white space from its end and convert it to upper case (JavaScript's `toUpperCase()`). It is a device name if that gives `CON`, `PRN`, `AUX`, `NUL`, `CONIN$` or `CONOUT$`, or `COM` or `LPT` followed by one of `0` to `9`, `¹`, `²` or `³` (U+00B9, U+00B2, U+00B3). Outside ASCII, the conversion matters for one character only: U+0131 (dotless i) becomes `I`, so `con`, U+0131, `n$` counts as `CONIN$`. No other character outside ASCII is turned into part of one of these names.
7. If nothing is left, the name is `download.bin`.

The result is never empty, has at most 100 characters and at most 255 bytes, is not a device name, and does not change when the rules are applied to it again. It does not start with a dot, a hyphen or a tilde, and the only blanks in it are single spaces between other characters. The rules promise no more than that, and a name that passes them can still mislead: `photo.jpg.exe` passes unchanged, and so does a name with the invisible characters U+200B or U+2060 in it. `invoice.pdf` followed by 80 spaces and `.exe` keeps one of the spaces and becomes `invoice.pdf .exe`. Two vectors show the rules at work. `file-unsafe-name` stores `..\..\docs/re`, then U+202E, then `port?.txt` and a space, and opens as `docsreport.txt`. `file-without-name` stores an empty name and opens as `download.bin`.

A client of your own should apply these rules when it sends, and may be stricter than them when it opens. All that the frame itself requires of a name is valid UTF-8 of at most 255 bytes. A client should also show the name before it saves, and never write over an existing file. The reference client saves under no name of the sender's at all, because a name that passes the rules can still be one that other programs load by name, such as `Makefile` or `conftest.py`. It reports the sanitised name on standard error and saves the file as `st-received-<12 hex digits>.bin`: the digits are drawn at random, and the file is created exclusively, so nothing is ever written over. Its `--out` option is the way to choose a name. The pages offer a file only as a download of type `application/octet-stream`, after a click.

## 8. The HTTP API

### General rules

- **Transport.** The API is on the instance's origin, under `/api/v1`. The server speaks HTTP/1.1 only and answers one request per connection: it closes the connection after the response. TLS (the encryption under HTTPS) comes from the server itself or from a proxy in front of it. [`web/assets/api.mjs`](../web/assets/api.mjs) is the committed client, and the only code in the pages that makes requests.
- **Keep the connection open until the answer has arrived.** A client that closes its sending side while it waits (a half-close) is taken for a client that has left, by this server and by most proxies. Its request is dropped. A reveal that the server had already sent to its store has then used its view, and the blob is not delivered. A reveal or a create that still waited for its turn at the store is not carried out: it uses no view and stores nothing. The client that left cannot know which of the two it was.
- **Spelling.** Send requests as this section shows them: the media type without parameters, a `Content-Length` on every `POST`, `ttl` before `reads`, numbers without leading zeros, and the JSON body without white space. That is what the committed clients send. The server accepts a little more, and a client may rely on this much and on nothing beyond it:
  - A media type is compared without regard to case, and parameters after it (such as `; charset=utf-8`) are ignored. A request with two `Content-Type` headers is refused.
  - `ttl` and `reads` may come in either order.
  - A number may have leading zeros: `ttl=0060` is 60.
  - The JSON body may contain white space where JSON allows it.
  - A reveal or a delete may come without a `Content-Length`, as a chunked body. The cap of 256 bytes holds all the same. A create must have a `Content-Length`.
- **Same origin only.** The server sets no cookies and sends no CORS headers (the headers with which a server lets pages of other sites read its answers), and an `OPTIONS` request is never granted: it gets `405` on a path that the service has, `404` on any other, and `403 forbidden` where one of the two headers below refuses it, which is the answer to a browser's preflight for a page of another site: that request carries `Sec-Fetch-Site: cross-site` (Chrome 157). Pages on other origins therefore cannot use the API from a browser. Programs that are not browsers can. A request that is not `GET` or `HEAD` is refused with `403 forbidden` in two cases, by two headers that browsers add and that a program which is not a browser need not send:
  - It carries a `Sec-Fetch-Site` header (it says where a request comes from) with a value other than `same-origin` or `none`.
  - It carries an `Origin` header (it names the page that sent the request) whose value is `null`, or whose value begins with `http://` and names its host by a DNS name. After `http://` only these pass, each alone or followed by a colon and a port number: an IPv4 address in dotted form, an IPv6 address in brackets, `localhost`, and a name that ends in `.localhost` and is made of nothing but the letters `a` to `z`, digits, hyphens, underscores and dots. The two names may also end in one dot. Upper and lower case are the same, in `http://` and in the names. A value that does not begin with `http://`, such as an `https://` origin, passes.

  A request with several lines of one of these headers must pass with each line. The second case is for an instance that a browser reaches over plain HTTP: a page of another site can make its own name resolve to the address of such an instance (DNS rebinding), and the browser then takes that page's requests for requests to the page's own origin. Its `Origin` still names it. `null` is refused because a page can make its browser send that in place of its origin. With every `POST` that `api.mjs` makes, browsers send the real origin, and with its one `GET` no `Origin` at all (Chrome 157 and Firefox 160). `GET` and `HEAD` are never refused for these headers, so such a page can still read what anyone can read: the pages and `/api/v1/config`.
- **Ids are the only credential, and stay out of addresses.** There are no accounts, tokens or sessions. Whoever knows an id can use up or destroy that item; reading it takes the key as well. An id travels only in a JSON body, never in a path or a query string. No route has a path parameter. Query strings are ignored everywhere except on create.
- **Errors and request ids.** An error is a status and the body `{"error":"<code>"}` with `Content-Type: application/json`. The codes are the fixed strings in the [table below](#error-codes), and no other error text is sent. Every response, also an error, carries `X-Request-Id`: 16 lowercase hex characters that name that one request in the server's log. It is not a secret: quote it when you report a problem to the operator. One exception: a request that is not valid HTTP, or whose head is too large (more than 16 KiB, or more than 100 header lines), or whose `Content-Length` is 18446744073709551614 or 18446744073709551615 with no `Transfer-Encoding` line before it, is answered below the application with a bare 400 or 431, without this body and without a request id. A connection that begins with the preface of HTTP/2 gets no answer.
- **Times** are lengths in seconds, never clock times, so the clocks of client and server need not agree.
- **No caching, no redirects.** Responses are marked `Cache-Control: no-store, no-transform`. `api.mjs` asks for `cache: 'no-store'` on every request, sends no referrer and treats a redirect as a failure.

### GET /api/v1/config

The answer is `200` with `Content-Type: application/json`. With the default settings it holds these values (white space added here):

```json
{"max_bytes": 10485760, "ttl": {"min": 60, "default": 86400, "max": 604800},
 "reads": {"default": 1, "max": 100, "unlimited": true}, "create_allowed": true, "logs_client_ip": true,
 "contact": null, "version": "0.2.0", "assets": "<64 hex characters>"}
```

| Field | Type | Meaning |
|---|---|---|
| `max_bytes` | number | The largest blob the server stores, in bytes. This is the blob, not the content: [section 5](#5-the-frame) derives the largest content. |
| `ttl.min` | number | The shortest lifetime that may be asked for, in seconds. Always 60. |
| `ttl.default` | number | The lifetime of an item that is created without `ttl`. |
| `ttl.max` | number | The longest lifetime that may be asked for. |
| `reads.default` | number | The number of views of an item that is created without `reads`, 1 to 254. |
| `reads.max` | number | The largest number of views that may be asked for, 1 to 254. |
| `reads.unlimited` | boolean | Whether `reads=unlimited` may be asked for. |
| `create_allowed` | boolean | Whether the client that asks may create. An operator can restrict creating to certain networks. Opening is never restricted. |
| `logs_client_ip` | boolean | Whether this instance logs client addresses. |
| `contact` | string or null | The operator's contact, or null. |
| `version` | string | The version of the server. |
| `assets` | string | The manifest hash: one SHA-256 value that identifies the pages embedded in the server, as 64 hex characters. It comes from the server, so it cannot vouch for the server. |

`api.mjs` requires the numbers to be whole and at least 1 and the three flags to be booleans. Otherwise it refuses the whole answer, with the code `bad_response` ([Error codes](#error-codes)). It does the same for a `contact` that is neither a string nor null. A missing `contact` counts as null, and so does a `version` or an `assets` that is missing or not a string. It ignores members it does not know, does not compare the bounds with each other, and does not look at the `Content-Type` of this answer. Before a create, a client should check `create_allowed`, choose `ttl` and `reads` inside the bounds, and derive the largest content from `max_bytes`. The create page does this when it loads, and sends nothing else until the user presses its button.

### POST /api/v1/secrets (create)

The request is `POST /api/v1/secrets?ttl=<seconds>&reads=<views>` with `Content-Type: application/octet-stream`, a `Content-Length`, and the blob as its body. For example: `POST /api/v1/secrets?ttl=3600&reads=1` with a body of 1053 bytes.

- `Content-Length` is required: there are no chunked uploads (`Transfer-Encoding: chunked`).
- `ttl` is the lifetime in seconds, from `ttl.min` to `ttl.max`. `reads` is the number of views, from 1 to `reads.max`, or the lower-case word `unlimited` where `reads.unlimited` is true: any number of views until the item expires. Both numbers are written in decimal digits only: no sign, no space, no decimal point.
- Each of the two is optional (the operator's default applies) and may appear at most once. Any other parameter, a repeated one, an empty value or a percent-encoded one (such as `%31` for `1`) is refused. The committed clients always send both.

The server checks in this order, and the first failure decides the answer. Of the blob it checks only the length (29 bytes to `max_bytes`) and the first byte: everything else in the blob is opaque to it.

| # | The server checks that | If not |
|---|---|---|
| 1 | the content type is `application/octet-stream` | `415 unsupported_media_type` |
| 2 | there is a `Content-Length` | `411 length_required` |
| 3 | the declared length is not above `max_bytes` | `413 too_large` |
| 4 | the declared length is at least 29 | `400 bad_request` |
| 5 | the query is well formed, and `ttl` and `reads` are within what the instance allows | `400 bad_request` |
| 6 | this client is allowed to create | `403 create_not_allowed` |
| 7 | this client's upload allowance is not used up | `429 rate_limited` |
| 8 | there are not too many transfers at once | `503 busy` |
| 9 | the body is exactly as long as declared | `400 bad_request` |
| 10 | the first byte is `0x01` | `400 bad_request` |
| 11 | the store (where the server keeps the blobs) has room | `507 storage_full` |
| 12 | the store can be reached | `503 unavailable` |

A refusal that is decided from the head of a request is sent with the body unread, and the connection is closed. Whatever the path, that is `403 forbidden` ([Same origin only](#general-rules)), `405`, `404` for an unknown path, and `503 busy` at a client's share of the connections ([section 9](#9-limits)). Of a create it is also a refusal by check 1, 2 or 3 (`415`, `411`, `413`), and of a reveal or a delete `415`, and `413` for a declared length above 256 bytes. A create that is refused by one of the checks 4 to 8 (`400`, `403 create_not_allowed`, `429`, `503 busy`) has its body, which is no larger than `max_bytes` by then, read away first, and its answer arrives on a connection that is closed in good order. The exception is a create whose body is held back for `100 Continue`, which is an HTTP/1.1 request whose last `Expect` line is `100-continue`: it is refused without its body being asked for, and no `100 Continue` is sent. Of a reveal and a delete, `400`, `404`, `429`, `503 busy` and `503 unavailable` come after the body, 256 bytes at the most, was read. A body without a `Content-Length` gets its `413` when more than 256 bytes of it have arrived, and the rest is left unread. A `408` leaves unread what had not arrived. A client that goes on sending may see the connection break before it has read the answer.

Success is `201` with the body `{"id":"<32 lowercase hex>","expires_in":<seconds>}`. The server chooses the id and discloses it only after the blob was stored. `expires_in` is the lifetime the server gave the item: show that value, not the one that was asked for. `api.mjs` accepts the answer only with status 201, an id of 32 lowercase hex characters and a whole `expires_in` that is not negative.

### POST /api/v1/secrets/reveal

The request is `POST /api/v1/secrets/reveal` with `Content-Type: application/json` and a body such as `{"id":"00112233445566778899aabbccddeeff"}`. The body has at most 256 bytes and is exactly a JSON object with the one member `id`, a string. The committed clients send the compact form shown, 41 bytes. `api.mjs` sends no request for an id that is not 32 lowercase hex characters. Every reveal that succeeds counts as one view.

Success is `200` with `Content-Type: application/octet-stream`, the blob as the body, and two headers:

| Header | Value |
|---|---|
| `X-Reads-Remaining` | `0`: this was the last view, and the item is now destroyed. A larger number: the views that are left. `unlimited`: any number until the item expires. |
| `X-Expires-In` | The seconds of lifetime that are left, rounded up. `0` when this view destroyed the item. |

A missing, an expired, a used-up and a malformed id all get the same `404 not_found`: same status, same body, same headers. A client cannot tell which it was, and should say so. The pages say "does not exist, has expired, or was already viewed".

`api.mjs` reads `X-Reads-Remaining` as `unlimited` or as 1 to 3 digits, and `X-Expires-In` as 1 to 9 digits. Anything else counts as "the server did not say", and the secret is shown all the same: an unreadable header must not cost the recipient a view that is already used.

Of an answer with status 200, `api.mjs` takes the body for the blob unless it can never be one. Two kinds of body cannot: one of fewer than 29 bytes, whatever else is true of it, and one whose first byte is not `0x01`, unless the answer came as `application/octet-stream` (the media type of its `Content-Type`, without parameters and in any case). Such an answer is as a rule somebody else's: the sign-in page of a proxy, a gateway that answers 200 to everything, an empty body. It can also be what is left of the blob after something on the way cut it short or changed it, and then the view is used. `api.mjs` reports it as `bad_response`, with status 200. Nothing says which it was or what became of the request, and the item may be untouched: the pages say that a view may have been used and leave Reveal usable. Everything else goes to `open()`. A body that starts with `0x01` goes there whatever its `Content-Type` is, and without one, for the reason above. A body with another first byte that came as `application/octet-stream` is a blob of another version, and `open()` reports it as `bad_version`.

### POST /api/v1/secrets/delete

The request is the same as for reveal, sent to `/api/v1/secrets/delete`. The answer is `204` with no body, whether or not the item existed, and also for a malformed id. `503 unavailable` means that the store did not confirm the destruction: the item may still exist. Delete takes only the id, so the sender and every recipient of a link can destroy the item. Reveal and delete share one rate limit per client.

### Health checks and pages

`GET /healthz` answers 200 while the process serves. `GET /readyz` answers 200, or `503 unavailable` while the store is down or the process is shutting down. The pages are static files, served for `GET` and `HEAD`: `/` (create), `/s` (reveal; the page itself reads the fragment of the link), `/generate`, `/about`, `/robots.txt`, `/favicon.ico` and the files under `/assets/`. A `GET` or `HEAD` of an unknown path outside `/api/` gets a fixed 404 page. An unknown path under any other method gets `404 not_found` as JSON, inside `/api/` and outside. A client of your own needs none of these.

### Error codes

| Code | Status | Meaning |
|---|---|---|
| `bad_request` | 400 | The request is not what the endpoint takes: a malformed query, a `ttl` or `reads` the instance does not allow, a blob under 29 bytes or with another first byte, a body that is shorter or longer than declared, a JSON body that is not the object described above. |
| `forbidden` | 403 | The request is not `GET` or `HEAD`, and a header that browsers add says that it does not come from the instance's own pages: a `Sec-Fetch-Site` with a value other than `same-origin` or `none`, or an `Origin` that is `null` or that begins with `http://` and names its host by a DNS name other than `localhost` or a name that ends in `.localhost`. [Same origin only](#general-rules) has the rule in full. |
| `create_not_allowed` | 403 | This client may not create on this instance. |
| `not_found` | 404 | There is no such item, or the id is malformed. Also every unknown path under `/api/`, and an unknown path outside it under any method but `GET` and `HEAD`. |
| `method_not_allowed` | 405 | The path does not take this method. An `Allow` header names the methods it takes. |
| `timeout` | 408 | The request took too long. |
| `length_required` | 411 | The request has no `Content-Length`. |
| `too_large` | 413 | The body is larger than allowed. |
| `unsupported_media_type` | 415 | The `Content-Type` is not the one the endpoint takes. |
| `rate_limited` | 429 | This client has used up an allowance: for uploads an amount of bytes per hour, for reveals and deletes together a number of requests per minute. `Retry-After` says how long until the limit allows the request. |
| `internal` | 500 | A fault in the server. |
| `busy` | 503 | Too many transfers are in progress. `Retry-After: 2`. |
| `unavailable` | 503 | The store cannot be reached or did not confirm, or the server is shutting down. `Retry-After: 5`, but none on a reveal that the server sent to its store and got no answer for ([Views and retries](#views-and-retries)). |
| `storage_full` | 507 | The store has no room for a new item. |

`Retry-After` is in whole seconds. `api.mjs` accepts exactly one success status per call (200, 201, 200 and 204 in the order of the sections above) and reports every other outcome as an `ApiError` with a `code` and the HTTP `status`. It takes the code from the body when the body names one of the fourteen codes. For an answer without such a body, such as a proxy's own error page, it maps 413 to `too_large`, 429 to `rate_limited`, 502 and 503 to `unavailable` and 504 to `timeout`, and reports everything else as `bad_response`. A success status with a body that `api.mjs` does not accept is `bad_response` too, and so is a config or create answer whose body broke off. A request that got no answer is `network`, with status 0. A reveal whose body broke off is also `network`, with status 200: only a reveal reports a broken body that way.

`api.mjs` refuses some calls itself, with `bad_request`, status 0 and no request: a reveal or delete whose id is not 32 lowercase hex characters, and a create whose blob is not a `Uint8Array`, whose `ttl` is not a whole number of at least 1, or whose `reads` is neither `unlimited` nor a whole number from 1 to 254. `createSecret()` needs both values: it cannot leave `ttl` or `reads` to the operator's default. From the headers of an answer, an `ApiError` keeps `requestId` when `X-Request-Id` is 1 to 64 characters from `A-Z a-z 0-9 - _`, and, for an answer with a status other than the success status, `retryAfter` when `Retry-After` is 1 to 9 digits. Otherwise each is null. `api.mjs` does not require the 16 hex characters that this server sends, so a proxy's own request id is passed on like the server's.

### Views and retries

The server hands out the blob and counts the view in one atomic step: when two reveals arrive together for an item with one view left, one gets the blob and the other gets 404. The view counts even if the response is lost on the way. It counts from the moment at which the server sends the reveal to its store. Where the store is a separate server, requests wait for their turn at it, and a reveal or a create whose client has gone before its turn, or whose time has run out by then (`408 timeout`), is not carried out: it uses no view and stores nothing.

**These refusals of a reveal never use up a view:** `bad_request`, `forbidden`, `method_not_allowed`, `unsupported_media_type`, `length_required`, `too_large`, `rate_limited` and `busy`. `not_found` means that there was nothing to hand out. After anything else, a view may have been used: `timeout`, `unavailable`, `internal`, no answer, an answer that broke off, or an answer that is not the API's. `revealUsedNothing(error)` in `api.mjs` takes the `ApiError` that `revealSecret()` rejected with. It returns true for the eight codes above and for `not_found`, and false for every other failure and for anything that is not an `ApiError`. The pages and the reference client ask it before they tell the user what happened. It goes by the code, so a proxy's own 413 or 429 page also counts as a refusal that used nothing.

- **Never repeat a reveal automatically.** A second request after a lost answer uses a second view, or gets 404 when the first one used the last view. Say that a view may have been used, and let the user decide.
- **Send a reveal only when the user asks for the secret.** Check the link first, and prepare what can fail locally: the reference client creates its `--out` file before it sends the request.
- **A create can be repeated, and so can a delete.** Every create stores a new item under a new id. If an earlier attempt stored its blob and the answer was lost, that item stays until it expires, and nobody holds its id. The pages seal again, with a new key, for every attempt. A delete has the same result every time.
- **After `rate_limited`, `busy` or `unavailable`, wait at least `Retry-After` seconds.** `api.mjs` repeats no request by itself, and the server retries nothing on its side.
- **An `unavailable` without `Retry-After` is not to be repeated by a program.** It is the answer to a reveal that the server sent to its store and got no answer for: the view may have been used, and nothing says whether it was. Every other `503 unavailable` carries `Retry-After`. A person may still try again, as after any failure of a reveal that may have used a view.

## 9. Limits

A client learns an instance's limits on size, lifetime and views from `GET /api/v1/config`. The operator sets them within fixed bounds (`src/config.rs`). The operator sets the rate limits too, and the server does not publish them. The limits of the format and the 256-byte cap are the same on every instance.

| Limit | Value |
|---|---|
| Blob | 29 bytes (`MIN_SECRET_BYTES`: version byte, IV and tag around an empty ciphertext) to `max_bytes`. `max_bytes` is 10485760 (10 MiB) by default, and an operator can set it from 29 to 104857600 (100 MiB). The server accepts 29 bytes, but a blob that opens has at least 1053: an instance with a smaller `max_bytes` can store nothing that opens. |
| Lifetime | `ttl` is 60 seconds (`MIN_TTL_SECS`) to `ttl.max`. By default `ttl.max` is 604800 (7 days) and `ttl.default` is 86400 (1 day). `ttl.max` is at most 2592000 (30 days). |
| Views | `reads` is 1 to `reads.max`, or `unlimited` where `reads.unlimited` is true. By default `reads.max` is 100, `reads.default` is 1 and `reads.unlimited` is true. `reads.max` is at most 254. |
| JSON body of reveal and delete | At most 256 bytes. |
| Frame | A name of at most 255 bytes, and an L of at most 4294967295. |
| Time | The request head (request line and headers) must arrive within 10 seconds, or the server closes the connection without an answer. With the default `max_bytes`, a request then has 20 seconds, and an upload has 50 seconds plus the time its declared length takes at 64 KiB per second (210 seconds for 10 MiB). After that the answer is `408 timeout`. A connection as a whole (head, request and answer together) is cut 250 seconds after it was opened: that is the head, the largest upload and 30 seconds for its answer. Where the server does TLS itself, the handshake has 10 seconds of its own before that, and the 250 seconds begin when it is done. A client that reads a blob too slowly is cut by this limit and by no earlier one, and a reveal that is cut this way has used its view. The three numbers grow with `max_bytes`. |
| Rate limits | Set by the operator and not published. Each is an allowance that a client may use up at once and that refills evenly. With the default settings the allowance for uploads is 40 MiB (4 times `max_bytes`) and refills over an hour: seven blobs of the largest size in a client's first hour, and four an hour after that. The allowance for reveals and deletes together is 60, and refills over a minute. A client meets a limit as `429 rate_limited` with `Retry-After`. Too many transfers at once get `503 busy`: the instance has a budget for the bytes in transfer (by default 64 MiB for uploads and 64 MiB for reveals), and the cap for one client is 4 transfers (uploads and reveals) in progress. A reveal needs room for a blob of `max_bytes` in that budget before the server knows how large the item is, so while the budget for reveals is nearly used up, a reveal of a small item is answered `busy` as well. `busy` uses up no view: wait and ask again. One client may also hold only a share of the instance's connections at once: an eighth of them, at least 8 and at most 64, and never more than there are, which is 64 with the default settings. That is as many requests, because a connection carries one. One more is closed as soon as it is accepted, without an answer; behind a proxy that the instance trusts it is answered `503 busy` instead, and its body is not read. Where the share is all of the instance's connections, which it is with 8 or fewer, none is turned away: one more waits until a connection is free. |

## 10. A worked example

This is the vector `text-ascii` from [`tests/js/vectors.json`](../tests/js/vectors.json), with the first entry of that file's `links`, which uses the same key. The id is made up for the vector; a server chooses it at random. The file holds seven more blobs (text with characters outside ASCII, an empty text, a text that fills one block exactly and one that needs two, a file, a file with an unsafe name, a file without a name) and two more links. The tests beside it (`crypto.test.mjs`, `links.test.mjs`, `filename.test.mjs`) list every refusal that is tested.

| Value | In this example |
|---|---|
| key | `157f9a031ee7ce3465e7b0ac241e9fb82a36b196793ae8abfc18092d894b8d85`, in the link `FX-aAx7nzjRl57CsJB6fuCo2sZZ5Ouir_BgJLYlLjYU` |
| IV | `4dc55978dab05535f38ff54b` |
| frame | 1024 bytes: the header `00 00 0000001c` (text, N = 0, L = 28), the 28 bytes of the text `correct horse battery staple`, and 990 bytes of padding |
| blob | 1053 bytes: `01`, the IV, 1024 bytes of ciphertext that start `41e8704b6f89dcd0`, and the tag `dbeebbb9e1a9e25740569f14870c3ff4` |
| id | `00112233445566778899aabbccddeeff` |
| check | SHA-256 over `00112233445566778899aabbccddeeff.FX-aAx7nzjRl57CsJB6fuCo2sZZ5Ouir_BgJLYlLjYU` starts `b66c3402`, so the check is `b66c` |
| link | `https://secrets.example/s#1.00112233445566778899aabbccddeeff.FX-aAx7nzjRl57CsJB6fuCo2sZZ5Ouir_BgJLYlLjYU.b66c` |

The script below uses `node:crypto` and nothing from this repository. It opens the blob with the key, recomputes the check value, and seals the frame again with the same key and IV, which gives the same blob. Save it as `example.mjs` and run `node example.mjs`.

```js
import { createCipheriv, createDecipheriv, createHash } from 'node:crypto';

const id = '00112233445566778899aabbccddeeff';
const key = 'FX-aAx7nzjRl57CsJB6fuCo2sZZ5Ouir_BgJLYlLjYU';
const blob = Buffer.from('014dc55978dab05535f38ff54b41e8704b6f89dcd01dd10728404d9ec2c3ef2d743200226898e56b86558a52c0fc9267a6e8c111efa24af80aae7e226f9a5ff352a9a76466a9d25ca6ceaddc110d5707422700ac23fdd13fdc6de5fe1180dd1cdbee3bc431d60949b4dbd82bbbd0436a9aa3e1d0d67f7556d177f08b569d632b068519b84a2b27e355e2f839dae55d68117ed203bc46eb5cc58dc6c47a3473c5d997349cdbaa8608e0c0dd52803091ad0b2c56be0a1a847885765a3218a1e46e7a712a0a2d89de6c91b98b82aef8bc7c56697d906181391bdd5808a8b6be96a1bb5238d871c6b33e7e295a17645a1cfe518375a2ac3c2cc401f468e69fd9808c5caa19a9cb4d19549e132836fa189a22e341433cd9ca91ca207d9b3aac9a1774726de14fbf1a508c6f847d92f5e34e35181e778e3e19ef64ef621ffbb70c32e461bc8754951be6ca93945bdc6e604978dfb6ce2df97c52592b8d2115f513ed6f8f375bfd5fcbc1dd8adcc1193aa0e240cdba50d8a9280c78a24966bacc6088e667a8871a8ac1becbbf7c4ee688816ef1f519dfb45b99f31516da16e350dc28106d90d16e0cbd7e8e3fa66f7d8466d36e0021b130429ff44c9ef61af8ee4b536a5640fc2def013b5e2c5fdef2d1d2c250f15e33abbaac45b53bd597152e7263ba1085a07a1e94d9489c9e54c40c973b0659258779dc939d7bf6e83850765d0db10b97cb42bae2a9463f294a6aed6d9466a0b2821f5f6a82a7a2edbaeba07fcac675dc2407c23bce50a524db88bcf98b789aff4efe2646e2b3495c1d84fff407f3824fe03f962a7e7234be7d0b3c7ae0ca5ac085a6ddeebf0f5f3b7392d2e55e0a5d3df04d91f9d3deda73e8b49b63663a475bf126252d12bb528cdc3d7187876c3be67673d8da020115a3f33f6d2e7238f625e267fdbdcb8eaf3e853b67efcb995117482be93391f0bf1761a057dfefabc39722fef0ef53bbf7af757e1158d7d82eaec533a84f32067b1cd47724a7c5c7d4df21ed73897f8e661bdc79a9df655907c072b62303c909057923876d3434f97d2a06d4e4e896b06e44cea762c969ff890e00429a448bb43650eff91627356382cf4328f14abfb28fd9b4f4ed16f238e5f23c490d38343866ee1ab0e7ea0a010611adec84db900eadada0a21e20d3284c34454aef62a4c6d375feb7aab8310cf046ecf3432a0aa5be87ef50faf002b585b51664a199986f385e11d1ac07c19c2c0aad56725da529aafa9527495dbd7ec7df183235ab6e7190c7c188e83ab4a63a74bd875a36e17c47dcb6c9ecf0fde24c9b13e0084b8322e8edb19c4625bd04d4185fbc6c8923090404b98823134d7cfb962166d217c22da0600208b1311ef6559f6064c0218e167b9c4eef33a2ef3e819ba7fdf02092c2db8f89698f0303917ea61581ee6873882a578f31732bb4a6dc5b8dd131462985ff5a9e5912dbeebbb9e1a9e25740569f14870c3ff4', 'hex');
// The key: 43 characters that decode to 32 bytes and encode back to the same text.
const keyBytes = Buffer.from(key, 'base64url');
if (!/^[A-Za-z0-9_-]{43}$/.test(key) || keyBytes.toString('base64url') !== key) throw new Error('bad_link');

// The blob: version byte, 12-byte IV, ciphertext, 16-byte tag. Additional data: the one byte 0x01.
if (blob.length < 1) throw new Error('corrupt');
if (blob[0] !== 0x01) throw new Error('bad_version');
if (blob.length < 29) throw new Error('corrupt');
const iv = blob.subarray(1, 13);
const decipher = createDecipheriv('aes-256-gcm', keyBytes, iv, { authTagLength: 16 });
decipher.setAAD(Buffer.of(0x01));
decipher.setAuthTag(blob.subarray(blob.length - 16));
// final() throws when the tag does not verify. Nothing from update() may be used before it returns.
const frame = Buffer.concat([decipher.update(blob.subarray(13, blob.length - 16)), decipher.final()]);

// The frame: kind, N, name, L, content, then exactly the padding the rule gives, all zero.
const corrupt = () => { throw new Error('corrupt'); };
if (frame.length === 0 || frame.length % 1024 !== 0) corrupt();
const [kind, n] = frame;
if (kind > 1 || (kind === 0 && n !== 0)) corrupt();
const end = 6 + n + frame.readUInt32BE(2 + n);
if (end > frame.length || frame.length !== Math.ceil(end / 1024) * 1024) corrupt();
if (frame.subarray(end).some((byte) => byte !== 0)) corrupt();
// This vector is a text. For a file, decode the name like this, sanitise it, and keep the content as bytes.
const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(frame.subarray(6 + n, end));
console.log(`blob      ${blob.length} bytes, version ${blob[0]}, IV ${iv.toString('hex')}`);
console.log(`frame     ${frame.length} bytes, header ${frame.subarray(0, 6).toString('hex')}, padding ${frame.length - end} bytes`);
console.log(`content   ${JSON.stringify(text)}`);
// The check value: the first two bytes of SHA-256 over the text "<id>.<key>".
const check = createHash('sha256').update(`${id}.${key}`, 'ascii').digest('hex').slice(0, 4);
console.log(`check     ${check}`);
console.log(`link      https://secrets.example/s#1.${id}.${key}.${check}`);

// The other direction: this frame, sealed with this key and this IV, is this blob. Fixed values serve
// only to compare with a vector. A real client makes a new random key and IV for every blob.
const cipher = createCipheriv('aes-256-gcm', keyBytes, iv, { authTagLength: 16 });
cipher.setAAD(Buffer.of(0x01));
const sealed = Buffer.concat([Buffer.of(0x01), iv, cipher.update(frame), cipher.final(), cipher.getAuthTag()]);
console.log(`resealed  ${sealed.equals(blob) ? `the same ${sealed.length} bytes` : 'a different blob'}`);
```

Its output, with Node 22:

```text
blob      1053 bytes, version 1, IV 4dc55978dab05535f38ff54b
frame     1024 bytes, header 00000000001c, padding 990 bytes
content   "correct horse battery staple"
check     b66c
link      https://secrets.example/s#1.00112233445566778899aabbccddeeff.FX-aAx7nzjRl57CsJB6fuCo2sZZ5Ouir_BgJLYlLjYU.b66c
resealed  the same 1053 bytes
```

## 11. What version 1 does not do

- **No passphrase mode and no key derivation.** The key is 32 random bytes and exists only in the link. Whoever has the link can open the secret, and can destroy it. See "Anyone who gets the link" in [SECURITY.md](../SECURITY.md#what-it-does-not-protect-against) and "Passphrase-protected links" in [ROADMAP.md](ROADMAP.md#other-deferred-work).
- **No compression.** The frame holds the content as it is. This is left out on purpose: see [SECURITY.md](../SECURITY.md#cryptography).
- **No chunking.** An item is encrypted in one piece and is held in memory whole by the client, the server and the store. `max_bytes` cannot be set above 100 MiB. See "Items over 100 MiB" in [ROADMAP.md](ROADMAP.md#other-deferred-work).
- **No MIME type.** A frame says "text" or "file" and nothing more about the content. Nothing has checked a file: see "The content itself" in [SECURITY.md](../SECURITY.md#what-it-does-not-protect-against).
- **Sizes are hidden only up to the padding.** The server, and anyone who watches the network, sees the length of the blob: the size of name and content plus 6 bytes, rounded up to the next 1 KiB, plus 29 bytes. See "Traffic metadata" in [SECURITY.md](../SECURITY.md#what-it-does-not-protect-against).
- **No check of the code a browser runs.** Nothing in the format lets a browser tell whether the pages it was served are the genuine ones. See item 1 of [ROADMAP.md](ROADMAP.md#item-1-verifiable-client-code).
