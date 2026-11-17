# Security policy

SecretsTransfer shares secrets and small files through links that expire. The browser encrypts, and the server keeps only the encrypted result: stored secrets are unreadable to the server. That does not make a compromised server harmless. Whoever controls the server, or a proxy in front of it, can serve altered JavaScript and capture secrets that are created or opened after that. This file says how to report a vulnerability, what the design protects, and what it does not protect.

## Reporting a vulnerability

Report it privately on GitHub: **[Report a vulnerability](https://github.com/McFacePunch/SecretsTransfer/security/advisories/new)**. The same form is on the repository page: open the **Security and quality** tab (named **Security** until April 2026), then **Report a vulnerability**. You need a GitHub account. The report is not public: GitHub shows it to you and to the people who administer this repository.

Do not describe a vulnerability in a public issue, pull request or discussion. There is no security e-mail address. The form exists only while private vulnerability reporting is switched on for this repository. If the link shows no form, the setting is off by mistake: open an issue that asks for a private way to report and gives no details.

Please include:

- the version (`secrets-transfer --version`) or the commit you built from;
- the deployment: built-in TLS or a proxy in front, memory store or Redis/Valkey and its version, and the browser if the pages are involved;
- steps to reproduce, or a proof of concept, on an instance (a running installation) of your own, not on someone else's (without any settings the server listens on `http://127.0.0.1:8080`);
- what an attacker gains, and which statement in this file it breaks;
- no real secrets and no links that still work.

What to expect:

- One person maintains this project in their spare time. A report is read and answered as soon as that allows. No response time is promised.
- There is no bug bounty.
- You are credited for the finding if you want to be.

This policy covers the code in this repository: the server, the pages, the reference client and the deployment files. The limits listed under [What it does not protect against](#what-it-does-not-protect-against) are known; a report is still welcome when one of them turns out worse than described. A problem with one particular instance (its settings, its availability, what someone shared through it) goes to whoever runs that instance. Its pages show a contact if the operator set one.

## Supported versions

Only the current `main` branch is supported. There are no release branches and no published builds: security fixes are made on `main` and nowhere else. Everything before version 0.2 is unsupported and should not be run: that code stored secrets unencrypted and wrote them to its log.

## Security model

The browser encrypts. The server is a store of ciphertext (the encrypted data) that limits requests, counts views and expires what it holds. There are no accounts, no cookies and no third-party resources. The `/about` page of every instance tells its users how this works, what that instance records, and the main limits.

### What the design protects, and how

All of this assumes that the browser runs the pages as they are in this repository. The first limit in the next section is about that assumption.

- **Stored content.** The sender's browser encrypts the text or file, together with the file name, under a new random key (AES-256-GCM, see [Cryptography](#cryptography)). Only the ciphertext is uploaded. Stored secrets are unreadable to the server, to its operator, and to anyone who copies its storage, its backups or its logs.
- **The key.** It exists only in the link, after the `#`. Browsers never send that part of a link (the fragment) to a server. The reveal page moves it from the address bar into memory before it makes any request.
- **Views and lifetime.** The sender chooses how often a link opens (once, a set number of times, or any number of times until it expires) and when it expires, within bounds the operator sets. One view is the preselected choice unless the operator changed `ST_DEFAULT_READS`. The server hands an item out and counts the view in a single step that no other request can come between. It removes the item with its last view and does not hand it out once its lifetime is over. The memory store counts that lifetime on two clocks, the server's running time and the host's date and time, and an item is gone as soon as either has counted it down. A suspended host (a sleeping laptop, a paused virtual machine) or a clock that is set back therefore keeps nothing available for longer, and a clock that is set forward ends lifetimes early. Redis and Valkey expire by their host's date and time alone: there, a clock that is set back does extend lifetimes. A view counts even when its response is lost on the way.
- **Ids.** The id is the random name the server gives a stored item. Id and key together make the link. The id travels only in the bodies of requests and responses, never in a path or query string, so it does not end up in access logs. A proxy that is set up to log request and response bodies does record ids. An id is enough to use up or destroy a secret, not to read it. The store files each item under a hash of its id. Missing, expired, used-up and malformed ids all get the same answer.
- **Logs.** A log line is built from numbers, flags, addresses and fixed words, plus a request id and a 12-character item tag that opens nothing. Two lines carry more: `startup` has the version and a hash of the embedded pages, and `panic` has the source file and line where it happened. Ids, links, keys, stored data, request bodies, header text, the names of shared files, and paths or query strings as a client sent them cannot appear in one. Neither can the Redis URL, error text from libraries or panic messages. [For reviewers](#for-reviewers) says how that is enforced. Client IP addresses are logged unless `ST_LOG_CLIENT_IP=false`, and the `/about` page says which.
- **The pages.** They are static files compiled into the binary and served byte for byte. They load nothing from other hosts, and the server never writes user data into a page. The server sends a Content-Security-Policy, a header that tells the browser what a page may load and run: here, files from the same origin only, no inline script, and no display inside another site's frame.
- **Other websites.** The API sets no cookies and allows no cross-origin use. Another site's page cannot make a visitor's browser create, open or destroy a secret.
- **The network.** Browsers offer the encryption functions only over HTTPS or on the local machine, and the pages refuse to work without them. TLS, the encryption under HTTPS, comes from the server itself (TLS 1.2 or 1.3) or from a proxy in front.

### What it does not protect against

- **A server or proxy that serves altered JavaScript.** The browser gets its encryption code from the server, so whoever controls the server, or a proxy, load balancer or CDN that terminates TLS in front of it, can serve altered JavaScript and capture every secret created or opened after that. Nothing in this version makes the browser check the code it is given: see item 1 of [docs/ROADMAP.md](docs/ROADMAP.md). [`examples/st.mjs`](examples/st.mjs) is a client that runs from your own copy of the code and runs nothing the server sends. It keeps a secret away from altered pages only if both the sender and the recipient use it: a secret can be captured if either of them creates or opens it in a browser on a compromised server.
- **Anyone who gets the link.** The link is the whole secret, with no passphrase on top: whoever has it can open the secret, and can also destroy it, so one recipient of a link with several views can destroy it for the others.
- **The link leaking on its way.** The link can leak where the server has no say: in mail gateways that rewrite or prefetch URLs, in chat previews, in browser history and its sync, and in every system the message passes through. Two things limit the damage without stopping a holder of the link: nothing about a secret is requested until someone presses Reveal, so a preview or prefetch that only loads the page uses up no view, and a one-view link that someone else opened first no longer opens, so the recipient finds out.
- **A compromised device.** The secret is plain text on the sender's device before it is encrypted and on the recipient's device after it is decrypted, so malware, a hostile browser extension or a look at the screen gets it there, and once revealed it may also be in the clipboard or the downloads folder.
- **Availability.** On an open instance anyone can upload, so a few addresses can keep it full, and a full store refuses new secrets because it never drops stored ones to make room. A few addresses can also hold up transfers. The server bounds the bytes of blobs that are on their way (`ST_MAX_INFLIGHT_BYTES`, half for uploads and half for reveals), and a transfer that a client starts and then stalls keeps its bytes until a deadline cuts it, about four minutes with the default settings. One client may have four transfers in progress, and with the default settings six stalled transfers of the largest size, from two addresses, leave no room for another. While they are kept up, every other reveal and every larger upload is answered `busy`. Nothing is lost by that: a refused reveal uses up no view. The limits per client count an IPv4 address, or an IPv6 /64 network, as one client. They hold back a careless client and not someone who has many addresses, so an instance that has to withstand that needs a network edge in front of it that does. The operator's levers are `ST_CREATE_ALLOW_CIDRS` (who may create: a client that may not create is never admitted as an upload and has no large secret of its own to ask for), the store quota (`ST_MEMORY_MAX_BYTES`, or `maxmemory` in Redis/Valkey), the lifetime cap `ST_MAX_TTL_SECS`, the per-client upload limit `ST_UPLOAD_BYTES_PER_HOUR`, and the room for transfers (`ST_MAX_INFLIGHT_BYTES` against `ST_MAX_SECRET_BYTES`).
- **Traffic metadata.** The server and anyone who watches the network see addresses, times, and the size of each secret rounded up to the next 1 KiB (1024 bytes); the server also knows the lifetime and the number of views of each item.
- **The content itself.** The server cannot read what it stores, so nothing scans files for malware or screens content; a file is only ever offered as a download under a cleaned-up name, and an operator removes reported content by destroying its link.

### What a compromise exposes

| If this is compromised | It exposes | It does not expose |
|---|---|---|
| **The store**: Redis/Valkey data, or the contents of the memory store | Ciphertext with its size, view counter and expiry time, filed under a hash of each id. A copy stays decryptable for anyone who holds or later gets the matching link, even after the server has removed the item. Write access also allows destroying items and changing counters. | Content, file names, encryption keys, ids, client addresses. |
| **The logs** | Who used the instance and when: times, sizes, lifetimes, view counts, results, item tags, and client IP addresses unless `ST_LOG_CLIENT_IP=false`. A proxy in front keeps logs of its own. | Anything that opens or destroys a secret: no id, key, link, content or file name. |
| **A backup** | The reference deployments keep secrets in memory only and are set up without swap and core dumps (conditions under [For operators](#for-operators)), so a backup of them holds no secret. It holds what the disk holds: the configuration with the store password, and the TLS key. With Redis/Valkey persistence switched on it also holds ciphertext, including secrets that were already read or destroyed. | The same as for the store. |
| **The TLS private key**, or a proxy that holds it | With a position on the network path, the holder can pose as the server: serve altered JavaScript (the first limit above) and see what the server sees, which is ciphertext, metadata and ids. An id is enough to use up or destroy a secret, not to read it. | The key by itself decrypts no secret, because link keys are never transmitted. |
| **The server process or its host** | Everything above, live, with what the process holds: the store password, the TLS key when TLS is built in, and with Redis/Valkey the ciphertext of the items that were stored and read last, as many as fit into the two buffers of its connection to the store, also when those items are gone ([docs/OPERATIONS.md](docs/OPERATIONS.md#the-memory-ceiling) says how large the buffers are). The attacker can serve altered JavaScript and capture every secret created or opened in a browser from then on, keep copies of ciphertext, and ignore view limits and expiry. | Secrets stored earlier, as long as nobody opens them in a browser afterwards. |

## Cryptography

- **Cipher.** AES-256-GCM through WebCrypto, the browser's built-in cryptography. GCM is authenticated encryption: a changed message or a wrong key fails to decrypt instead of decrypting to something else. Each secret gets its own 32-byte key and 12-byte IV (a value that must be new for every encryption) from `crypto.getRandomValues`. The tag is 16 bytes, and the format's version byte is authenticated with the message. `seal()` makes key and IV itself on every call, so a key is used exactly once.
- **Padding.** Before encryption the content is framed with its kind and file name and filled with zero bytes to a multiple of 1024. The file name is therefore encrypted too, and the padding hides the exact length, for example of a password.
- **Opening.** A changed blob, a wrong key, an unknown version or a malformed frame shows nothing. Whoever holds the storage can withhold or destroy a secret but cannot change it unnoticed.
- **Link.** `https://host/s#1.<id>.<key>.<check>`. The id is 16 random bytes chosen by the server, written as 32 hex characters. The key is written as 43 characters of base64url. The check is the first two bytes of SHA-256 over `<id>.<key>`: it lets the page refuse a damaged link before it sends anything, and it is not a security feature.
- **Left out on purpose.** No key derivation, no passphrase mode, no compression.
- **On the server.** An item is stored under SHA-256 over a fixed prefix and its id. The item tag in the logs is six bytes of a second SHA-256 over that value. Ids come from the cryptographic random number generator of aws-lc-rs.
- **Transport.** rustls with aws-lc-rs: TLS 1.2 and 1.3, preferring a hybrid post-quantum key exchange, and HTTP/1.1 only. Behind a proxy, TLS is the proxy's.

Byte layouts, the API and a test vector are in [docs/PROTOCOL.md](docs/PROTOCOL.md).

## For operators

Security depends on the settings below. [docs/OPERATIONS.md](docs/OPERATIONS.md) has the details, and `deploy/` holds the reference configurations.

- **HTTPS that ends at something you control.** Use built-in TLS (`ST_TLS_CERT` and `ST_TLS_KEY`), or a proxy that terminates TLS and is named in `ST_TRUSTED_PROXIES`. Without that setting the server refuses to start on plain HTTP on a non-loopback address. A proxy, load balancer or CDN that terminates TLS can read everything that passes through it and change it, the pages included: it is part of the server that users have to trust. It should pass the pages through byte for byte, and the hop from it to the server should stay on the same host or a private network.
- **`ST_TRUSTED_PROXIES` must name your proxies and nothing else.** Rate limits, connection caps and `ST_CREATE_ALLOW_CIDRS` all work on the client address. The server reads it from `X-Forwarded-For`, the header in which a proxy names its client, only when the connection comes from a listed proxy. A list that is too wide lets any client that connects from inside it forge its address, escape the per-client limits and pass the allow-list. A list that misses your proxy makes every user share the proxy's address: one user can use up everyone's allowance, and the allow-list judges the proxy instead of the user. `none`, for a balancer that adds no header, switches the per-client limits off, leaves only the global caps, and cannot be combined with `ST_CREATE_ALLOW_CIDRS`.
- **Redis or Valkey, when used.** It needs `maxmemory` and `maxmemory-policy noeviction`, because a store that evicts (drops entries to make room) would silently drop live secrets. The server checks this at startup and exits otherwise. Give the server its own ACL user (an account limited to certain keys and commands) for the `st1:*` keys and the commands it sends, switch the `default` user off, and let nothing but the server reach the store. `deploy/compose/` shows all three. On a network you do not fully control, connect with `rediss://` (TLS), or the store password crosses it in clear. Keep persistence (writing data to disk) off unless you accept its cost. Snapshots, or an append-only file that is not synced on every write, can bring back secrets that were already read or destroyed; the server warns about that at startup. A fully synced append-only file cannot, but it keeps their ciphertext on disk and in backups.
- **Credentials and memory.** Keep the config file at mode 0600 (the server refuses a world-readable file that holds credentials) and protect the TLS key file the same way. The reference systemd unit and Compose file switch off core dumps and swap for their services, so that stored ciphertext is not written to disk and neither a crash nor a memory shortage leaves a copy of the TLS key or the store password there. Two conditions apply to swap. The setting in the systemd unit needs cgroup v2, the current Linux interface for resource limits; a host without it ignores the setting. The Compose file needs Docker Engine: `nerdctl compose`, for one, would ignore its swap limits. Check the result on your host.
- **Keep the binary current.** The pages and the encryption code are compiled into the binary, so a fix, in this code or in a library it is built from, reaches your users only when you build the latest `main` and restart. Older versions get no fixes.
- **Private listener and logs.** Keep `ST_METRICS_LISTEN` off the public network. Decide whether logs should hold client addresses (`ST_LOG_CLIENT_IP`). A proxy in front logs by its own rules.

## For reviewers

| Where | What to look at |
|---|---|
| `web/assets/crypto.mjs` | Link and blob format, `seal()` and `open()`, the file-name sanitiser. It is pure code, and the pages, the tests and the reference client all import this one file. |
| `web/assets/reveal.mjs` | Takes the fragment out of the address bar first, requests nothing before the click, clears the page on `pagehide`. |
| `web/assets/api.mjs` | The only code that reaches the network. Ids go into JSON bodies. Nothing is retried. |
| `src/types.rs` | `SecretId` (no `Display`, no `Serialize`, redacted `Debug`), the storage key and the log tag derived from it, and `Reads::consume`, the one rule for view counters. |
| `src/telemetry.rs` | The only module that writes a log line: one typed function per event, and the allow-list of field names. `clippy.toml` bans the logging and printing macros. |
| `src/config.rs` | The settings and the rules between them. An error names the setting and never repeats a value. |
| `src/limits.rs` | Client address resolution behind proxies, rate limits, per-client caps. |
| `src/store/` | The interface and what every backend guarantees (`mod.rs`), the memory backend, the Redis backend and its take script (`redis.rs`, `take.lua`). |
| `src/server.rs` | The accept loop: HTTP/1.1 only, one request per connection, TLS, connection caps, deadlines. |
| `src/app.rs`, `src/api.rs`, `src/assets.rs` | Routes, request checks, fixed error codes, response headers, and the table of embedded files. |
| `deploy/`, `Containerfile`, `.github/` | Reference deployments, the image build, CI and dependency updates. |

`Cargo.toml` forbids `unsafe` in this crate and denies `unwrap`, `expect`, `panic!` and unchecked indexing outside tests. Release builds keep overflow checks. `deny.toml` bans `h2` (no HTTP/2 code is linked), `openssl-sys`, `native-tls` and `ring`.

Properties that tests enforce:

- **Log-hygiene test** (`tests/log_hygiene.rs`). It runs the production log formatter with its filter opened to every source at the most verbose level. It drives every route and failure path with canaries (marker values) in the path, query, headers, body, id, TLS key file and Redis password. Each path must produce its expected event, no canary may appear raw, in hex or in base64, and every line must be JSON with allow-listed field names. The end-to-end run applies the same canary check to the output of the real binary.
- **Log sources** (unit tests in `src/telemetry.rs` that read the source). Every place a line is written is a listed event whose inputs come from a closed list of types, none of them a string. No other module names the logging crates, and none except `src/main.rs`, which prints the command-line output, names the standard output streams.
- **Store contract suite** (`tests/store_contract.rs`), run against every backend. CI runs it on the memory store and on the Valkey version of the reference stack, as the documented ACL user. The other supported servers (Valkey 8.1, Redis 7.2 and 8) were tested when the Redis backend was written; CI does not repeat them. 50 concurrent reads of a one-view item deliver it exactly once, and an N-view item exactly N times. An expired item is gone for every operation, and a read never moves the expiry. A full store refuses the new item and drops nothing. A stored counter of 0 destroys the item instead of granting a read (unit tests in `src/types.rs` and `src/store/memory.rs`).
- **API tests** (`tests/api.rs`): every status and error code, the limit boundaries, the header set on every response of the router including errors and panics, refusal of wrong content types and of cross-site requests, and refusal before a body is buffered.
- **Socket tests** (`tests/server.rs`): a slow request head is cut, a slow body gets `timeout`, both connection caps hold, the TLS handshake times out, a bad certificate file keeps the old certificate, shutdown drains.
- **Client-IP table** and **config matrix** (unit tests in `src/limits.rs` and `src/config.rs`): a forged header from an untrusted peer is ignored; proxy chains, several header lines, an unparsable entry, IPv4-mapped addresses, `none` and a refused `/0` are covered; no configuration error contains a value.
- **JavaScript tests** (`tests/js/`): fixed vectors cross-checked with `node:crypto`; tampering, truncation, a wrong key, an unknown version and bad padding are refused; link check digits; the file-name sanitiser; generator bias; and guards over `web/` (no inline script, nothing loaded from another host, no browser storage, all network access through `api.mjs`).
- **End-to-end and browser runs** (`tests/e2e.mjs`, and `tests/browser.mjs` in headless Chrome): a damaged link sends nothing, the fragment is scrubbed, and there is no Content-Security-Policy violation and no third-party request.

CI (`.github/workflows/ci.yml`) runs these on every push and pull request and once a week, with `cargo fmt --check`, `cargo clippy` with warnings denied, and `cargo deny` (advisories, licences, banned crates, sources).
