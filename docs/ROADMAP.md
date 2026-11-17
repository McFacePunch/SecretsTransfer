# Roadmap

## What this document is

This document lists the follow-up work that the production rebuild deliberately left out. It is in priority order: item 1 first, then smaller deferred work, then things that are not planned.

These are intentions, not commitments. Nothing here has a date.

Where this document gives the status of an outside technology, the status was checked against the linked source on 2026-11-15. Such statuses go stale. Check them again before acting on them.

## Item 1: verifiable client code

This is the first and most important follow-up. The decision for the rebuild was: not now, but strongly considered, and kept possible by design. The rebuild prepares for it and builds none of it.

### The gap

Encryption and decryption happen in the browser. The key exists only in the part of the link after `#`, which browsers never send to a server. So stored secrets are unreadable to the server, to its operator, and to anyone who copies its storage, its backups or its logs.

But the browser gets the code that does the encrypting from the server, again on every page load. Whoever controls the server, or a proxy, load balancer or content delivery network (CDN) in front of it, can serve altered JavaScript. Altered code can capture every secret that is created or opened after the takeover. HTTPS does not prevent this. It protects the connection between the browser and the machine that answers it. Here the altered code comes from that machine, or from a server behind it.

A concrete case:

1. An attacker gains control of the reverse proxy in front of an instance, that is, of one running installation of the service. The reverse proxy is the server that accepts the HTTPS connections and passes requests on.
2. The proxy now alters one script on its way out, and only for requests from one company's network. The altered script does everything the real one does. It also sends the key from the link to a path on the same site, where the proxy collects it.
3. A recipient at that company opens a link. The secret appears as usual. The sender notices nothing. The page's Content-Security-Policy (a header that limits what a page may load and contact) does not object, because the request stays on the same site, and the attacker controls the headers in any case.
4. Everyone else still receives the genuine files, including anyone who inspects the instance from outside. When the attacker removes the change, there may be nothing left to find.

The stored ciphertext (the encrypted data) stayed unreadable throughout. That did not help: the altered code had the key and the decrypted secret in the recipient's browser.

Attacks of this shape have happened. In February 2025 the JavaScript served by a wallet's web interface was modified where it was hosted. It acted only on transactions from chosen addresses, and the attackers removed it two minutes after the theft ([Sygnia investigation report](https://www.sygnia.co/blog/sygnia-investigation-bybit-hack/)).

The `/about` page of every instance states this limit. Nothing in the rebuild removes it.

### The two halves of every real answer

Every mechanism that closes this gap has two parts.

1. **A public commitment to the code.** A published statement of exactly which bytes are the genuine client: a hash (a short fingerprint computed from the bytes), a signature, an entry in a public log (an append-only record that anyone can read), a record on a blockchain, or the measurement of a hardware enclave (explained below).
2. **A verifier that the server under attack does not deliver.** Something on the user's side that compares the bytes it received with the commitment before it runs them, and that the attacker cannot replace.

A commitment says which bytes are genuine. It does not say that the code is free of flaws. That takes review.

Only three kinds of verifier meet the second requirement:

- the browser itself;
- separately installed software: a browser extension, a command-line client or a packaged app;
- third parties who fetch the site and compare (monitors). Monitors detect. They do not prevent, and a server can show them the genuine files.

**Why page-level pins alone stop nothing.** A page can pin the files it loads:

- Subresource Integrity (SRI) puts the expected hash of a script or style sheet into the HTML.
- An import map is a block in the page that tells the browser where JavaScript modules are found. Import-map integrity adds their hashes, so modules that other modules import are pinned too.
- The `Integrity-Policy` header tells the browser to refuse scripts that come without a hash ([MDN](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Integrity-Policy)).
- A Content-Security-Policy and a service worker (a script the site installs in the browser to handle its requests) can restrict loading further.

All of these come from the server: in the page, in its headers, or as one more file. An attacker who can change a script can change its pin too: the page that carries the pin comes from the same server.

Pins were made for a different case: an honest page that loads files from a third-party host ([MDN on SRI](https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Subresource_Integrity)). This front end loads nothing from third parties. Pins are still building blocks: once something outside the server vouches for a page, its pins extend that to everything the page loads.

### The options

| Option | State today | Verdict |
|---|---|---|
| Page-level pins: SRI, import-map integrity, `Integrity-Policy` | Shipping in browsers. SRI: Chrome 45, Firefox 43, Safari 11.1; import-map integrity: Chrome 127, Firefox 138, Safari 18 (both from this [compat data](https://github.com/mdn/browser-compat-data/blob/main/html/elements/script.json)). `Integrity-Policy` for scripts: Chrome 138, Firefox 145, Safari 26, where module scripts are blocked even when the import map supplies their hashes ([compat data](https://github.com/mdn/browser-compat-data/blob/main/http/headers/Integrity-Policy.json); [WebKit bug 326340](https://bugs.webkit.org/show_bug.cgi?id=326340), open). | Building blocks only. They are delivered by the party under attack. |
| Signed asset manifest (a list of every served file with its hash), reproducible build (the same source always gives the same bytes) and a `verify <url>` command | The tooling is in production. GitHub artifact attestations (signed statements of where and how a file was built) are generally available and use Sigstore, an open-source project for signing software and logging the signatures ([GitHub changelog](https://github.blog/changelog/2024-06-25-artifact-attestations-is-generally-available/)). For a public repository the attestation is also written to Sigstore's public log. For a private one GitHub uses its own Sigstore instance, which "does not have a transparency log" (a public log of this kind), so the public entry depends on the repository being public. GitHub adds that attestations are "not a guarantee that an artifact is secure" (both quotes from the [docs](https://docs.github.com/en/actions/concepts/security/artifact-attestations)). Sigstore's public log, Rekor v2, is generally available ([Sigstore blog](https://blog.sigstore.dev/rekor-v2-ga/)). | First step. Catches a broad compromise when someone checks. Does not catch an attack aimed at one user. |
| First-party command-line or packaged client | Ordinary software distribution. This repository has a reference client, [`examples/st.mjs`](../examples/st.mjs), and no packaged one yet. | The only complete protection against altered client code available today: no served code runs. Both sender and recipient must use it, and trust moves to how the client was obtained. A compromised server can still withhold or destroy secrets, ignore view limits and expiry, keep copies of ciphertext and record metadata. |
| WEBCAT: a browser extension that blocks a page unless its files match a signed, publicly logged manifest for an enrolled domain ([concepts](https://docs.webcat.tech/concepts.html)) | Alpha since March 2026, Firefox only ([announcement](https://securedrop.org/news/webcat-alpha/)). The [add-on listing](https://addons.mozilla.org/en-US/firefox/addon/webcat/) (version 3.3.0, 11 November 2026) calls it experimental and says it "might not yet provide the intended security guarantees". | Trial when stable. It is built for fully static apps like this one ([requirements](https://docs.webcat.tech/webapp-developers/requirements.html)). It protects only users who install it. |
| WAICT (Web Application Integrity, Consistency and Transparency): the browser itself rejects code that is not in the site's publicly logged manifest | Draft specifications ([waict-wg](https://github.com/waict-wg); integrity draft v2, [April 2026](https://github.com/waict-wg/waict-integrity-spec/blob/main/CHANGELOG.md)). "An early prototype of WAICT is available behind a pref in Firefox Nightly", that is, behind a setting in Firefox's test builds that the user must change by hand ([Mozilla, May 2026](https://hacks.mozilla.org/2026/05/trustworthy-javascript-for-the-open-web/)). "Other browsers have not yet indicated a position on WAICT" ([waict.dev](https://waict.dev)). | Puts the verifier in the browser, which every user already has. It makes tampering public and attributable, not impossible. Adopt when a stable browser enforces it. |
| Content-addressed or on-chain front end: the address of the files is their hash, or the hash is recorded on a blockchain. Examples: IPFS with ENS names, Walrus Sites, the Internet Computer. | The networks are live. Checking in an ordinary browser is not: Chrome, Firefox and Safari do not open such sites natively ([ENS docs](https://docs.ens.domains/dweb/intro)), so users go through a gateway or portal (a web server that fetches from the network for them). That gateway either checks on its own servers and has to be trusted ([IPFS](https://docs.ipfs.tech/reference/http/gateway/), [Walrus Sites](https://docs.wal.app/docs/sites/security/site-data-authentication), [Internet Computer](https://docs.internetcomputer.org/guides/frontends/certification)), or it sends the browser a service worker that checks, as ipfs.io and dweb.link now do ([IPFS blog, August 2026](https://blog.ipfs.tech/2026-08-beyond-sponsored-gateways/)). That worker is again code served by a gateway. | Real assurance only with a local node or portal, that is, with the network's own software running on the user's machine. Otherwise trust just moves to the gateway. |
| TEE attestation, an on-chain registry with zk-verified quotes, zkVM build proofs (terms and sources in the next section) | Niche to proof of concept. | Research-grade. Must be checked by a command-line client, an extension or a monitor, never by page JavaScript. |

### Zero-knowledge proofs and attestation: the direct answer

The request behind this item was for a mechanism such as zero-knowledge-proof attestation of the site, or another way to solve the problem. The staged plan below is the other way. This section answers the zero-knowledge part directly.

The short answer: a zero-knowledge proof works on the first half. It is one more way to back a commitment, and it can make some commitments cheaper to check. It cannot supply the second half, the verifier. The verifier is the half that is missing.

Terms first. In common use the name *zero-knowledge proof* covers two separate properties. A proof is *succinct* when it is a short piece of data that convinces a checker that a computation was carried out correctly, without the checker repeating it. It is *zero-knowledge* when it reveals nothing about inputs that its maker, the prover, keeps secret. A proof can have either property without the other. A *zkVM* is a virtual machine that runs an ordinary program and produces a succinct proof of the run. A *TEE* (trusted execution environment, or enclave) is a processor feature that is meant to run code out of reach of the machine's operator. *Attestation* is a statement signed by that hardware, called a *quote*, that names the code it is running by its hash, the *measurement*.

A TEE's protection is promised against an operator who controls the machine's software, not against one who can attach equipment to its hardware. Two attacks made public in 2025 recovered secret keys from the traffic on the memory bus (the wiring between processor and memory) of servers that use the TEEs of Intel (SGX and TDX) and AMD (SEV-SNP), with equipment that costs under 1,000 dollars, and forged quotes with keys taken from Intel machines ([WireTap](https://wiretap.fail/), [TEE.fail](https://tee.fail/)). Intel and AMD call such physical attacks out of scope ([Intel](https://www.intel.com/content/www/us/en/security-center/announcement/intel-security-announcement-2025-10-28-001.html), [AMD](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3040.html)).

**What such proofs can establish here**

- *That a binary was built from given source.* A compiler runs inside a zkVM, and the proof ties its output to the source and to the compiler. This is a proof of concept today: an educational C compiler of about 10,000 lines inside the RISC Zero zkVM, with an overhead its authors call "substantial" ([paper, February 2026](https://arxiv.org/abs/2602.11887)). We found no published proof of a Rust compiler build. That is unconfirmed, not ruled out.
- *That a hardware attestation is valid* (a zk-verified quote), in a form small enough to record on a public blockchain: "the instance at this address ran this release at this time". Contracts are published that verify quotes from Intel's TEE technologies (SGX and TDX) on a blockchain, either in full or through a zkVM proof ([Automata documentation](https://docs.ata.network/tee-overview/tee-verifiers/intel-sgx-tdx-dcap/automata-dcap-attestation)). We did not confirm where they are deployed.

Neither use needs the zero-knowledge part. Nothing here is secret: the source, the release hashes and the logs are all public. What is used is that the proof is short and cheap to check. The paper above says the same of its own work: "our primary interest is succinctness".

**What they cannot establish**

- *Which bytes one particular browser received.* A proof is a statement about a computation that the prover ran. Delivery to one browser is a different event. A server that holds valid proofs for the genuine release can still send a different file to one visitor. Attaching a proof to each response changes nothing: checking it is the same act as hashing the file and comparing, and something trustworthy still has to do it.
- *Anything at all, if the page is the checker.* A proof or an attestation that is checked by JavaScript from the instance is checked by code from the party under attack.
- *zkTLS does not apply.* It lets a client prove what a server sent it in one TLS session, to a verifier that takes part in that session. "The proof convinces only the party that took part in the session", meaning that verifier ([TLSNotary, June 2026](https://tlsnotary.org/blog/2026/06/17/public-verifiability)). Anyone else has to trust the verifier, then called a notary, and the statement it signs about the session. At most, a monitor could show in this way what the server sent to the monitor. It says nothing about what the server sends to the next visitor.

**Attestation without a proof system has the same shape.** Checking an attestation is left to the software of whoever relies on it ([AWS Nitro Enclaves documentation](https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html)), and we know of no browser that does it. One documented design needs no client software. TLS ends inside a confidential virtual machine (one that runs inside a TEE). The certificate's key is created there and never leaves it. Monitors watch the public certificate logs for certificates the enclave did not request ([Phala Cloud documentation](https://docs.phala.com/phala-cloud/networking/security)). That documentation leaves the watching, and the checking of the attestation, to its reader. A visitor who does neither verifies nothing, and relies on the monitors, the hardware vendor, the certificate authority and the physical security of the machine. The last of these matters here: the gap is about whoever controls the server, and a party that can also reach into its hardware can forge a quote, as described above. With one binary on a host, this project's primary deployment, the operator can be that party. Standards work on carrying attestation in TLS is early: the IETF working group has adopted one draft, on use cases, and has published no RFC ([SEAT documents](https://datatracker.ietf.org/wg/seat/documents/)).

**What would have to exist for them to help**

1. A verifier outside the server's control that checks the proof and ties it to the bytes about to run: the browser, an installed extension or client, or a monitor. This is the same requirement as for a plain hash.
2. A statement worth proving that a hash, a signature or a log entry does not already cover. For the browser code there is little: the files are served byte for byte as they are in the repository, so anyone can hash them and no build needs proving. The candidates are the server binary and the running instance.
3. For the running instance: a deployment in a TEE where TLS ends inside the measured binary, so that the measurement covers the code that answers the browser.
4. For the binary: a zkVM that can run the Rust toolchain at a practical cost.
5. A public place to publish the proofs, and someone who watches it.

With all of that, a proof would let a checker stop trusting the build service and stop repeating the build, and would make an instance's attestation cheap to check. The checker would trust the proof system instead: its mathematics, the zkVM's circuits and verifier, and the compiler binary that the proof names. RISC Zero, the zkVM used in the paper above and one of those behind the quote verifiers above ([README](https://github.com/automata-network/automata-dcap-attestation)), has published critical advisories for flaws that would let a false statement pass as proved: a missing constraint in its circuit (June 2025) and a verifier that accepted a claim chosen by an attacker (November 2026) ([advisories](https://github.com/risc0/risc0/security/advisories)). A proof would still not replace the verifier. That is why the plan below builds the verifier half first (stages 0 and 1) and carries proofs and attestation as research in stage 2. The idea stays on the list.

### The staged plan

**Stage 0: the first follow-up after the rebuild**

- A manifest for each release, signed in CI (the project's automated build and test runs).
- SRI and import-map integrity, so that each page pins its whole module graph: every module it loads, directly or through other modules. `Integrity-Policy` is sent in its report-only form, `Integrity-Policy-Report-Only`, until the Safari bug above is fixed. In that form the browser blocks nothing and only reports what it would have blocked. A report is sent to a server only if the site names a reporting endpoint ([MDN](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Integrity-Policy-Report-Only)), and the rebuild has none. Firefox ignores such endpoints and logs to its console (compat data above). By themselves these pins stop nothing. They make the page the one thing a verifier has to check.
- A `verify <url>` command that downloads what a live instance serves and compares it with the signed manifest.
- A first-party command-line client that sends and receives.

One design point is open. An import map is written into the page and cannot be loaded from a file ([MDN](https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/script/type/importmap)), and the Content-Security-Policy treats it like any other inline script ([HTML Standard](https://html.spec.whatwg.org/multipage/scripting.html#prepare-the-script-element)). The pages have no inline code today. Stage 0 has to admit one fixed inline block, for example through a hash in the policy, and keep the pages byte-identical.

Done when a person who does not trust an instance can do all of this with tools that did not come from that instance:

1. check the signature on a release manifest;
2. run one command that fails if any file the instance serves differs from that manifest;
3. send and receive a secret without running served code.

And when a test shows Chrome, Firefox and Safari refusing a module whose bytes were changed.

Stage 0 does not protect someone who simply opens the page. It does not catch a server that alters code for one visitor and shows the checker the genuine files.

**Stage 1: adopt as they ship.** Each part waits for its own trigger.

- *WEBCAT enrolment.* Trigger: WEBCAT leaves alpha. Done when each release carries a WEBCAT manifest, [OPERATIONS.md](OPERATIONS.md) tells an operator how to enrol an instance's domain, and a test instance loads with the extension enforcing while a deliberately altered file is blocked.
- *WAICT.* Trigger: a stable release of a major browser enforces it. Done when an operator can turn it on by configuration and that browser refuses an altered file from a test instance. Nothing is hard-coded before then: the two drafts still name the opt-in header differently (`Integrity-Policy-WAICT-v1` in the [integrity draft](https://github.com/waict-wg/waict-integrity-spec), `Sec-WAICT-v1-Enforce` in the [transparency draft](https://github.com/waict-wg/waict-transparency-spec/blob/main/waict-signalling.md)). Two limits remain in the current drafts. Enforcement starts when a browser first sees the policy, so a first visit can still be attacked, unless the site is on a preload list that the browser was shipped with. Both drafts define such a list and say that, as a general rule, a site should not ask to be on it. And the public log shows a changed manifest but does not stop one from being published: the drafts set no waiting period before a new manifest takes effect, and mention one only as an example in a non-normative appendix ([transparency draft](https://github.com/waict-wg/waict-transparency-spec/blob/main/waict-apis.md)). Someone has to watch the log.
- *Optionally, a content-addressed release.* Done when three things hold. The front-end files of a release are published under a content identifier (the hash that serves as their address), and the signed manifest records it. An instance can accept API calls from the origin that front end is served from; today the API accepts same-origin calls only. The documentation says plainly that this helps only users who fetch through a local node or portal.

**Stage 2: research.** No outcome is promised.

- A TEE deployment profile with TLS ending inside the enclave.
- An on-chain registry of attestations with zk-verified quotes.
- zkVM build proofs, if they reach the Rust compiler.

Done when each of the three has a written result in this repository: either a working prototype whose verifier runs outside the page (a command-line client, an extension or a monitor), or a note that explains why it was dropped.

### What the rebuild already does

The rebuild is made so that none of these stages is ruled out.

- Every page is a static file, byte-identical for every user and every instance. There is no templating, no nonce (a random value that changes with every response) and no injected configuration. Settings reach the page as JSON data, never as code.
- The JavaScript is a static graph of ES modules (standard JavaScript files that name the files they import). There is no inline code, no `eval`, no code from `blob:` URLs and no service worker. The Content-Security-Policy enforces this, together with its Trusted Types rules (which stop scripts from turning strings into code or HTML).
- The bytes served are the bytes in the repository. `Cache-Control: no-transform` asks proxies not to rewrite them. The 404 page is fixed. Nothing is served under `/.well-known/`, where WEBCAT and the WAICT drafts place their files.
- Every API call goes through one module with one base URL. There are no cookies. The link, blob and API formats are versioned ([PROTOCOL.md](PROTOCOL.md)). The link and the blob have test vectors, and the exchanges of the API are described there and held by tests. So independent clients can interoperate, and the front end can be moved.
- The front end is embedded in the binary and TLS can end in the same process, so one measurement can cover server and front end.
- The binary reports the SHA-256 manifest hash of its embedded front end (see the next section).
- The wording is fixed: stored secrets are unreadable to the server. No page or document claims that a compromised server is harmless.

### What you can check today

- **The manifest hash.** `secrets-transfer --version` prints the version and one SHA-256 value, the manifest hash, that identifies the front end embedded in that binary. The `startup` log event carries the same value as `assets_sha256`. An operator can compare it across hosts and against a binary built from reviewed source. There is no signed, published value to compare with until stage 0.
- **Live files against the repository.** An instance serves each front-end file exactly as it is under `web/` in [the repository](https://github.com/McFacePunch/SecretsTransfer). So anyone can download the files of a live instance and compare them with a checkout. The exact recipe is in [OPERATIONS.md](OPERATIONS.md).
- **What these checks are worth.** They find a wrong build, a proxy that rewrites files, and tampering that is served to everyone. They show what the server sent to you, at that moment. They cannot show what another visitor receives, or what the server sends later.
- **The fingerprint on `/about`.** The page has a row for a fingerprint of the pages, shown when the instance reports one. Whatever it shows comes from the server, so it cannot vouch for the server.
- **If that is not enough.** Use the reference client from your own copy of the repository: [`examples/st.mjs`](../examples/st.mjs). It uses the same crypto and API modules as the pages and runs nothing the server sends. The other party has to do the same. A recipient who opens the link in a browser runs served code.

## Other deferred work

These were left out of the rebuild on purpose. They are not ranked against each other. Each waits for its trigger.

| Work | Why it is not built | What would trigger it |
|---|---|---|
| A command-line client beyond the reference script | The reference client [`examples/st.mjs`](../examples/st.mjs) already sends, receives and destroys. It needs Node 22 or newer and a copy of the repository. A packaged client was outside the rebuild. | Stage 0 of item 1, where it is the way to use an instance without running served code. |
| Passphrase-protected links | Format version 1 has no password mode and no key derivation (turning a passphrase into a key): the key is random and exists only in the link ([PROTOCOL.md](PROTOCOL.md)). A passphrase needs a key-derivation function, a format change and new test vectors. | Evidence that links leak on the way to recipients (mail gateways, synced browser history) in ways that one-time links and click-to-reveal do not contain. |
| Items over 100 MiB | An item is encrypted in one piece and held in memory by the browser, the server and the store. The size cap is 10 MiB by default and can be raised to at most 100 MiB. Anything larger needs chunked encryption (encrypting a file in separate pieces) and storage on disk. | Real demand for larger files from operators who accept disk storage. |
| Prebuilt-binary release automation | The binary is built from source with the `Containerfile`. CI builds and tests it and publishes nothing. A download without a signature would be one more thing to trust. | Stage 0 of item 1, which adds signing in CI. Published binaries should carry a signature and an attestation of how they were built, from the same pipeline. |
| PROXY protocol (a header that some load balancers put at the start of a TCP connection to pass on the client's address) | The server takes the client address from the connection or, behind trusted proxies, from `X-Forwarded-For`. Behind a layer-4 balancer (one that forwards connections without reading HTTP) that adds no header, set as `ST_TRUSTED_PROXIES=none`, per-client limits are off and only the global caps apply. | A deployment behind such a balancer that needs per-client limits. |
| Certificate-expiry parsing | The server loads and reloads its TLS certificate but does not read the expiry date, so it cannot warn before the certificate runs out. [OPERATIONS.md](OPERATIONS.md) documents an external check instead. | Reports of certificates expiring unnoticed despite that check. |
| `security.txt` | Not served. [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116) requires a contact and an expiry date in the file. Both belong to one instance, so it cannot be one of the embedded files that are identical everywhere. Today the project's reporting channel is in [SECURITY.md](../SECURITY.md), and an operator's contact is the `ST_CONTACT` setting. | Operators asking for it. It would have to be generated from settings. |
| Image scanning | CI runs no vulnerability scanner on the container image. The image holds one static binary on a minimal base without a shell, pinned by digest. `cargo-deny` checks the Rust dependencies against published advisories, and Dependabot (GitHub's update service) proposes base-image updates. | The image gaining more contents, or operators who need scan reports. |
| CAPTCHA | The usual services load third-party code into the page that handles secrets. That breaks the rule that every file comes from the instance, and the static module graph that item 1 depends on. Abuse is limited by per-client rate limits, the storage quota, the lifetime cap and `ST_CREATE_ALLOW_CIDRS`. These limit abuse and do not end it: with the default settings one address can keep an open instance full. | Abuse of open instances that those controls do not contain. Any challenge would have to be served by the instance itself. |
| Fairer sharing of the room for transfers | The server bounds the bytes of blobs that are on their way, and one client may have four transfers in progress. With the default settings a few addresses can still use up that room with transfers they start and then stall. Reveals of small secrets are then refused as well, because a reveal needs room for the largest blob before the server knows how large the item is ([SECURITY.md](../SECURITY.md), under Availability). A fix needs a store operation that learns the size first, or a share of the room for each client. Neither holds back someone who has many addresses. | Reports of open instances that were held up this way although a network edge or `ST_CREATE_ALLOW_CIDRS` was in use. |

## Not planned

- **Accounts and server-side sessions.** The link is the only credential. There are no accounts, no cookies and no sessions, by design. Adding them would give the server a user database and login state to protect, on a service whose point is to hold only ciphertext that expires. Having no cookies is also part of the groundwork for item 1. An operator who wants to limit who may create secrets uses `ST_CREATE_ALLOW_CIDRS`.
- **Kubernetes manifests.** The deployment decision for the rebuild names one binary on a host as the primary target and a Compose stack (the container setup under `deploy/compose/`) as the reference, and it excludes Kubernetes. The project does not test on Kubernetes, and a manifest that nobody tests is not worth trusting. The container image, the liveness and readiness endpoints (`/healthz`, `/readyz`) and graceful shutdown are there for operators who write their own.
- **Server-side content scanning.** Impossible by design. The server holds only ciphertext and never has the key, so it cannot inspect what it stores. Scanning would require the server to see plaintext, and that would end the property this service exists for. What exists instead: size and lifetime limits, rate limits, and takedown by link. Anyone who holds a link can destroy the secret behind it ([OPERATIONS.md](OPERATIONS.md) has the runbook).
