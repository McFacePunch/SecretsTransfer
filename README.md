<img src="images/logo.png" alt="SecretsTransfer logo" width="128" height="128">

# SecretsTransfer

SecretsTransfer shares a secret or a small file through a link that expires and by default opens once. It is for handing a password, a key or a document to someone over mail or chat, where what stays behind should be a link that no longer opens. And it is for whoever wants to run such a service themselves: it is one binary with its pages compiled in. The browser encrypts, and the server stores only the encrypted result: stored secrets are unreadable to the server. That does not make the server harmless, and [How it works](#how-it-works) says where the limit is.

## How it works

1. **Create.** The sender's browser makes a new random key and encrypts the text, or the file together with its name, with AES-256-GCM. It uploads only the encrypted result, with the lifetime and the number of views that the sender chose.
2. **Store.** The server keeps that ciphertext with a view counter and an expiry time, under a random id of its own choosing, and answers with the id. It never receives the key, the content or the file name.
3. **Link.** The browser builds the link from the id and the key: `https://host/s#1.<id>.<key>.<check>`. Both stand after the `#`, in the part of a link that browsers never send to a server. The check lets the page refuse a damaged link before it asks for anything.
4. **Reveal.** The recipient opens the link. The page takes the key out of the address bar and sends nothing about the secret until the recipient presses **Reveal secret**, so a link preview uses up no view. The server then hands out the ciphertext and counts the view in one step, and removes the item with its last view. The browser decrypts with the key from the link.
5. **Expiry.** When its lifetime is over, an item is gone, whether it was opened or not.
6. **Destroy now.** This button removes an item from the server at once. The create page shows it beside a new link, and the reveal page shows it under a revealed secret that could be opened again. Destroying takes only the link, so the sender can take a link back, and so can everyone else who holds it.

Stored secrets are unreadable to the server, to its operator, and to anyone who copies its storage, its backups or its logs. That does not make a compromised server harmless: the browser gets its encryption code from the server, so whoever controls the server, or a proxy in front of it, can serve altered JavaScript and capture secrets that are created or opened afterwards. [SECURITY.md](SECURITY.md) says what the design protects and what it does not, and [item 1 of the roadmap](docs/ROADMAP.md#item-1-verifiable-client-code) is about that gap.

## Quick start

These commands run in a checkout of this repository, `https://github.com/McFacePunch/SecretsTransfer`. Each of the three ways gives an instance (a running installation) for a first look. The first two keep it on your own machine. The third, the Compose stack, publishes its ports to the network. [Running it for real](#running-it-for-real) is about instances that other people use.

### The binary

You need Rust and a C compiler, on Linux or macOS. With rustup, `cargo` uses the version that [`rust-toolchain.toml`](rust-toolchain.toml) names, 1.100.0.

```sh
cargo build --release --locked
./target/release/secrets-transfer
```

Open <http://127.0.0.1:8080>. Without any setting the server listens on that address only, keeps the secrets in its own memory, where a restart loses them, and writes its log to standard output as JSON lines. Ctrl-C stops it.

Plain HTTP is acceptable here and nowhere else. Browsers offer the encryption functions to a page only over HTTPS or on the local machine, and a connection to `127.0.0.1` never leaves the machine. With `ST_LISTEN` on an address that is not loopback, the server refuses to start with plain HTTP until it is told what stands in front of it, and the pages that encrypt (create, reveal and the generator), fetched over plain HTTP from another machine, show a fixed message and send nothing.

### The container image

```sh
docker build -f Containerfile -t secrets-transfer .
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8080:8080 -e ST_LISTEN=0.0.0.0:8080 -e ST_TRUSTED_PROXIES=none secrets-transfer
```

It answers at <http://127.0.0.1:8080> like the binary, and Ctrl-C stops it. The image holds the static binary and no shell. It runs as user 65532 and writes no file, which is why its root file system can be read-only. A container needs two settings:

- `ST_LISTEN=0.0.0.0:8080`, because the default address is the container's own loopback, which nothing outside the container reaches.
- `ST_TRUSTED_PROXIES`, because the server then serves plain HTTP on an address that is not loopback, and it wants to be told what stands in front. `none` says that connections are passed on without a header that names the client, which is what Docker's port forwarding does. The limits per client are off with it.

`-p 127.0.0.1:8080:8080` keeps this instance on your machine.

### The Compose stack

```sh
cd deploy/compose
sh init.sh
docker compose up -d --build
```

This is the reference stack: Caddy terminates TLS, the server runs behind it, and Valkey holds the items. `init.sh` makes a random Valkey password and writes it into the git-ignored directory `deploy/compose/secrets/`. The stack needs Docker Engine with its Compose plugin. It answers at <https://localhost:8443> with a certificate from Caddy's local CA, and <http://localhost:8080> redirects there. Unlike the two ways above, this one is not confined to your machine. It is the recipe for a public deployment: both ports are published on every IPv4 address of the host, where other machines can reach them. `docker compose down` removes the stack and discards the secrets that were still waiting.

The header of [`compose.yaml`](deploy/compose/compose.yaml) has a warning about that certificate: take the first look in a throwaway browser profile, or accept the browser's certificate warning, and do not add Caddy's local CA to the browser you use every day. The server sends HSTS, and a browser that trusts the certificate may then insist on HTTPS for `localhost`, on every port, for two years. The same header says how to give the stack a public name and what else to know.

## Running it for real

An instance that other machines use has to be reached over HTTPS. The people who use it trust its operator and everything that terminates TLS for it ([SECURITY.md](SECURITY.md#for-operators)). There are three ways to arrange that, and [section 3 of the operations guide](docs/OPERATIONS.md#3-network-and-proxies) compares them. In all three the secrets wait in the memory of the process unless `ST_REDIS_URL` names a Redis or Valkey server: [Storage](docs/OPERATIONS.md#5-storage) says when that is needed and how the server has to be set up.

### One host with built-in TLS, under systemd

This is the primary way: the binary serves HTTPS itself.

1. Build the static binary, on any machine with Docker:

   ```sh
   docker build -f Containerfile --target binary --output type=local,dest=./dist .
   ```

   It leaves `dist/secrets-transfer`: one executable for Linux on the architecture of the machine that built it, with the pages inside, which needs no library of the host. The header of the [`Containerfile`](Containerfile) says more.
2. Copy it to the host together with [`deploy/systemd/secrets-transfer.service`](deploy/systemd/secrets-transfer.service) and [`deploy/systemd/config.env.example`](deploy/systemd/config.env.example), and install the three as root:

   ```sh
   useradd --system --user-group --no-create-home --shell /usr/sbin/nologin secrets-transfer
   install -m 0755 secrets-transfer /usr/local/bin/secrets-transfer
   install -d -m 0755 /etc/secrets-transfer
   install -m 0600 -o secrets-transfer -g secrets-transfer config.env.example /etc/secrets-transfer/config.env
   install -m 0644 secrets-transfer.service /etc/systemd/system/secrets-transfer.service
   ```

3. Get a certificate for the host name, and put its chain and its key at the two paths of the next step, where the user `secrets-transfer` must be able to read them. [Renewal](docs/OPERATIONS.md#renewal) in the operations guide has recipes for certbot and lego that do this and tell the service after every renewal.
4. Edit `/etc/secrets-transfer/config.env`. The example file is this recipe: its five active lines are all that it takes, with your origin in the last one.

   ```text
   ST_LISTEN=0.0.0.0:443
   ST_TLS_CERT=/etc/secrets-transfer/tls/fullchain.pem
   ST_TLS_KEY=/etc/secrets-transfer/tls/privkey.pem
   ST_HTTP_REDIRECT_LISTEN=0.0.0.0:80
   ST_PUBLIC_ORIGIN=https://secrets.example.com
   ```

   The last two lines make a second listener that sends browsers from port 80 on to HTTPS. Remove them if your certificate client answers its challenge on port 80 itself (`certbot --standalone`, `lego --http`): the listener holds that port, and every renewal would fail.
5. Check the settings and start the service:

   ```sh
   runuser -u secrets-transfer -- /usr/local/bin/secrets-transfer check --config /etc/secrets-transfer/config.env
   systemctl daemon-reload
   systemctl enable --now secrets-transfer
   ```

`check` prints the settings as the service will use them, or says what is wrong with them. The log is in the journal: `journalctl -u secrets-transfer`. The unit runs the service as its own user, restarts it after a failure, and leaves it stopped after exit code 2, which means that the settings are refused. Its header says what else to know, and the operations guide covers [certificates](docs/OPERATIONS.md#4-certificates-for-built-in-tls) and [upgrades](docs/OPERATIONS.md#12-upgrade-and-rollback).

### Behind a reverse proxy

A proxy terminates TLS and passes the requests on over plain HTTP. The settings that matter, here for a proxy on the same host:

```text
ST_LISTEN=127.0.0.1:8080
ST_TRUSTED_PROXIES=127.0.0.1
```

`ST_TRUSTED_PROXIES` lists the addresses that the proxy connects from, and nothing else. Only from those the server takes the client's address out of `X-Forwarded-For`, and the rate limits, the connection cap and `ST_CREATE_ALLOW_CIDRS` all rest on that address. The setting also makes the server send HSTS. For a proxy on another machine, `ST_LISTEN` is an address that the proxy can reach, and the hop between the two stays on a network you control: it is plain HTTP.

Leaving the setting out on the same host is the mistake to avoid. The server starts, because plain HTTP on loopback needs no setting, and then takes the proxy for its one client: all users share one rate limit, and no HSTS is sent.

The proxy has work to do as well: write `X-Forwarded-For` itself, pass responses through unchanged, open a connection for each request, and allow bodies of `ST_MAX_SECRET_BYTES`. [What a proxy in front must do](docs/OPERATIONS.md#what-a-proxy-in-front-must-do) has the list and a command that checks the result. The [Compose stack](#the-compose-stack) is this recipe complete, with Caddy as the proxy: its [`Caddyfile`](deploy/compose/Caddyfile) does all of it but the point about `Expect: 100-continue`, and says where.

### Behind a layer-4 balancer

A layer-4 balancer forwards connections without reading HTTP and adds no header. Tell the server so:

```text
ST_TRUSTED_PROXIES=none
```

Add it to the settings of the first recipe if the balancer passes TLS through, or to a plain `ST_LISTEN` on a private address if the balancer terminates TLS. Without it the balancer counts as one client and is cut off at one client's share of the connections, which is 64 with the default settings ([Connections](docs/OPERATIONS.md#connections) has the rule).

What is lost: every connection comes from the balancer, so no client address is known. The limits per client are off (the upload allowance, the rate of reveals, four transfers at once and the share of the connections), and only the limits for everybody are left. `ST_CREATE_ALLOW_CIDRS` is refused at start, and the `client` field of the log holds the balancer's address. The server does not speak the PROXY protocol ([roadmap](docs/ROADMAP.md#other-deferred-work)). Several instances behind one balancer need Redis or Valkey: with memory stores they do not see each other's secrets.

## Using it

- **Create.** On the start page, enter a text or choose a file, choose when the link expires (5 minutes, 1 hour, 1 day or 7 days) and how often it opens (once, a set number of times, or any number of times until it expires), and press **Create link**. The operator's settings bound these choices and the size, which is just under 10 MiB with the defaults. Of the four lifetimes the page offers those that the operator allows, and where the operator's default is none of them, it offers that as a choice of its own and starts on it.
- **Share.** Copy the link and send it over a channel you trust. Whoever has the link can open the secret, and can destroy it.
- **Reveal.** The recipient opens the link and presses **Reveal secret**. A text is shown and can be copied. A file is shown with its name and size and is saved with **Download file**. The page says whether this was the last view, how many are left, or until when the secret stays available.
- **Destroy.** **Destroy now**, on either page, removes the secret for everyone.
- **Generate a password.** `/generate` makes a password of 8 to 128 characters from the character sets you choose. It is made in the browser and sent nowhere.

`/about` on every instance tells its users how this works, what that instance records, and the limits they should know.

### The reference client

[`examples/st.mjs`](examples/st.mjs) sends, receives and destroys from a command line. It needs Node 22 or newer and nothing else, and it uses the same crypto and API modules as the pages, from your checkout: nothing that the server sends is run. Against the instance of the quick start:

```sh
echo 'correct horse battery staple' | node examples/st.mjs send http://127.0.0.1:8080 --ttl 3600 --reads 2
node examples/st.mjs receive -
```

The first command prints the link and nothing else on standard output. The second reads a link from standard input, which keeps it out of the process list and the shell history: paste the link and press Enter. It prints the text, and says on standard error how many views are left. A file is not printed. The client saves it in the current directory as `st-received-<12 hex digits>.bin`, or in the temporary directory if it cannot write there, and says on standard error where. It also reports the name that the sender gave the file, and uses that name for nothing: `--out` chooses the path. `node examples/st.mjs help` lists the rest, `destroy` among it.

While `NODE_TLS_REJECT_UNAUTHORIZED=0` is set, the client asks no `https` address for anything, because Node then accepts any certificate. A private CA is named with `NODE_EXTRA_CA_CERTS`.

It keeps a secret away from altered pages only if both ends use it ([SECURITY.md](SECURITY.md#what-it-does-not-protect-against)). To write a client of your own, [docs/PROTOCOL.md](docs/PROTOCOL.md) describes the link, the encrypted format and the API, with a test vector.

## Browsers

A browser needs a secure context (HTTPS, or the local machine), WebCrypto and JavaScript modules. Without them the pages that encrypt (create, reveal and the generator) show a fixed message and send nothing. What was tested:

| Browser | How |
|---|---|
| Chrome 157 | By [`tests/browser.mjs`](tests/browser.mjs), headless, on macOS, at every commit. |
| Firefox 160 | One headless run, against the binary, of the flows that [`tests/browser.mjs`](tests/browser.mjs) had at that time, on macOS: 31 of 31 checks passed, also in a private window. That run is not a test of this repository. Two checks that the file has gained since run in Chrome only: a second link opened in a tab that shows a secret, and the pages on an origin that is no secure context. Both were tried once in headless Firefox 160, with scripts that are not in this repository. |
| Safari | Not tested yet. |

A check of the pages by a person, in a window of Firefox and of Safari, is still to be done.

Two things from the Firefox run are worth knowing. After **Download file**, Firefox itself opens a PDF that it has saved, in a tab of its own: that is Firefox's default for such files, not the page's doing. And a browser keeps a link that was opened in it, with its key, in its history: the reveal page clears the address bar, and no page can clear that record ("The link leaking on its way" in [SECURITY.md](SECURITY.md#what-it-does-not-protect-against)). Beside the history, a browser keeps the address that a page was opened with, the whole link, for as long as that page exists. It keeps it in one place or two that only script of the instance's own pages, or a person at the developer console, can read, and no page can clear those either ([section 3 of docs/PROTOCOL.md](docs/PROTOCOL.md#3-the-link) names them).

## Configuration, logs, metrics and limits

**Configuration.** The 23 settings have names that start with `ST_`. They come from the environment, or else from the file named with `--config`, one `NAME=value` on a line, and an unknown name or a bad value stops the server at start with exit code 2. `secrets-transfer check` prints the settings in effect, with credentials removed. [Settings](docs/OPERATIONS.md#2-settings) has every one, and [`config.env.example`](deploy/systemd/config.env.example) is a file to start from.

**Logs and metrics.** The log is JSON lines on standard output: a line for each secret that is created, opened or destroyed, with a tag that follows one secret through the log and opens nothing, and lines for API requests and for connections that a listener turns away at one client's cap or cuts because a time limit ran out. Of these two kinds at most 100 a second are written, and the rest are counted. No id, link, key, content or file name can appear in a line; client addresses do, unless `ST_LOG_CLIENT_IP=false`. `ST_METRICS_LISTEN` switches on a second listener with Prometheus metrics, to be kept off the public network, and `/healthz` and `/readyz` are for supervisors and balancers. See [Logs](docs/OPERATIONS.md#8-logs), [Metrics](docs/OPERATIONS.md#9-metrics) and [Health checks](docs/OPERATIONS.md#10-health-checks).

**Limits.** With the defaults an item has up to 10 MiB (100 MiB is the most that can be set), lives from 60 seconds to 7 days and opens 1 to 100 times, or any number of times until it expires. One client has an allowance of 40 MiB of uploads, which it may use at once and which refills over an hour: seven items of the largest size in its first hour, and four an hour after that. In the same way it has 60 reveals or deletes, which refill over a minute. The memory store has a quota of 256 MiB, which holds 25 items of the largest size: a store that is full refuses new secrets and drops none. These limits slow a client down and do not keep an open instance free. One address can fill the default store in a little over five hours and keep it full, and a few addresses can use up the room for transfers. See [Limits and abuse](docs/OPERATIONS.md#7-limits-and-abuse), [Sizing](docs/OPERATIONS.md#6-sizing) and "Availability" in [SECURITY.md](SECURITY.md#what-it-does-not-protect-against).

## What it does not do

- No accounts, no logins, no cookies, and no admin interface: nothing lists the stored secrets, and an operator removes one by [destroying its link](docs/OPERATIONS.md#a-reported-link-is-to-be-taken-down).
- No passphrase on top of a link. Whoever has the link has the secret.
- No items over 100 MiB. An item is encrypted in one piece and held in memory whole.
- No scanning of content. The server cannot read what it stores.
- No CAPTCHA.
- No command-line client beyond the reference script, and no published binaries or images: you build from source.
- No Kubernetes manifests.
- No PROXY protocol.
- No reading of the certificate's expiry date: [watch it from outside](docs/OPERATIONS.md#watching-the-expiry-date).
- No `security.txt`, and no vulnerability scan of the container image in CI.
- No check, by the browser, of the code that the server gives it: a server that serves altered JavaScript can capture secrets ([SECURITY.md](SECURITY.md#what-it-does-not-protect-against), and [item 1 of the roadmap](docs/ROADMAP.md#item-1-verifiable-client-code)).

[docs/ROADMAP.md](docs/ROADMAP.md) says why these are left out and what would change that.

## Development

The toolchain is pinned in [`rust-toolchain.toml`](rust-toolchain.toml) (Rust 1.100.0), and `Cargo.lock` is committed. These are the checks that CI runs ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo deny check
cargo test --locked
node --test "tests/js/*.test.mjs"
cargo build --release --locked
node tests/e2e.mjs
node tests/browser.mjs
```

| Command | What it needs |
|---|---|
| `cargo deny check` | cargo-deny, installed as a cargo subcommand. It checks advisories, licences, banned crates and sources, as `deny.toml` sets them. |
| `cargo test --locked` | For the tests of the Redis backend, a Valkey or Redis server, named in two environment variables: `TEST_REDIS_URL` as the user that `deploy/compose/init.sh` makes (`redis://st-app:<password>@127.0.0.1:6379`), and `TEST_REDIS_ADMIN_URL` as an administrator on the same server. The step "Start Valkey" of the workflow starts such a server. Use one that exists for the tests alone, as the workflow's does: through the administrator the tests set its memory limit to one byte, switch its eviction policy, limit its clients and cut their connections. An instance that used the same server would be refused or ended meanwhile, and its secrets could be evicted. Without a variable, the tests that need it say that they were skipped, and pass. |
| `node --test`, `node tests/e2e.mjs` | Node 22. The end-to-end test starts the release binary itself, so build it first. |
| `node tests/browser.mjs` | Chrome or Chromium, which it runs headless. `CHROME_BIN` names the browser if it is not where it is usually installed. |

CI runs the last two a second time with the binary serving TLS itself: the header of [`tests/e2e.mjs`](tests/e2e.mjs) has the commands for that. It then builds the image, exports the static binary and runs it in bare Debian and Alpine containers, and runs the end-to-end test through the Compose stack.

```text
src/           the server: settings, accept loop and TLS, routes and API, limits, log and metrics, the stores
web/           the pages and their modules, as they are served
examples/      st.mjs, the reference client
tests/         Rust tests (*.rs), JavaScript unit tests (js/), e2e.mjs, browser.mjs
deploy/        systemd/ (unit and example config), compose/ (the reference stack)
docs/          PROTOCOL.md, OPERATIONS.md, ROADMAP.md
Containerfile  the image and the static binary
```

The pages are compiled into the binary, byte for byte as they are under `web/`. A change there needs a rebuild, and it changes the hash that `secrets-transfer --version` prints ([Checking what an instance serves](docs/OPERATIONS.md#13-checking-what-an-instance-serves)). A new file must also be named in the table of `src/assets.rs`.

## Licence and security reports

The licence is MIT: see [LICENSE](LICENSE). The icon of the pages (`web/favicon.ico` and the two PNG files under `web/assets/`) is made from `images/favicon_original.webp`, which is the output of an AI image generator and carries the generator's content credentials (a C2PA manifest). The logo at the top of this file, `images/logo.png`, is another picture: its file says that it was converted from a WebP image, and this repository does not hold that image. To report a vulnerability, follow [SECURITY.md](SECURITY.md#reporting-a-vulnerability).
