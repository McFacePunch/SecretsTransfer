# Operating SecretsTransfer

This is the reference and the runbook for whoever runs an instance (one running installation of the server). It describes the server as it is built: what runs, every setting, proxies, certificates, storage, sizing, limits, the log, the metrics, health checks, what to do when something breaks, upgrades and shutdown.

Other things are elsewhere. [README.md](../README.md) has the quick start and the deployment recipes. The two reference deployments carry their own instructions: [`deploy/systemd/secrets-transfer.service`](../deploy/systemd/secrets-transfer.service) with [`config.env.example`](../deploy/systemd/config.env.example) for one binary on a host, and [`deploy/compose/compose.yaml`](../deploy/compose/compose.yaml) with [`init.sh`](../deploy/compose/init.sh) for the Compose stack. [PROTOCOL.md](PROTOCOL.md) is the API. [SECURITY.md](../SECURITY.md) says what the design protects and what it does not.

One sentence of SECURITY.md belongs at the top of this guide as well: stored secrets are unreadable to the server, and whoever controls the server, or a proxy in front of it, can serve altered JavaScript and capture secrets that are created or opened afterwards. The people who use an instance therefore trust its operator and everything that terminates TLS in front of it.

Conventions: 1 KiB is 1024 bytes and 1 MiB is 1024 KiB. Host names, addresses, ids and tags in examples are made up. A number that was measured says so, and on what: the measurements were one or two runs of version 0.2.0, and they show an order of size, not a guarantee.

## 1. What runs

One process, `secrets-transfer`. It starts no other process, and the pages it serves are compiled into it.

| Part | Setting | What it is |
|---|---|---|
| The application | `ST_LISTEN`, default `127.0.0.1:8080` | The pages, the API under `/api/v1`, `/healthz` and `/readyz`. HTTPS when a certificate is set ([section 4](#4-certificates-for-built-in-tls)), plain HTTP otherwise. HTTP/1.1 only, one request per connection. |
| The redirect listener | `ST_HTTP_REDIRECT_LISTEN`, off by default | Plain HTTP. Sends browsers that ask for a page on to HTTPS ([section 3](#3-network-and-proxies)). |
| The metrics listener | `ST_METRICS_LISTEN`, off by default | Plain HTTP. `GET /metrics` for Prometheus ([section 9](#9-metrics)). |
| The store | `ST_REDIS_URL`, unset by default | Where the encrypted items wait: the memory of this process, or a Redis or Valkey server ([section 5](#5-storage)). |

Every listener is bound before anything is served. With a Redis or Valkey server, the server is put through its start-up checks before that, so a service that cannot start has served nobody.

**What it writes.** The log goes to standard output as JSON lines, and nothing else is written there ([section 8](#8-logs)). To standard error the service itself writes at most one line of plain text, at the end of a process that could not start or that stopped after a fault: it begins `cannot start:` or `stopped:`. Wrong arguments get the usage line there. Where standard error is a terminal, and only there, a service that has bound its listeners also says where a browser on the same host finds it, in a line that the terminal makes a link of: `secrets-transfer is serving at http://127.0.0.1:8080/`. The address is the one that is listened on, with the port that the system chose where `ST_LISTEN` names port 0, and with the loopback address where it names every address of the host (`0.0.0.0`, `[::]`). Under systemd and in a container the line is not written. A library can also end the process, by `abort`, with lines of its own there. Two such ends leave no line in the log: `Fatal Error: HW capability found: ...` from the cryptography library ([section 2](#2-settings), **Other names in the environment**), and `memory allocation of N bytes failed` and what follows it, where the process was refused memory. An `abort` is none of the exit codes below. The process writes no file and needs no writable directory: the Compose stack runs it on a read-only file system, and the unit makes all but a few temporary directories read-only for it.

**Signals.** `SIGTERM` and `SIGINT` shut it down ([section 14](#14-shutdown)). `SIGHUP` makes it read the certificate again. Without built-in TLS a `SIGHUP` does nothing, and it never ends the process.

**Exit codes.**

| Code | When | What a supervisor should do |
|---|---|---|
| 0 | It was asked to stop and has shut down. Also `--help`, `--version`, and a `check` that found nothing wrong. | Nothing. |
| 1 | A failure at run time. At start: the address of a listener cannot be bound, or for 30 seconds the store's server did not answer or was not ready, or what answered at its address was no Redis or Valkey server, or the server failed a start-up check in a way that may pass. While running: one of its tasks ended, which is how a store server that refuses the service, or that is no longer fit to hold secrets, ends it ([section 5](#what-ends-the-process)). | Start it again. The reference unit does, after 5 seconds. The line on standard error says what failed. |
| 2 | The settings or the arguments are refused: an unknown name, a value out of bounds, a certificate that does not load, a store server that is set up wrongly. | Do not start it again as it is: the same settings are refused again. The reference unit leaves it stopped (`RestartPreventExitStatus=2`). Docker with `restart: always` starts it in a loop. See [the runbook](#the-service-exits-with-code-2). |
| 101 | A fault in the program on its main thread. The service writes a `panic` line with the place to the log ([section 8](#the-process)) and nothing to standard error. One cause lies outside the program: the system refused the service a thread while it started, and the `panic` line names a file of the runtime, `tokio`. A limit on processes or threads does that where it is lower than the service needs. Its threads are the one that the process starts with, one for each core that the process may use, and at most 512 more for work that blocks. (Run with the binary on macOS, under a probe that refuses threads, and under no such limit; for Linux it is read in the runtime's source.) | Start it again. The reference unit does, after 5 seconds. Where it ends the same way at once, raise the limit: `TasksMax` of a unit, the pids limit of a container, `ulimit -u`. |

A process that is sent `SIGTERM` while it still waits for its store's server has no shutdown to do. It ends on the spot, killed by the signal and without an exit code of its own. As the first process of a container it ends with exit code 0 instead.

## 2. Settings

**Where they come from.** Every setting has a name that starts with `ST_`. A value is taken from the environment, or else from the config file named with `--config FILE`, or else it is the default. The environment wins over the file. Both sources use the same names and the same rules for values. The reference unit uses the file only, so that credentials are not in the process environment. The Compose stack uses the environment only.

**The file.** One `NAME=value` on a line. The value is everything after the first `=`, taken literally to the end of the line, so a `#` after a value is part of the value. Empty lines are skipped, and so are lines whose first character after any white space is `#`. Lines may end in LF or CR LF, and a byte order mark at the start is passed over. The file must be UTF-8 text of at most 1 MiB.

**What is refused**, in the file and in the environment alike:

- a name that starts with `ST_` and is no setting (for a name in the environment that does not start with `ST_`, see **Other names in the environment** below). In the file every line must be a setting, so `export ST_LISTEN=...`, `ST_LISTEN = ...` and `PATH=...` are refused there;
- a setting that appears twice in the file;
- an empty value (remove the line to leave a setting unset), a value that starts or ends with white space, and a value that contains a quote, a backslash, a `$` or a control character. Nothing is unquoted or expanded, which is why a value reads the same under systemd, under Docker and in a shell. One file is not read by the service at all: `secrets/app.env` of the Compose stack, which Compose reads as an `env_file`, by rules of its own, before the service sees anything. There a blank followed by `#` ends the value, quotes are removed and `$` is expanded: keep all three out of its values, as the header of [`init.sh`](../deploy/compose/init.sh) says. The first of them is text that the service itself takes, in a contact or a path;
- a number that is not written in digits alone (no sign, no unit, no exponent), and a flag that is not exactly `true` or `false`;
- a value in the file that is wrong, even when the environment overrides it.

Every problem of these kinds is reported together, not only the first, and no message repeats a value: a value may be a credential that landed on the wrong line.

**Other names in the environment.** The service takes its settings from names that begin with `ST_` and from no other name, and says nothing about another name. It sets the number of its worker threads, one for each core that the process may use, and the stack size of its threads itself, so `TOKIO_WORKER_THREADS` and `RUST_MIN_STACK`, the two names from which Rust programs commonly take those numbers, are not read, and there is no setting for either. The libraries that the service is built from read a few names of their own, which are no settings of this service and for which nothing is promised: among them `OPENSSL_armcap` on ARM and `OPENSSL_ia32cap` on x86-64, which change the processor features that the cryptography library uses and end the process as it starts, `check` and `--version` included, where they ask for a feature that the processor does not have; a value with `~` in front only switches features off and does not end it (run with the binary on macOS, on an ARM processor; for Linux and for x86-64 it is read in the library's source; on x86-64 the name can hold two values with a `:` between them, each read by itself, and the library does not find every missing feature that a value asks for); `RUST_BACKTRACE`, which adds a stack trace to what standard error gets when the process ends because it was refused memory; and `TOKIO_UNSTABLE_SHARDED_BLOCKING_QUEUE`, which gives the service's helper threads an experimental queue for their work. Start the service with an environment that has none of them: the reference unit and the Compose file set none.

**A file with credentials that others can read.** If the file holds an `ST_REDIS_URL` with a user name or a password, and every user of the host may read the file (mode `644`, for example), the service does not start: `ST_REDIS_URL: holds credentials in a config file that every local user can read; make the file mode 600`. Mode `600` and mode `640` pass.

**`check`.** `secrets-transfer check [--config FILE]` reads the settings exactly as the service would, loads the certificate and its key, verifies the Redis URL and the CA file, and listens on nothing. It does not connect to the store's server: only a start of the service checks that. It prints each of the 23 settings as `NAME=value (source)` or `NAME is unset (source)`, where the source is `default`, `file` or `env`, then `storage backend: memory` or `redis`, then `memory ceiling: <bytes> bytes` ([section 6](#6-sizing)). Credentials are removed: of the Redis URL only the scheme, the host and the port are shown. When something is wrong it prints one line for each problem that it has found on standard error and ends with exit code 2. It looks in this order and stops at the first step that finds something: a config file that cannot be read; then names, values and the rules between settings, all of them together; then a config file with credentials that every user can read; then the files that the settings name and the Redis URL, where of a certificate and its key only the first fault is reported. So run it again after each correction, until it prints the settings. Unlike the log of the service, it also prints a name that is no setting where that name has the shape of a setting's name, `ST_` followed by 1 to 60 capitals, digits or underscores, so it is how a misspelt name is found. A name of any other shape is repeated by neither: for the file the line is given (`line 6: expected ST_NAME=value`), and for the environment only the fact. Run it as the user of the service, after every change and before a restart:

```sh
runuser -u secrets-transfer -- /usr/local/bin/secrets-transfer check --config /etc/secrets-transfer/config.env
```

**Every setting.** [`config.env.example`](../deploy/systemd/config.env.example) has the same list as a file to start from.

| Setting | Default | Accepted | What it does |
|---|---|---|---|
| `ST_LISTEN` | `127.0.0.1:8080` | An IP address and a port. IPv6 is written `[::1]:8080`. No host names. | Where the application listens. |
| `ST_TLS_CERT`, `ST_TLS_KEY` | unset | Two paths. Both or neither. | The certificate chain and its key for built-in TLS ([section 4](#4-certificates-for-built-in-tls)). |
| `ST_HTTP_REDIRECT_LISTEN` | unset | An IP address and a port. Only together with `ST_PUBLIC_ORIGIN`. | The address of the redirect listener. |
| `ST_PUBLIC_ORIGIN` | unset | `https://host` or `https://host:port` and nothing after it. Only together with `ST_HTTP_REDIRECT_LISTEN`. | Where the redirect listener sends browsers. It is used for nothing else: links are built in the browser. |
| `ST_TRUSTED_PROXIES` | unset | `none`, or networks separated by commas: `10.0.0.5`, `10.0.0.0/8`, `2001:db8::/32`. No `/0`, no bits set after the prefix, IPv4 in IPv4 form. | The addresses that your proxies connect from ([section 3](#3-network-and-proxies)). |
| `ST_CREATE_ALLOW_CIDRS` | unset: anyone | Networks, written the same way. | Who may create secrets. Anyone may still open one. |
| `ST_METRICS_LISTEN` | unset | An IP address and a port. | The address of the metrics listener. |
| `ST_REDIS_URL` | unset: memory store | `redis://` or `rediss://`, then `user:password@` (or `:password@`) if the server wants a login, the host, and optionally `:port` and `/database`. `@`, `/`, `?` and `#` inside the user name or the password are percent-encoded. No query, no fragment, no user name without a password, and no host `0.0.0.0` or `::`. | The Redis or Valkey server that holds the items ([section 5](#5-storage)). |
| `ST_REDIS_CA_FILE` | unset | A path. Only with a `rediss://` URL. | The authorities that may have signed the server's certificate, in place of the public ones. |
| `ST_MEMORY_MAX_BYTES` | 268435456 (256 MiB) | With the memory store, at least what one item of `ST_MAX_SECRET_BYTES` takes: 2024 bytes for every 2016 bytes of it, or part of them, which is 10528848 with the default size. With Redis or Valkey, any number: nothing reads it there. | The quota of the memory store ([section 5](#the-memory-store)). |
| `ST_MAX_SECRET_BYTES` | 10485760 (10 MiB) | 29 to 104857600 (100 MiB). | The largest item the server stores. That is the encrypted blob: the largest secret or file is about 1 KiB smaller ([PROTOCOL.md](PROTOCOL.md#5-the-frame) has the exact rule). |
| `ST_MAX_INFLIGHT_BYTES` | 134217728 (128 MiB) | At least twice `ST_MAX_SECRET_BYTES`. | The room for blobs that are on their way, half for uploads and half for reveals ([section 6](#6-sizing)). |
| `ST_DEFAULT_TTL_SECS` | 86400 (1 day) | 60 to `ST_MAX_TTL_SECS`. | The lifetime that the create page preselects, and that the API gives an item created without `ttl`. The page offers 5 minutes, 1 hour, 1 day and 7 days, as far as `ST_MAX_TTL_SECS` allows them. A default that is none of the four is offered as a choice of its own, in its place among them. |
| `ST_MAX_TTL_SECS` | 604800 (7 days) | 60 to 2592000 (30 days). | The longest lifetime a sender may ask for. The shortest is always 60 seconds. |
| `ST_DEFAULT_READS` | 1 | 1 to `ST_MAX_READS`. | The number of views that is preselected. |
| `ST_MAX_READS` | 100 | 1 to 254. | The most views a sender may ask for. |
| `ST_ALLOW_UNLIMITED_READS` | `true` | `true` or `false`. | Whether a sender may ask for any number of views until the item expires. |
| `ST_UPLOAD_BYTES_PER_HOUR` | 41943040: four times the larger of `ST_MAX_SECRET_BYTES` and 65536 | 0 (off), or at least the larger of `ST_MAX_SECRET_BYTES` and 65536. | The upload allowance of one client ([section 7](#7-limits-and-abuse)). |
| `ST_REVEALS_PER_MIN` | 60 | 0 (off) to 4294967295. | The reveals and deletes one client may send in a minute. |
| `ST_MAX_CONNECTIONS` | 512 | 1 to 65535. | The connections the application serves at the same time. One client may hold an eighth of them, at least 8 and at most 64, and never more than there are ([section 3](#connections)). |
| `ST_LOG_CLIENT_IP` | `true` | `true` or `false`. | Whether log lines carry client addresses. The `/about` page tells users which. |
| `ST_CONTACT` | unset | At most 200 characters. | A contact for the people who use the instance. The create page, the generator and `/about` show it in their footer. The reveal page and the 404 page do not: their footers link to `/about`. |

**What is refused at start.** Besides the bounds above:

- `ST_TLS_CERT` without `ST_TLS_KEY` or the other way round, and `ST_HTTP_REDIRECT_LISTEN` without `ST_PUBLIC_ORIGIN` or the other way round;
- two listeners on one address;
- `ST_LISTEN` with plain HTTP on an address that is not loopback, without `ST_TRUSTED_PROXIES`. Plain HTTP beyond the local machine makes sense only behind something that terminates TLS, and the service wants to be told what that is. The rule is about `ST_LISTEN` alone: the redirect listener and the metrics listener speak plain HTTP on whatever address they are given, and nothing refuses a metrics listener on a public address ([The metrics listener](#the-metrics-listener) says where it belongs);
- `ST_CREATE_ALLOW_CIDRS` with `ST_TRUSTED_PROXIES=none`: no client address is known there, so the list could not be enforced;
- `ST_REDIS_CA_FILE` without a `rediss://` URL;
- a certificate, a key or a CA file that does not load ([section 4](#4-certificates-for-built-in-tls) has the reasons);
- a store server that fails a start-up check ([section 5](#the-checks-at-start-up)).

## 3. Network and proxies

Browsers offer the encryption functions only over HTTPS or on the local machine, so an instance that is to be used from other machines needs HTTPS in front of the application. There are three ways to arrange that.

| | Built-in TLS | A reverse proxy | A layer-4 balancer |
|---|---|---|---|
| TLS ends at | the service | the proxy | the service, or the balancer |
| Settings | `ST_TLS_CERT`, `ST_TLS_KEY`; optionally the redirect listener | `ST_TRUSTED_PROXIES` with the addresses the proxy connects from | `ST_TRUSTED_PROXIES=none`, with `ST_TLS_CERT` and `ST_TLS_KEY` if TLS is passed through |
| The client is | the peer of the connection | the address the proxy names in `X-Forwarded-For` | not known: every connection comes from the balancer |
| Limits per client | on | on | off. Only the caps for everybody are left. |
| `ST_CREATE_ALLOW_CIDRS` | works | works | refused at start |
| Reference | [`deploy/systemd/`](../deploy/systemd/secrets-transfer.service) | [`deploy/compose/`](../deploy/compose/compose.yaml) | none |

Two mistakes are easy to make here, and the service cannot see either of them:

- **A proxy on the same host without `ST_TRUSTED_PROXIES`.** Plain HTTP on a loopback address needs no setting, so the service starts. It then takes the proxy for its one client: every user shares one rate limit and one client's share of the connections, and no HSTS header is sent. Set `ST_TRUSTED_PROXIES=127.0.0.1` (and `::1` if the proxy connects over IPv6). The sign of this mistake is a log in which every `client` is the proxy's address.
- **A layer-4 balancer without `ST_TRUSTED_PROXIES=none`.** The balancer is then one client like any other and is cut off at one client's share of the connections, which is 64 with the defaults ([Connections](#connections) has the rule).

### How the client address is worked out

1. The peer of the connection is taken. An IPv4 address that arrives in IPv6 form on a dual-stack listener counts as IPv4.
2. If the peer is not inside `ST_TRUSTED_PROXIES`, it is the client. Its `X-Forwarded-For` is ignored: the client wrote it.
3. Otherwise all `X-Forwarded-For` lines are read as one list, from right to left. The first entry that is not a trusted proxy is the client. Everything left of it was supplied by that client and is not looked at. An entry may carry a port (`203.0.113.7:4711`, `[2001:db8::1]:4711`).
4. A header that names no client does not switch the limits off. If an entry cannot be read, the walk stops, and the limits apply to the last entry that it had read, or to the peer if it had read none. An empty header line is such an entry. If every entry is a trusted proxy, the limits apply to the last one that the walk reached, which is the leftmost. Either way that address is one inside the list, and everyone whose requests arrive this way shares it as one client. The create allow-list never admits it: nobody vouches for an address inside the list.
5. A request that comes through a trusted proxy without any `X-Forwarded-For` line has no client. The limits per client are not applied to it, and the create allow-list does not admit it.

In the cases of steps 4 and 5 the request is counted in `secrets_transfer_client_ip_unresolved_total`, and `client_ip_unresolved` is logged, at most once an hour. Only requests that needed the client address count: a balancer's health probes do not. `Host`, `Forwarded` and `X-Forwarded-Host` are never read.

The rate limits, the caps on transfers and connections per client, the create allow-list and the `client` field of the log all rest on this address. Two things follow from the rules. A proxy that is itself fed by a balancer which hides the clients can name only that balancer: all its users are then one client, with one allowance and one share of the transfers and the connections. `ST_TRUSTED_PROXIES=none` is the setting for that case. And step 4 does not make a wide list safe: a client whose own address is inside the list, and whose header the proxy appends to, still chooses the address that it is taken for. List the addresses that your proxies connect from, and nothing else. [SECURITY.md](../SECURITY.md#for-operators) says what a list that is too wide or too narrow costs.

### What a proxy in front must do

- **Write `X-Forwarded-For` itself.** It must put the address it saw at the right end of the header, or replace the header with it. A proxy that passes a client's own header through unchanged lets every client choose its address.
- **Leave the responses alone.** No compression, no rewriting, no caching, no headers of its own in place of the application's. The application sends `Cache-Control: no-store, no-transform` and every security header itself, on errors too, and its pages are meant to arrive byte for byte ([section 13](#13-checking-what-an-instance-serves)). This command shows the three headers that give a proxy away: there must be no `content-encoding` line.

  ```sh
  curl -sS -o /dev/null -D - -H 'Accept-Encoding: gzip, br, zstd' https://secrets.example.com/ | grep -i -E '^(content-encoding|cache-control|strict-transport-security):'
  ```

- **Open a connection for each request.** The application answers one request and closes the connection. A proxy that keeps a pool of idle connections to it finds them closed.
- **Wait as long as the application does.** Its limits are in [section 6](#time-limits): with the default settings a connection may last 250 seconds, with the largest items 1735. A proxy that cuts earlier breaks slow transfers, and one that has no limit of its own leaves the cutting to the application, which is fine. Its limit on request bodies has to be at least `ST_MAX_SECRET_BYTES`.
- **Keep bodies off its disk.** A proxy that buffers the bodies of requests or responses in temporary files writes the ciphertext of secrets to its disk, where it can outlast the item: a file that was removed leaves its blocks behind. nginx does so by default, by its documentation: it writes a request body that is larger than a buffer of 8 or 16 KiB to a temporary file, and may do the same with a response that does not fit into its buffers (`proxy_request_buffering` and `proxy_buffering` are `on`). Switch that buffering off, or give it a directory that is in memory only.
- **Reach the application over a path you control.** The hop from the proxy to the application is plain HTTP: keep it on the same host or a private network.
- **Pass each request on exactly once.** A reveal that reaches the application twice uses two views, and a create that reaches it twice stores two items. So a proxy must not send a `POST` a second time, neither after a timeout or a reset nor on an answer such as `503`, and must not take a `POST` as TLS early data (0-RTT), which someone on the network path can replay. The application carries out whatever it is sent: it does not look for an `Early-Data` header and never answers `425`. Its own TLS takes no early data. Check both settings in a proxy. nginx, by its documentation, does neither unless it is told to: a `POST` that it has sent to one server goes to no other without `non_idempotent` in `proxy_next_upstream`, and it takes no early data without `ssl_early_data on`.
- **Honour `Expect: 100-continue`, or remove it.** A client that sends this header with an upload holds the body back until the server says `100 Continue`. The application says so only for an upload that it admits. One that it refuses after the checks of the head, which is by one of the checks 4 to 8 of [PROTOCOL.md](PROTOCOL.md#post-apiv1secrets-create) (the upload allowance and the room for transfers are among them), it answers without asking for the body. So a proxy that passes the header on must pass the body on only after the application's `100 Continue`, and not at all after a final answer. One that sends the body at once has the connection closed on its sending, and the client may get the proxy's `502` in place of the answer. A proxy that removes the header has no such case: the application then reads the body of such an upload away before it answers. What two proxies do about it was read and not run. nginx removes the header: its source sets `Expect` to an empty value in a request that it passes on (`ngx_http_proxy_module.c`, releases 1.28.0 and 1.30.0), and by its documentation a field with an empty value is not passed. Caddy passes the header on and, unless `expect_continue_timeout` is set in its `transport http`, sends the body at once: so its documentation reads, with that of the Go library whose setting this is. Of clients, the reference client sends no such header, and curl does, by its documentation, with an upload that is, or may be, larger than one megabyte: it then waits one second for an answer before it sends the body.

The [`Caddyfile`](../deploy/compose/Caddyfile) of the reference stack does this and says where, with two differences in the waiting that it names and one point that it does not meet. Caddy cuts off a client that has sent nothing for a minute, where the application gives an upload a time for the whole of it ([section 6](#time-limits)), which is longer for all but small uploads. And over HTTP/1.1 Caddy may hold back an answer that the application gave before the body of the request had arrived, a refusal from the head of a request for one, until the body has come or that minute is over. The file also says where a client may get a `502` of Caddy's own in place of an answer of the application: for any refusal from the head of a request whose body is sent all the same, because the application closes the connection with the body unread ([PROTOCOL.md](PROTOCOL.md#post-apiv1secrets-create) lists them). That was seen through Caddy for the `413` of an upload that is larger than `ST_MAX_SECRET_BYTES` only. The point that the file does not meet is the one about `Expect: 100-continue`: it sets no `expect_continue_timeout`. So over HTTP/1.1 a create that was announced with that header and is refused after the checks of the head stands where that `413` stands. This is read from Caddy's documentation and was not run.

### HSTS

Every response of the application carries `Strict-Transport-Security: max-age=63072000` (two years) when TLS is built in or when `ST_TRUSTED_PROXIES` is set, to a list or to `none`. It is never sent with the settings left at their defaults, and never by the redirect or the metrics listener. A browser that has seen the header insists on HTTPS for that host name for two years, on every port. Do not point a name at an instance that you may later want to serve over plain HTTP.

### The redirect listener

It answers a `GET` or `HEAD` of `/`, `/s`, `/generate` and `/about` with `308` to the same path at `ST_PUBLIC_ORIGIN`, with `Cache-Control: no-store`. A query is not passed on. Everything else gets `404` with an empty body: every other path, and every other method. A `POST` is never redirected, because its body has crossed the network in the clear by then. Nothing of a request appears in an answer, no header of the application is sent, and no request line is logged. A link that was typed without `https` still opens: the part after the `#` never reaches a server, and a browser carries it over to the address it is redirected to ([RFC 9110, section 10.2.2](https://www.rfc-editor.org/rfc/rfc9110#section-10.2.2)).

The listener holds its port for good. A certificate client that wants to answer its challenge on port 80 cannot run beside it ([section 4](#renewal)).

### The metrics listener

It serves `GET` and `HEAD` of `/metrics` and nothing else, without TLS and without a login. A request to it is no request of the application: it writes no `request` line and is not counted in `secrets_transfer_requests_total`. Of what happens at this listener, the metrics count connections alone, and only a connection that the listener turns away or cuts is logged ([section 8](#requests)). The numbers say how much an instance is used, and when: each create, view and delete as it is counted, with a memory store how many items wait and what they take, and what the transfers in progress hold of the room for them, which shows the size of a transfer that is alone ([SECURITY.md](../SECURITY.md#what-a-compromise-exposes) has the list). Keep the listener on loopback or a private network, on an address that only your monitoring reaches. A browser that reaches it is enough for a stranger to read the numbers: a page of another site in that browser can do so through DNS rebinding ("Other websites" in [SECURITY.md](../SECURITY.md#what-the-design-protects-and-how)). The application's own listener has no `/metrics`.

### Connections

The application serves `ST_MAX_CONNECTIONS` connections at once. When all are in use it stops accepting, and further clients wait in the system's queue until one is free. The redirect listener has 64 connections of its own and the metrics listener 16.

On each listener one client may hold a share of the connections: an eighth of them, at least 8 and at most 64, and never more than the listener has. With the defaults that is 64 of the application's 512, 8 of the redirect listener's 64 and 8 of the metrics listener's 16. Each listener counts for itself. On the application's listener a connection is a request, because a connection carries one. A client that connects directly has every connection beyond its share closed as soon as it is accepted, without an answer, and logged as `connection_dropped` ([section 8](#requests)). Behind a proxy the proxy's own connections are not counted. The requests are, for the client the proxy names: a request beyond its client's share that is in progress at the same time is answered `503 busy` at once, on every route, and its body is not read. Both cases count in `secrets_transfer_connections_rejected_total`. With `ST_TRUSTED_PROXIES=none` nobody is counted. The redirect and the metrics listener read no `X-Forwarded-For`: they count every peer that is not a listed proxy, and nobody who comes through one.

The share is never less than 8 because a browser loads a page over up to six connections at a time, and what it opens beyond its client's share is turned away. A small listener pays for that. With 56 connections or fewer it takes fewer than eight addresses to hold every one of them, and two for the 16 of the metrics listener. With an `ST_MAX_CONNECTIONS` of 8 or less the share is every connection of the listener: one address can hold them all, nobody is turned away, and connections wait for a place as they do at the listener's own limit. People who share an address share its number.

## 4. Certificates for built-in TLS

`ST_TLS_CERT` names a PEM file with the certificate of the server first and the certificates that vouch for it after it, in that order: certbot's `fullchain.pem`. `ST_TLS_KEY` names a PEM file with the key of that first certificate, not encrypted, in PKCS#8, SEC1 or PKCS#1 form. Each must be a regular file, or a link to one, that the user of the service can read. A file may be 1 MiB at the most, and the certificates together 32 KiB. Both settings may name one file that holds everything. The service offers TLS 1.3 and 1.2 and HTTP/1.1.

The service does not look at the expiry date or at the host name of the certificate: it serves what it is given. [Watching the expiry date](#watching-the-expiry-date) is therefore a job for something outside.

### When the files are read again

On `SIGHUP`, which is what `systemctl reload secrets-transfer` sends, and every five minutes without being asked. A reload does this:

- If the bytes of both files are what is being served, nothing happens and nothing is logged.
- If they changed and make a pair that loads, connections accepted from then on get the new certificate, and `tls_loaded` is logged. Connections that are open keep the old one until they end.
- If they do not load, the old certificate stays in use, `tls_reload_failed` is logged with a `reason`, and `secrets_transfer_tls_reload_failures_total` counts it. The next load that succeeds logs `tls_loaded`, also when the files are back as they were. The process never ends over a certificate once it runs.

At start the same faults are configuration errors: a `config_error` line that names `ST_TLS_CERT` or `ST_TLS_KEY`, and exit code 2.

| `reason` | What it means | What to do |
|---|---|---|
| `cert_unreadable`, `key_unreadable` | The file is missing, is not a regular file, or the user of the service may not read it. | Check the path, the owner and the mode, and the directories above it. A renewal tool often leaves files that only root can read. Under the reference unit the service also sees nothing under `/home`, `/root`, `/run/user`, `/tmp` and `/var/tmp`, whatever the modes are (`ProtectHome=yes`, `PrivateTmp=yes`), and `check` run from a shell does: keep the files under `/etc/secrets-transfer`. |
| `cert_too_large`, `key_too_large` | The file is larger than 1 MiB, or the certificates in it come to more than 32 KiB. | The setting names the wrong file, or the chain holds certificates that do not belong in it. |
| `cert_malformed`, `key_malformed` | The file is damaged as PEM. For a key this is also what an old-style key under a passphrase looks like. | Write the file again from its source. Remove the passphrase from the key. |
| `no_certificate` | The certificate file holds no certificate. | It is empty, or it is the key file. |
| `no_key` | The key file holds no key that is not encrypted. | It is the certificate file, or a PKCS#8 key under a passphrase. |
| `cert_invalid` | The first certificate of the file cannot be read as one. | Put the server's own certificate first, undamaged. |
| `key_invalid` | The key is of a kind that is not supported, for example RSA with fewer than 2048 bits. | Issue the certificate with another key. |
| `key_mismatch` | The key is not the key of the first certificate. | A reload saw one new file and one old one. If the next reload logs `tls_loaded`, it was the moment between two writes of a renewal and nothing is wrong. If it stays, the files are from different issuances, or the certificate file does not begin with the server's own certificate: an issuer's certificate stands first. Put the server's own first. |
| `stalled` | A reload has not come back after 30 seconds: the file system does not answer. | Look at the mount the files are on. The reload is still waited for, and its outcome is logged when it comes. |
| `internal` | The load itself failed, which is a fault of the program and not of a file. | If it repeats, restart the service and report it. |

### Renewal

A renewal has to do three things: get the new files, hand them to the user of the service, and tell the service. The hand-off is needed because renewal tools keep their files where only root can read them. Both recipes below copy the files into `/etc/secrets-transfer/tls`, write each beside its target and rename it, so that the service never reads half a file, and end with a reload. Create the directory once:

```sh
install -d -m 0750 -o root -g secrets-transfer /etc/secrets-transfer/tls
```

Two things hold for both recipes. First, the client has to answer the CA's challenge somewhere. The service holds port 443, and port 80 as well if the redirect listener is on. Either use the DNS-01 challenge, which needs no port, or leave port 80 to the client by not setting `ST_HTTP_REDIRECT_LISTEN`. The example config sets it. With that config and a client that answers on port 80 itself, a first certificate is issued, because the service is not running yet, and every renewal then fails (certbot says `Could not bind TCP port 80`). Second, the service cannot start before the files exist and cannot be reloaded before it runs: the very first time, the last line of the hook fails for that reason, with the files in place. Start the service then.

**certbot.** Put this script at `/etc/letsencrypt/renewal-hooks/deploy/secrets-transfer` and make it executable. certbot runs it after every renewal, with the directory of the renewed certificate in `RENEWED_LINEAGE`.

```sh
#!/bin/sh
# Hands a renewed certificate to the SecretsTransfer service and tells it to load it.
set -eu
[ "$RENEWED_LINEAGE" = /etc/letsencrypt/live/secrets.example.com ] || exit 0
tls=/etc/secrets-transfer/tls
install -m 0644 "$RENEWED_LINEAGE/fullchain.pem" "$tls/fullchain.pem.new"
install -m 0600 -o secrets-transfer -g secrets-transfer "$RENEWED_LINEAGE/privkey.pem" "$tls/privkey.pem.new"
mv -f "$tls/fullchain.pem.new" "$tls/fullchain.pem"
mv -f "$tls/privkey.pem.new" "$tls/privkey.pem"
systemctl reload secrets-transfer
```

Then get the first certificate, and run the hook once by hand: certbot 4.0.0 did not run it for a first issuance.

```sh
certbot certonly --standalone -d secrets.example.com
RENEWED_LINEAGE=/etc/letsencrypt/live/secrets.example.com /etc/letsencrypt/renewal-hooks/deploy/secrets-transfer
```

Renewals need nothing more where the package of your system has set up `certbot renew` to run by itself: Debian 13 installs a timer and a cron job for it. `certbot renew --dry-run` tests the renewal and leaves the hook alone.

**lego.** Put this script at `/usr/local/sbin/secrets-transfer-lego-hook` and make it executable. lego runs it when it has obtained or renewed a certificate, and names the files in two variables. Its `.crt` file holds the certificate and the issuer's after it, which is the chain the service wants.

```sh
#!/bin/sh
# Hands a certificate that lego has obtained or renewed to the SecretsTransfer service.
set -eu
[ "$LEGO_HOOK_CERT_NAME" = secrets.example.com ] || exit 0
tls=/etc/secrets-transfer/tls
install -m 0644 "$LEGO_HOOK_CERT_PATH" "$tls/fullchain.pem.new"
install -m 0600 -o secrets-transfer -g secrets-transfer "$LEGO_HOOK_CERT_KEY_PATH" "$tls/privkey.pem.new"
mv -f "$tls/fullchain.pem.new" "$tls/fullchain.pem"
mv -f "$tls/privkey.pem.new" "$tls/privkey.pem"
systemctl reload secrets-transfer
```

One command obtains the certificate the first time and renews it when it is due. Run it once by hand, then once a day from a timer or from cron. When nothing is due it changes nothing and does not run the hook.

```sh
lego run --accept-tos --email you@example.com --domains secrets.example.com --http --path /var/lib/lego --deploy-hook /usr/local/sbin/secrets-transfer-lego-hook
```

These recipes were run with certbot 4.0.0 and lego 5.6.0 on Debian 13, against a test CA: first issuance, a renewal, the hook, the reload under systemd, and the new certificate on the next connection. lego 5 changed its commands and the names of its hook variables: for lego 4 this recipe does not fit.

For an instance in a container, send the signal with the container runtime: `docker kill --signal=HUP <container>`.

### Watching the expiry date

The service does not read the expiry date, so nothing in its log or its metrics warns of a certificate that is about to run out. Ask from outside, from the machine that does your monitoring. This prints the date and ends with exit code 1 if the certificate runs out within 14 days (1209600 seconds):

```sh
echo | openssl s_client -connect secrets.example.com:443 -servername secrets.example.com 2>/dev/null | openssl x509 -noout -enddate -checkend 1209600
```

## 5. Storage

The service stores each item under a hash of its id, with its view counter and its lifetime. It never drops a stored item to make room: a store that is full refuses new items with `507 storage_full` and goes on handing out what it holds. From here on, "the server" is the Redis or Valkey server and "the service" is SecretsTransfer.

### The memory store

It is the store when `ST_REDIS_URL` is not set. Everything is in the memory of the process.

- **Quota.** `ST_MEMORY_MAX_BYTES`, 256 MiB by default. The store keeps a blob in chunks of 2016 bytes, which it allocates and recycles itself. An item is charged 2024 bytes for each chunk and takes at least one, and the quota is a number of whole chunks: 132,626 with the default. That is 25 items of the largest size, or 132,626 small ones: an item of up to 2016 bytes takes one chunk, and the smallest that the pages make has 1053. A chunk that an item gives up is kept for the next item. The store frees chunks only when it holds no item at all, in the sweep that runs every 30 seconds: until then the process keeps the chunks of its fullest moment, however little is stored. Whether the system gets that memory back then is the allocator's doing. That has not been measured with the Linux binary. In one run on macOS, a process that took 275 MiB with a full store still took 265 MiB a minute after the store was empty. The memory ceiling of [section 6](#6-sizing) counts every chunk that the quota allows, with what the allocator and the index take for it. For the moment in which that sweep frees the chunks of an emptied store, a create that arrives makes new chunks beside those that are not freed yet, so for some milliseconds the store can have more chunks than its quota. The room that the process has for itself is there for that ([section 6](#the-memory-ceiling)).
- **When it is full.** A create that does not fit is answered `507 storage_full`, `store_full` is logged and `secrets_transfer_store_full_total` counts it. Reveals and deletes work as before, and every last view and every delete makes room. Expired items are removed when room is needed and by a sweep every 30 seconds. `/readyz` stays 200: a full store is working.
- **Lifetimes.** An item is gone when its lifetime is over, counted both on the running time of the process and on the date and time of the host, whichever ends first. A host that stood still, as a paused virtual machine does, has counted the pause on neither clock, and an item lasts that much longer until the date and time of the host is right again. In a virtual machine that is paused, or restored from a snapshot with its memory, let the time synchronisation of the guest set the clock forward in one step afterwards ("Views and lifetime" in [SECURITY.md](../SECURITY.md#what-the-design-protects-and-how)).
- **A restart loses everything.** Every start logs `store_warning` with the reason `lost_on_restart` as a reminder. The last line of a process that shuts down, `shutdown_complete`, says in `items_dropped` how many unexpired items went with it.
- **One process.** Two instances with memory stores behind one balancer do not see each other's secrets. More than one instance needs Redis or Valkey.

### Redis and Valkey

With `ST_REDIS_URL` set, the items are kept by a server. An item is one key, `st1:` followed by 64 hex characters, with a lifetime that the server counts. Its value is one counter byte followed by the blob. Items outlive the service process, and several instances can use one server. The service holds one connection to it and sends one command at a time: an operation waits for its turn, and the command of a request is never sent a second time. The service does repeat questions of its own, which belong to no request. At start-up that is the `PING` of the first check, while it waits for the server. While it runs, it is a `PING`, the question for the server's limit, and behind that the questions of the [warnings](#warnings).

**The connection.** The service makes it when an operation needs one, and it makes one attempt. If the attempt fails, the operation fails, and the next operation makes the next attempt. Between requests that is the `PING` that a monitor sends every 5 seconds ([An outage](#an-outage)). Where the host in the URL is a name with several addresses, as `localhost` is on most hosts, an attempt goes to one of them. The service takes the addresses in ascending order, IPv4 before IPv6, whatever order the lookup of the name gives them in. The first attempt takes the first address. An attempt after one that failed takes the next address, and after the last address the first again. An attempt has succeeded only when its connection was made and the server gave the right answer to what the service says first on it. That is the login and the choice of a database other than 0 where the URL has them, and a `PING` where it has neither. An attempt after one that succeeded takes the same address again, as long as the name still has the same addresses. An address at which the server does not listen therefore costs the attempt that took it: at start the next attempt follows half a second later, and while the service runs one request or one ping fails. Name the server by an address, or by a name whose every address leads to it.

**Supported servers.** Those that were tested: Valkey 9.1 and 8.1, Redis 7.2 and 8. The reference stack runs Valkey 9.1.3. [SECURITY.md](../SECURITY.md#for-reviewers) says which tests run on which. For this guide, Valkey 9.1.3 and 8.1.11 and Redis 7.2.17 and 8.10.3 were each started with the reference configuration and ACL and taken through the start-up checks, a round trip, a full store and a restart of the service. Two things have been answered by scripted servers only, and not by these four: the questions that the monitor asks while the service runs, other than the one for the limit ([Warnings](#warnings)), and three of the settings that the persistence warning looks at (`no-appendfsync-on-rewrite`, `shutdown-on-sigterm`, `shutdown-on-sigint`). The service speaks to one server and follows no cluster redirects.

**Lifetimes are counted by the server**, on the date and time of its host. A server whose clock is set back hands items out for that much longer, and so does one whose host stood still, as a paused virtual machine does, until its date and time is right again. Keep its clock right, and let the time synchronisation of a guest set the clock forward in one step after a pause.

#### The checks at start-up

Before anything listens, the service puts the server through these steps. The message of a failure names the step.

| Step | What must hold | If not |
|---|---|---|
| `connect` | The server takes the connection and the login and answers a `PING`. | If it does not answer, the service waits and tries again, for 30 seconds. Then: exit code 1 and `cannot start: the server of ST_REDIS_URL did not answer for 30 seconds: ...` on standard error, ending in the kind of the last failure. A certificate that is not accepted looks the same. A server that is there and answers all that time with an error that is no refusal (it is still loading its data, or has no place left for another client) gets a line of its own, with the same exit code: `cannot start: the server of ST_REDIS_URL was not ready for 30 seconds: ...`. A server without a place for another client can get either line: it says so as it takes a connection and closes it, and the service may find only the closed connection. What answers all that time with something that is no reply of such a server gets a third line, with the same exit code: `cannot start: what answered at the address of ST_REDIS_URL for 30 seconds is no Redis or Valkey server: ...`. If the login or the `PING` is refused: exit code 2, `check at start-up (connect): the server refuses this service. ...` |
| `INFO memory` | `maxmemory` is set, and `maxmemory-policy` is `noeviction`. | Exit code 2: `check at start-up (INFO memory): the server has no maxmemory. ...` or `... the server's maxmemory-policy is not noeviction. ...`. A server without a limit can be filled until its host is out of memory, and one that evicts deletes secrets that nobody has read yet. An ACL that refuses `INFO` is exit code 2 as well. |
| `probe put`, `probe take`, `probe delete` | An item of the service's own is stored, read until it is gone, stored again and deleted: every command the service uses, on the path a request takes. | If the ACL refuses a command or the key: exit code 2, and the message names what the user needs. A server that is full passes, with a warning. |

Exit code 2 comes with one `config_error` line whose `key` is `ST_REDIS_URL`. Any of these steps can also fail in a way that is no refusal, such as a timeout. That is exit code 1 with `cannot start: the server of ST_REDIS_URL failed the check at start-up (<step>): <kind>` on standard error. A server that answers one of the probe steps, and not as a store does (what was stored does not come back, for example), gets a line of its own, with exit code 1 as well: `cannot start: the server of ST_REDIS_URL did not answer the check at start-up (<step>) as a store does`.

#### Warnings

A service that starts says what its operator should know of the store, in `store_warning` lines after the `startup` line. While it runs it says what has changed. Behind every new connection to the server, and once a minute, the monitor asks for the server's limit again ([What ends the process](#what-ends-the-process)), and behind that for its persistence settings and its replicas. Behind a new connection it also asks for the run id, a name that a server draws for itself at every start. It writes `server_restarted` when the run id is not the one of the answer before, and a warning about persistence or replication when an answer gives a reason that the answer before did not give. Unlike the question for the limit, these further questions cannot end the service: a server that refuses one of them is a server that does not say.

A server that answers every ping and the question for its limit, and never answers one of the others, costs a connection with every ping: the service waits 2 seconds for the answer, gives the connection up, and the next ping makes a new one. Nothing is logged for it and `/readyz` stays at 200, and a request that arrives in those 2 seconds waits for its turn behind the question.

| `reason` | What it means | What to do |
|---|---|---|
| `lost_on_restart` | The memory store is in use. | Expected there. |
| `full` | The server had no room for the probe. Creates are refused until reads and expiries make room. | See [the store is full](#the-store-is-full). |
| `persistence_can_restore` | The server takes snapshots, or keeps an append-only file that is not synced with every command, or not while the file is rewritten (`no-appendfsync-on-rewrite yes`), or it takes a snapshot when it is told to stop (`save` in `shutdown-on-sigterm` or `shutdown-on-sigint`). After a restart of the server, a secret that was already read or destroyed can be back. | Switch persistence off, or to the form described below. |
| `persistence_unknown` | The service could not find out: the ACL lacks `+config\|get`, no answer came, or the server left one of the six settings out of its answer. | Add `+config\|get`, or accept not being told. |
| `plaintext` | The URL is `redis://` and the host is not this one: the password and the stored blobs cross a network unencrypted. | Use `rediss://`, unless the network is yours alone. The Compose stack reaches Valkey by a service name on a network that only the two containers are on, so there this warning is expected at every start. |
| `replication` | The server has replicas, or is one, or did not say. A replica that takes over may not have heard of a read, and hands the secret out again. | Run one server without replicas. |
| `server_restarted` | The server behind a new connection has another run id than the one before: it was started anew, or another server has taken its place. Without persistence every secret that was waiting is gone. Written only while the service runs, never at its start. | Step 5 of [the store is down](#the-store-is-down). |

#### The ACL

Give the service a user of its own and switch the `default` user off. The service does not insist on either: it takes an `ST_REDIS_URL` without a login, and no warning says so. A server that lets such a connection in is open to whoever reaches its port: they can read the ciphertext of every item, destroy items, change their counters and fill the store. This is the line that [`init.sh`](../deploy/compose/init.sh) writes for the user `st-app`, after one that switches the `default` user off:

```text
~st1:* resetchannels -@all +set +get +pttl +setrange +del +eval +ping +info +config|get
```

| Part | What it is for |
|---|---|
| `~st1:*` | The only keys the user may touch. |
| `resetchannels`, `-@all` | No pub/sub channel and no command but those that follow. |
| `+set` | Stores an item (`SET ... NX PX`). |
| `+eval` | The one script that hands an item out and counts the view in one step. |
| `+get`, `+pttl`, `+setrange`, `+del` | What the script calls. The server checks them against the ACL too. `+del` also destroys an item. |
| `+ping` | The first step at start, and the monitor that asks every 5 seconds whether the server is there. |
| `+info` | `maxmemory` and `maxmemory-policy`, at start and again while the service runs, the replication warning, and the run id that shows a restart of the server. |
| `+config\|get` | The persistence warning, at start and again while the service runs. Without it the service starts and logs `persistence_unknown` once. |

Leave any of the others out and the service does not start. `init.sh` adds a warning that belongs here too: the line limits keys and commands, not memory. Whoever has the password and can reach the server can make it use more memory than its container may have. What protects the stack is that only the service can reach the server.

**Database 0.** The URL may end in a database number, but any other than 0 needs `+select`, which this line does not give, and a server that has that database. Nothing is gained by another number: `maxmemory` and the eviction policy belong to the whole server, so the server has to be the service's own in any case.

#### TLS to the server

`rediss://` encrypts the connection and verifies the server's certificate: against the public authorities that are compiled into the binary, or, when `ST_REDIS_CA_FILE` is set, against the certificates in that file and nothing else. The file is PEM, at most 1 MiB, and `check` reads it. The host in the URL has to be a name or an address the certificate is for. Verification cannot be switched off, and the service presents no client certificate.

#### Persistence

The reference [`valkey.conf`](../deploy/compose/valkey.conf) has none: no snapshots, no append-only file, and a memory file system where the data directory would be. Nothing reaches a disk or a backup, and a secret that was read or destroyed cannot come back. Waiting secrets survive a restart of the service and are lost with a restart of the server.

To keep them across a restart of the server, there is one form that the service does not warn about. It is an append-only file that is synced with every command, also while the file is rewritten (`appendonly yes`, `appendfsync always`, `no-appendfsync-on-rewrite no`), and no snapshots: no `save` rule, and no `save` among the words of `shutdown-on-sigterm` and `shutdown-on-sigint`. By the configuration file that Valkey ships, a server has `no-appendfsync-on-rewrite no` and shutdown settings without `save` unless they were changed. `valkey.conf` says what that form costs: the ciphertext of secrets that were already read stays in that file, and in backups of it, until the server rewrites the file.

The warnings are about settings, and they do not see a snapshot file that is already there. A server that keeps no append-only file loads the snapshot that lies in its data directory when it starts, whatever its settings say by then. So a file from a manual `SAVE` or `BGSAVE`, or from an earlier configuration, brings back what it holds, secrets that were read since among it. Before you start a server that is to keep nothing, delete that file: `dump.rdb` in the directory that `dir` names, unless `dbfilename` names another. The reference stack has none, because its data directory is a memory file system. This is from the server's documentation: no server was started with such a file for this guide.

#### An outage

When the server cannot be reached, the service keeps running and says so request by request:

- **Answers.** Create, reveal and delete get `503 unavailable` with `Retry-After: 5`. One answer comes without `Retry-After`: that of a reveal whose take was sent and not answered. Its view may have been used, so neither a client nor a proxy is to send it again by itself ([PROTOCOL.md](PROTOCOL.md#views-and-retries)). Pages, `/api/v1/config` and `/healthz` are served as before. No request is held back: each is tried and fails by itself.
- **`/readyz`.** A monitor sends a `PING` every 5 seconds and gives it 2 seconds. After two failures in a row `/readyz` answers 503. It answers 200 again with the first ping that the server answers, or before that when the store operation of a request succeeds within 2 seconds. A ping waits for its turn behind the commands of requests, as every store operation does: for 7.5 seconds with the defaults ([section 6](#time-limits)). A ping whose turn did not come in that time is no failure if the server answered another command meanwhile: a server that is busy and answers is not called down. Measured against Valkey 9.1.3 that was paused, so that it accepted connections and said nothing: 503 after 11.7 seconds on an idle instance, and after 18.8 seconds with two reveals a second.
- **The log.** `store_error` with `op` `ping` for each failed ping, `store_down` once, and `store_up` once when the server answers again. Each refused request has a line of its own with its `item`: `store_error` when the operation was not carried out, `store_unanswered` when it was sent and nothing says what became of it ([section 8](#8-logs)). A create or a reveal whose client has left before its turn at the server came is not sent at all, and neither is one whose deadline ran out before its turn and that was answered `408 timeout`. It writes no line of the store and counts as no error: the line of its request is the record, `cancelled` for the client that left and `timeout` for the deadline. A delete is always sent.
- **Metrics.** `secrets_transfer_store_up` is 0, and `secrets_transfer_store_errors_total` counts by `op` and `kind`.

The service recovers by itself and needs no restart: after an operation that failed, the next one makes a new connection. A server that was restarted between two pings is met by a request first. That one request is answered `503 unavailable` although `/readyz` said 200 all the time, and the request after it has its new connection. `store_warning` with the reason `server_restarted` marks such a restart: the monitor writes it behind its next ping that is answered.

#### What ends the process

Three things a server can do end the service with exit code 1 and a line on standard error that begins `stopped: the store's maintenance task has ended`:

- **It refuses the login or a command**, because the password or the ACL was changed. The request that meets the refusal is answered `503 unavailable`, and `store_error` is logged with the kind `auth`.
- **It no longer has a limit, or it evicts.** The service asks again once a minute, and after every new connection. It logs `store_error` with `op` `check` and the kind `unfit`. Measured: 59 seconds after `maxmemory` was set to 0.
- **What answers is no such server**: two pings in a row are answered with something that is no reply.

A supervisor then starts the service again. After the first two, the start-up checks find the same fault: the service says exactly what is wrong and ends with exit code 2. After the third, every start waits its 30 seconds and ends with exit code 1 and `cannot start: what answered at the address of ST_REDIS_URL for 30 seconds is no Redis or Valkey server: it is another service, or a proxy that has no such server behind it (last failure: protocol)`. A supervisor goes on starting it until a Redis or Valkey server answers at that address again.

## 6. Sizing

### The memory ceiling

`check` prints it and the `startup` line carries it as `memory_ceiling_bytes`. It is an upper estimate of what the process needs for the store, for blobs on their way and for its connections. It is not a limit that the process enforces: give the process this much, and at least 128 MiB more for itself. The Compose file gives the app 768 MiB, which is above that with the defaults: 454 MiB and 128 MiB are 582 MiB.

```text
memory store:  ST_MEMORY_MAX_BYTES / 2024 x 2304  +  ST_MAX_INFLIGHT_BYTES/2 x 2  +  ST_MAX_INFLIGHT_BYTES/2 x 1  +  connections x 384 KiB
Redis/Valkey:  ST_MAX_SECRET_BYTES x 7            +  ST_MAX_INFLIGHT_BYTES/2 x 2  +  ST_MAX_INFLIGHT_BYTES/2 x 1  +  connections x 384 KiB
```

The first term is what the store takes in the process. With the memory store that is every chunk that the quota allows, which is `ST_MEMORY_MAX_BYTES` / 2024 rounded down. Each chunk is counted with 2304 bytes: 2024 for the chunk, 32 for the allocator, and 248 for the index, because an item can be as small as one chunk. With Redis or Valkey it is the one connection to the server, which carries one item at a time: the command that is on its way, once, the buffer for what is sent, twice, and the buffer for what is read, four times. That is each of the two buffers as large as it can become. The first half of the budget is for uploads and the second for reveals, and the factor is the number of copies of a blob that exist at the worst moment. `connections` is `ST_MAX_CONNECTIONS`, plus 64 with the redirect listener and 16 with the metrics listener.

The two terms for blobs on their way count the bytes of the blobs. The buffer that an upload is read into, and the buffer that a reveal is handed out in, are made with room for 128 KiB at the least, however short the blob, and only the part that is written takes memory. A block of that size is one that the allocator of the released binary takes from the system by itself and gives back when the transfer is over. Smaller blocks it keeps in groups, and it gives a group back only when every block of it is free. So the buffer of a transfer that a client keeps open holds back no group. A request does keep smaller blocks for as long as it lasts, and its client chooses their sizes: one for each header name that is no standard one, of which a head of 16 KiB can hold up to 100, and the buffers that its connection is read into, of 8 KiB to under 32 KiB each. The ceiling counts their bytes with the connection, and not what the allocator keeps because of them. That is how the source of the allocator reads. None of it has been measured with the Linux binary, and what it comes to has to fit into the room that the process is given beyond the ceiling.

| Settings | Memory store | Redis/Valkey |
|---|---|---|
| Defaults | 708223488 (675 MiB) | 476053504 (454 MiB) |
| Defaults with both extra listeners | 739680768 | 507510784 |
| `ST_MAX_SECRET_BYTES=104857600`, `ST_MAX_INFLIGHT_BYTES=209715200` | 821469696 (783 MiB) | 1249902592 (1192 MiB) |

The last row has the least `ST_MAX_INFLIGHT_BYTES` that its size allows. That is room for one transfer of the largest size each way, and no more ([The room for transfers](#the-room-for-transfers)).

**Room for the process itself.** The ceiling leaves out what the process takes whatever its settings are. At rest that is little: the Linux binary took 3.3 and 6.8 MiB after its start in the two runs below. The rest is the two tables in which the rate limits remember their clients, up to 100,000 each ([section 7](#7-limits-and-abuse)). A table takes 8.25 MiB once it was full, was swept and has filled again. It grows no further and gives nothing back, and at the moment in which it grows to that size it takes 12.4 MiB. Both tables together are 17 MiB at rest and stay under 25 MiB (counted on macOS, with tables of the same layout). 128 MiB is the figure to add to the ceiling when you size a limit. It covers this several times over. The rest of it is for what no figure here counts, such as the chunks that a memory store can have beyond its quota for a moment ([section 5](#the-memory-store)). What the kernel holds for sockets is not in it: the next paragraph says what to do about that.

**The kernel's socket buffers are outside the ceiling.** A blob leaves the room for transfers when the kernel has taken the last of it. What a slow or stalled reader has not fetched by then is held by the kernel: for each socket up to the maximum of `net.ipv4.tcp_wmem`, which Linux sets to 4 MiB at the most by default, and for a while also after the process has closed the socket. No setting of the service bounds that, and a container's memory limit counts it. How much it comes to under stalled readers has not been measured on Linux. Two things can be done about it today: leave the container's limit room beyond the ceiling and the 128 MiB, and lower the maximum of `net.ipv4.tcp_wmem` in the network namespace of the service.

**What the process holds at rest with Redis or Valkey.** The connection to the server keeps its two buffers for as long as it lives, and with a server that works that is for as long as the process runs. Neither buffer becomes smaller. The buffer for what is sent is at least as large as the largest command so far, and can be up to twice as large. The buffer for what is read is at least as large as the largest reply so far, and can be up to four times as large. Measured after round trips of items of one size, a process at rest took about 2.3 to 2.7 times that size more than after its start. The Linux binary took 6.8 MiB after the start and 33.5 MiB at rest after round trips of items of 10 MiB. In another run it took 3.3 MiB after the start and 232.1 MiB at rest after a round trip of an item of 100 MiB. The ceiling counts the two buffers with six times `ST_MAX_SECRET_BYTES`: that is as large as they can become, and more than was measured. Nothing empties the buffers. A command is written behind the one before it, and so is a reply. When the end of a buffer is reached, the buffer begins again at its start, or it grows and keeps what it held. So the buffers hold the ciphertext of the blobs that were stored and read last, as many as fit, also when those items are gone ([SECURITY.md](../SECURITY.md#what-a-compromise-exposes)).

### The room for transfers

`ST_MAX_INFLIGHT_BYTES` bounds the bytes of blobs that are on their way, half of it for uploads and half for reveals. An upload takes its declared length. A reveal takes room for the largest blob before the store has said how large the item is, and gives back what it does not need. A request that finds no room is answered `503 busy` with `Retry-After: 2`, before anything is changed: a refused reveal uses no view. The default leaves room for six transfers of the largest size in each direction.

The least that the setting may be is twice `ST_MAX_SECRET_BYTES`, and that is room for one transfer of the largest size each way. An upload of that size then leaves no room for another upload while it lasts. And while one reveal is on its way, every other reveal is answered `busy`, whatever its size, because each asks for the room of the largest blob first. One client may have four transfers in progress, and those can take a whole half unless `ST_MAX_INFLIGHT_BYTES` is at least ten times `ST_MAX_SECRET_BYTES`: only a half that holds five of the largest blobs has room for one more beside the four of one client. The defaults are 12.8 times, and there it takes two clients.

`busy` has two more causes, both per client: a fifth transfer while four are in progress, and behind a proxy a request beyond its client's share of the connections ([section 3](#connections)). [The runbook](#the-instance-answers-busy) tells them apart.

### Raising `ST_MAX_SECRET_BYTES`

Raise these with it:

1. `ST_MAX_INFLIGHT_BYTES`: at least twice the new size, or the service does not start. Twice is room for one transfer of the largest size each way, and below ten times one client can take a whole half ([The room for transfers](#the-room-for-transfers)). For six transfers each way as with the defaults, 12.8 times.
2. `ST_MEMORY_MAX_BYTES`, with the memory store: it must hold one item at the least, and a quota of a few items is full at once.
3. `ST_UPLOAD_BYTES_PER_HOUR`, only if you have set it: it must allow one upload of the new size. Its default follows by itself.
4. The memory the process may use: run `check` and read the new ceiling.
5. The store's server and its container: see below.
6. A proxy's limit on request bodies, and its timeouts: the time limits below grow with the size.

**Lowering `ST_MAX_SECRET_BYTES`** needs care with Redis or Valkey, where the items outlive the restart. Items that were stored under the larger size stay readable until they expire. Each read of one takes its real size, while the room for transfers and the memory ceiling count the new size, and it has the time limits of the new size: an item of 100 MiB that is read under a size of 10 MiB has 7.5 seconds to arrive from the server and a connection of 250 seconds in all, and a read that is cut has used its view. So for as long as such items can exist, which is the old `ST_MAX_TTL_SECS`, keep these at their old values: `ST_MAX_INFLIGHT_BYTES`, the memory limit of the process, the memory limit of the store server's container, and the proxy's timeouts. Or lower the size on an empty store. With the memory store the restart that applies the setting has emptied it.

### File descriptors

The process needs one for each open connection on any listener, one for each listener, one for the connection to the store, and about ten for itself: an idle instance with two listeners had 11 open. With the defaults and every connection in use that is some 600. Both reference deployments allow 65536. When the process runs out, none of its listeners can accept. A listener that has connections waiting tries again ten times a second until it can take one, and writes `accept_error` once a minute at the most while that lasts ([section 8](#the-process)).

### The Redis or Valkey server

These were measured on Valkey 9.1.3 with the reference configuration. The thresholds for an item of 10 MiB were the same on Valkey 8.1.11, Redis 7.2.17 and Redis 8.10.3.

| | An item of 10 MiB | An item of 100 MiB |
|---|---|---|
| What it takes of `maxmemory` while it is stored | 12 MiB | 112 MiB |
| What its upload takes for a few seconds | 24 MiB | 224 MiB |
| Smallest `maxmemory` with which an empty server stores it | 26 MiB (refused with 25) | 226 MiB (refused with 225) |
| What a read of it leaves in the script engine until the script runs again (`used_memory_vm_eval`) | 10 MiB | 100 MiB |
| Peak memory of the container for storing and reading one item | 40 MiB | 311 MiB |

What follows from them:

- **`maxmemory` has to leave room for the largest item twice over**, each time rounded up by the server's allocator, on top of what is stored. Three times `ST_MAX_SECRET_BYTES` was enough for one item of either size. Nothing warns of a `maxmemory` that is too small for the largest item: such uploads are answered `507 storage_full` for good, also on an empty server.
- **A stored item takes more of `maxmemory` than its size**: 12 MiB for 10, 112 MiB for 100. The reference `maxmemory` of 256 MiB held 19 items of 10 MiB in one run and 20 in another.
- **The container needs more than `maxmemory`.** Measured, it took what was stored, twice the size of an item while that item was read, and 11 MiB for the server itself. One of the two copies is in the script engine. It stays there until the script that hands items out runs again, which is at the next reveal that reaches the server. The script begins by freeing what its last run left, so no second copy comes on top: measured on all four servers with an item of 1 MiB, `used_memory_vm_eval` was 1.08 MB after each of six reads, which is one copy. Valkey and Redis 7.2 do not count the script engine against `maxmemory`. Redis 8.10.3 does: after reads its `used_memory` stayed 12 MiB higher, on an empty server too. There that copy takes room of `maxmemory` as a stored item does. A limit of `maxmemory` plus three times `ST_MAX_SECRET_BYTES` leaves a margin over what was measured. A reference server that was filled with items of 10 MiB, which were then all read, peaked at 233 MiB against the 512 MiB that the Compose file gives it. If the container's limit is hit, the server is killed, and with the reference configuration every waiting secret is lost.
- **`maxmemory` bounds what the server has allocated, not what the kernel counts for its container.** A server does not give memory back to the system while it shares that memory with a key that is still there, and by its own documentation it normally takes a restart to lower such fragmentation. With items of chosen sizes and lifetimes (small ones of which a few are kept while the rest expire, then large ones in the room that this frees) the resident memory can come to several times the allocated bytes. The rule above has no term for that, and at the container's limit the server is killed. No such fill was run for this guide. In `INFO memory`, watch `used_memory_rss` against the container's limit, and `mem_fragmentation_ratio`. Active defragmentation (`activedefrag yes`) is the server's setting against it. The reference `valkey.conf` does not switch it on: it has not been run on the pinned image yet.

### Time limits

| Limit | Rule | Defaults | With `ST_MAX_SECRET_BYTES=104857600` |
|---|---|---|---|
| TLS handshake | fixed | 10 s | 10 s |
| Request head | fixed, and at most 16 KiB and 100 header lines | 10 s | 10 s |
| Store operation | 5 s plus the largest blob at 4 MiB/s, once for its turn and once for its answer | 7.5 s, so 15 s in all | 30 s, so 60 s in all |
| Request | the longer of 15 s and the store operation in all plus 5 s | 20 s | 65 s |
| Upload | the request, plus 30 s, plus its declared length at 64 KiB/s | 50 s to 210 s | 95 s to 1695 s |
| Connection, from the end of the handshake | the head, plus the slower of the largest upload and the largest reveal | 250 s | 1735 s |
| Start-up, waiting for the store's server | fixed | 30 s | 30 s |
| Shutdown | 20 s for requests, 5 s for store operations, 3 s for the rest | 28 s at the most | 28 s at the most |

A request that runs out of time is answered `408 timeout`. A TLS handshake that is not done in time and a head that does not arrive in time are cut without an answer. A connection that reaches its limit is cut where it stands, which for a reveal that is read too slowly is in the middle of its answer. All three are counted in `secrets_transfer_connections_failed_total` and logged as `connection_dropped` ([section 8](#requests)). The redirect and the metrics listeners give a connection 20 seconds.

## 7. Limits and abuse

A **client** is one IPv4 address or one IPv6 /64 network, as worked out in [section 3](#how-the-client-address-is-worked-out). All of these limits live in the process: they start empty with every restart, and each instance counts for itself.

| Limit | Value | When it is reached |
|---|---|---|
| Uploads of one client | `ST_UPLOAD_BYTES_PER_HOUR`, 40 MiB by default: that much at once, and the same again over each hour. An upload's declared length, 65536 bytes at the least, is taken from the allowance when the upload begins and given back if the item is not stored. | `429 rate_limited` with `Retry-After`, and a `rate_limited` line with `limit` `upload`. |
| Reveals and deletes of one client, together | `ST_REVEALS_PER_MIN`, 60 by default. | The same, with `limit` `reveal`. |
| Transfers of one client in progress | 4, uploads and reveals together. | `503 busy`. |
| Connections of one client | An eighth of the listener's, at least 8 and at most 64, and never more than there are: 64 with the default `ST_MAX_CONNECTIONS`. | Closed and logged, or `503 busy` on every route behind a proxy. Where the share is every connection of the listener, further ones wait ([section 3](#connections)). |
| Connections of everybody | `ST_MAX_CONNECTIONS`. | Further clients wait. |
| Transfers of everybody | `ST_MAX_INFLIGHT_BYTES`. | `503 busy`. |
| Stored items | The quota of the store. | `507 storage_full`. |

Both rate limits are allowances that start full and refill evenly, so a client has a full allowance at once and the same again over each hour, or each minute. With the defaults a client may upload four items of the largest size at once and one more every 15 minutes: seven in its first hour, and four an hour after that. Of small items it may upload 640 at once and 640 more an hour. After 60 reveals in a row it may send one more each second. A refusal uses nothing up: a reveal that is answered `429` or `busy` costs no view. Each limit remembers 100,000 clients. Beyond that, new clients share one allowance until idle ones are forgotten.

A reveal or a delete is judged by its media type, its declared length and its body, which is at most 256 bytes, before the limit is asked. One with an unusable body is answered `415`, `413` or `400` and is not counted against `ST_REVEALS_PER_MIN`: it touches no secret and no store, and costs that body and a `request` line under the budget of the log ([section 8](#the-budget-for-high-volume-lines)). One with a well-formed body is counted, also where its id is malformed or unknown.

A client can have more than one upload allowance stored at one moment. The bytes of an upload that is declared and held open are set aside, the allowance refills behind them, and they come back when the upload is given up. In the worst case that was found, that came to 70 MiB against the default 40. The rate over time holds: a client is never granted more than one allowance and one more for each hour since its first upload.

**Who may create.** `ST_CREATE_ALLOW_CIDRS` restricts creating to clients inside the listed networks, an office or a VPN for example. Everybody else gets `403 create_not_allowed`, and the create page tells them. Opening and destroying are never restricted. A client that a proxy did not name is not inside any network.

**What these limits are worth.** They hold back a careless client, and not someone who means to fill an instance or who has many addresses. One address is enough to fill the default store. Its allowance is 40 MiB at once and 40 MiB more in each hour, an item may live for 7 days, and the default memory store holds 25 items of the largest size: one client has it full after about five hours, and a small part of its allowance keeps it full from then on. The reference Valkey holds about 20 such items and is full an hour sooner. What an operator can set against that is `ST_CREATE_ALLOW_CIDRS`, a smaller `ST_UPLOAD_BYTES_PER_HOUR`, a smaller `ST_MAX_TTL_SECS` and a larger quota, and the gauges of [section 9](#9-metrics) show how full a memory store is. A few addresses can use up the room for transfers, and one can where `ST_MAX_INFLIGHT_BYTES` is below ten times `ST_MAX_SECRET_BYTES` ([section 6](#the-room-for-transfers)). Read "Availability" in [SECURITY.md](../SECURITY.md#what-it-does-not-protect-against) before you run an instance that anyone can reach, and "Fairer sharing of the room for transfers" in [ROADMAP.md](ROADMAP.md#other-deferred-work).

## 8. Logs

The log is the standard output of the process. Under systemd it is in the journal: `journalctl -u secrets-transfer -o cat` prints the lines as they were written, with systemd's own lines about the unit between them, and with `-t secrets-transfer` added it prints the lines of the process alone. Under Docker it is the container's log (`docker compose logs --no-log-prefix app`). The service writes no log file, has no level setting and rotates nothing: that is the job of whatever collects its output.

**A line** is one JSON object:

```json
{"timestamp":"2026-11-16T19:13:27.414358Z","level":"INFO","event":"secret_created","item":"66670687e9af","size":1053,"ttl_secs":3600,"reads":1,"delivered":true,"request_id":"5d3f9a0c41b7e826","client":"203.0.113.7","target":"secrets_transfer"}
```

`timestamp` is UTC. `level` is `INFO`, `WARN` or `ERROR`. `event` names the line, and the tables below list every one. `target` is always `secrets_transfer`. A field that has nothing to say is left out, not set to null.

**What is never in a line**: an id, a link, a key, stored data, a request body, the text of a header, the name of a shared file, a path or a query as a client sent it, the Redis URL, the text of an error from a library, the message of a panic. [SECURITY.md](../SECURITY.md#for-reviewers) says how that is enforced.

### The process

| Event | Level | Fields | When |
|---|---|---|---|
| `startup` | INFO | `version`, `assets_sha256`, `listen`, `tls`, `redirect_listen` and `metrics_listen` where those listeners exist, `trusted_proxies` (`unset`, `none` or `list`), `per_client_limits`, `create_restricted`, `store` (`memory` or `redis`), `store_tls`, `memory_max_bytes`, `max_secret_bytes`, `max_inflight_bytes`, `default_ttl_secs`, `max_ttl_secs`, `default_reads`, `max_reads`, `allow_unlimited_reads`, `upload_bytes_per_hour`, `reveals_per_min`, `max_connections`, `log_client_ip`, `hsts`, `memory_ceiling_bytes` | Once, when every listener is bound and the store has passed its checks. The addresses are those that are really bound. Paths, the Redis host, the public origin and the contact are not in it: `check` prints those. |
| `config_error` | ERROR | `key`, `line`, `reason` | Once for each problem with the settings, before exit code 2. `key` is there for a known setting and `line` for a line of the config file. A name that is no setting is not repeated: `check` prints it where it has the shape of a setting's name ([section 2](#2-settings)). |
| `shutdown_started` | INFO | none | Shutdown has begun. `/readyz` fails from this line on. |
| `shutdown_complete` | INFO | `items_dropped` with the memory store | The last line of a process that shut down. |
| `accept_error` | ERROR | none | A listener could not accept a connection for want of a resource, as a rule file descriptors. Each listener writes it once in 60 seconds at the most, counted from its last such line, whatever it accepts in between. The lines therefore do not count shortages: a second shortage within the minute leaves no line, and a shortage that lasts shows again every minute. Nothing in a line says which listener wrote it. |
| `panic` | ERROR | `file`, `line` | A fault in the program, with the place in its source. A request that met it is answered `500 internal`. In a binary that was built on a machine of your own, `file` can be a path of that machine ([section 12](#12-upgrade-and-rollback)). |
| `log_suppressed` | WARN | `lines` | See [the budget](#the-budget-for-high-volume-lines). |

### Requests

| Event | Level | Fields | When |
|---|---|---|---|
| `request` | INFO | `request_id`, `method`, `route`, `status`, `error`, `duration_ms`, `bytes_in`, `bytes_out`, `client` | For every request to the application, except a `GET` or `HEAD` of a page, a file or a health check that was answered below 400. Those are counted in the metrics and not logged. |
| `rate_limited` | WARN | `limit` (`upload` or `reveal`), `client` | A request was refused with `429`. |
| `client_ip_unresolved` | WARN | none | A trusted proxy sent no usable `X-Forwarded-For` with a request whose limits needed the client. At most once an hour: the counter has every case. |
| `connection_dropped` | INFO | `reason` (`client_cap`, `tls_handshake_timeout`, `head_timeout` or `deadline`), `peer` | A listener closed a connection because its client held its share of the connections already ([section 3](#connections)), or cut one because its TLS handshake or its request head did not come in time, or at its limit ([section 6](#time-limits)). Each of the three listeners writes it, and nothing in a line says which. Other ways in which a connection fails are counted and not written: a handshake that fails, a request that is no HTTP, a client that leaves, a reset. |

In a `request` line:

- `request_id` is the `X-Request-Id` of the response. A user who reports a problem can quote it.
- `route` is one of `static`, `/api/v1/config`, `/api/v1/secrets`, `/api/v1/secrets/reveal`, `/api/v1/secrets/delete`, `/healthz`, `/readyz` and `unmatched`, never the path as it was sent. `method` is a known method or `OTHER`.
- `error` is the error code of the response ([PROTOCOL.md](PROTOCOL.md#error-codes)), or `cancelled`. A cancelled request has no `status`: it was dropped while the service was working on it, because its client left during a store operation, its connection reached its limit, or the process shut down. A create or a reveal that still waited for its turn at a Redis or Valkey server when its client left is then not sent. Neither is one whose deadline ran out while it waited: its line says `timeout`, with the status 408, and not `cancelled`. A client that leaves in the middle of its upload shows differently: as `400 bad_request`, with the bytes that had arrived in `bytes_in`.
- `duration_ms` is the time to produce the response, not to send it. `bytes_in` and `bytes_out` count bodies.
- `client` is the client address of [section 3](#how-the-client-address-is-worked-out). `rate_limited`, the lines about secrets and `store_unanswered` carry it too. `connection_dropped` carries `peer`, the address at the other end of the connection: the client's, or that of the proxy in front. With `ST_LOG_CLIENT_IP=false` no line has a `client` or a `peer`. The limits work as before: only the log changes. A proxy in front keeps its own log by its own rules.

### Secrets

| Event | Level | Fields | When |
|---|---|---|---|
| `secret_created` | INFO | `item`, `size`, `ttl_secs`, `reads`, `delivered`, `request_id`, `client` | An item was stored. |
| `secret_revealed` | INFO | `item`, `size`, `remaining`, `delivered`, `request_id`, `client` | An item was handed out and a view was counted. |
| `reveal_miss` | INFO | `item` | A reveal found nothing: the item never existed, has expired, was used up or was destroyed. Without `item` when the id was malformed and nothing was looked up. |
| `secret_deleted` | INFO | `item`, `request_id`, `client` | A delete removed an item. Nothing is written for a delete that found none. |

- **`item`** is a tag of 12 hex characters, derived from the hash the item is stored under. It is the same in every line about one item and opens nothing. To follow one secret, search for its tag:

  ```sh
  journalctl -u secrets-transfer -o cat | grep '"item":"66670687e9af"'
  ```

  [The takedown runbook](#a-reported-link-is-to-be-taken-down) shows how to get the tag from an id.
- **`reads` and `remaining`** are the view counter as it is stored. 1 to 254 is that many views. 255 means any number until the item expires. `remaining` 0 means that this was the last view and the item is gone.
- **`delivered`** says whether the answer was handed to the connection. `true` does not mean that the client received it: the connection can still break while the bytes are sent. `false` means that nobody was left to hand it to when the store answered: the client had gone, or the deadline of the request had run out and it was answered `408 timeout`. The view is used either way, and this line is its only trace.
- `size` is the length of the blob in bytes.
- **`request_id` and `client`** say who asked: the request, by the id of its `request` line, and its client as that line names it, also when `delivered` is `false`. These lines are never suppressed, which the `request` line can be ([the budget](#the-budget-for-high-volume-lines)). So they are where to look for who created, opened or destroyed an item.

### The store

| Event | Level | Fields | When |
|---|---|---|---|
| `store_warning` | WARN | `reason` | After `startup`, once for each thing to know about the store, and while the service runs for a restart of the server and for each new reason about persistence or replication ([section 5](#warnings)). |
| `store_down` | ERROR | none | Two pings in a row failed. `/readyz` answers 503 from here on. |
| `store_up` | INFO | none | The server answers again. |
| `store_full` | WARN | none | A create was refused with `507`. |
| `store_error` | ERROR | `op`, `kind`, `item` | A store operation failed and was not carried out. `item` is there for the operation of a request. |
| `store_unanswered` | ERROR | `op`, `kind`, `item`, `request_id`, `client` | A store operation was sent and nothing says what became of it. It may have been carried out. `request_id` and `client` say who asked, as in the lines about secrets. |

`op` is `put`, `take`, `delete`, `ping` or `check`. `kind` is one of:

| `kind` | What happened |
|---|---|
| `timeout` | The operation did not get its turn, or its answer, in time. At shutdown also: the operation still waited for its turn and was not sent any more (`store_error`), or its answer had not come when the time for store operations was over (`store_unanswered`). [Section 14](#14-shutdown) has both. |
| `connection` | The server could not be connected to, or the connection was lost. |
| `server` | The server answered with an error that is no refusal: it is loading, busy or read-only. |
| `protocol` | What came back is not a reply of the kind the command has. |
| `auth` | The login or the ACL refuses. The process ends. |
| `corrupt` | A stored value was no item of this service. It was destroyed, and the reveal is answered `404`. |
| `conflict` | A new id was taken already, which random ids do not do. The create is answered `500`. |
| `internal` | The store's task itself failed. |
| `unfit` | The server no longer has a limit, or evicts. The process ends. |

`store_unanswered` matters most for a `take`. The server may have counted the view although nobody was handed the secret, and for a link with one view that means the secret is gone. A command that was on its way when a server stalled is carried out when the server wakes. This line is the only record of that, which is why it is never suppressed. The first operation after a server has gone away is logged this way too, with the kind `connection`: it was handed to a connection that turned out to be dead. So is an operation that the server was sent and has not answered when a service that shuts down stops waiting for it, with the kind `timeout`.

### TLS

| Event | Level | Fields | When |
|---|---|---|---|
| `tls_loaded` | INFO | none | A certificate is in use: at start, after a reload that found a new pair, and after the first good reload that follows a failed one. |
| `tls_reload_failed` | ERROR | `reason` | A reload failed and the old certificate stays ([section 4](#when-the-files-are-read-again)). |

### The budget for high-volume lines

`request`, `reveal_miss`, `rate_limited`, `connection_dropped` and `store_full` share a budget of 100 lines a second. `store_error` has another 100. Lines beyond a budget are not written. They are counted in `secrets_transfer_log_lines_suppressed_total`, and the next such line that is written, or the end of the process, is preceded by `log_suppressed` with the number that was dropped. The lines about secrets (`secret_created`, `secret_revealed`, `secret_deleted`) and `store_unanswered` are outside every budget: the service writes every one of them. A flood of refused requests can therefore not make the service write more than the budgets let through, and no budget drops a line about a secret. Such a flood does remove `request` lines, those of creates, reveals and deletes among them, which is why the lines about secrets name the request and its client themselves. The lines about secrets are bounded only by the limits of [section 7](#7-limits-and-abuse): where the limits per client are off, or with requests from many addresses, they are written as fast as secrets are created and opened. The metrics count every request whether its line was written or not.

**What standard output does not take is lost.** The service writes a line once, to standard output, and keeps no copy. When that write fails, because the reader of a pipe has gone or a disk is full, the line is gone, a line about a secret like any other. The service counts it in `secrets_transfer_log_write_failures_total` and does nothing else: nothing goes to standard error, `/healthz` and `/readyz` answer as before, and secrets are stored and handed out with no line about them. That counter is the only sign, so put an alert on it ([section 9](#alerts-worth-having)). It counts each line that standard output did not take whole. Of such a line a part may have gone out, and its rest may still follow later, when the output takes bytes again: so the count can be above the number of lines that are missing or cut short, and is never below it. After a line of which only a part went out, the next line begins a line of its own. One case has no count: a service that is started with its standard output closed, or pointed at `/dev/null`, writes its log nowhere, and none of those writes fails.

**A log that nobody reads stops the service.** A line is written before the service goes on with the request that it belongs to. Where standard output is a pipe that nobody reads, the pipe fills, and the next line waits, with the thread that writes it. Every further request that has a line to write stops another thread, and the process has one for each core that it may use. When all of them wait, the process answers nothing, `/healthz` and the metrics listener included, and `SIGTERM` does not end it. When the pipe is read again, it goes on where it stopped. So whatever collects the output has to keep reading it. (Run with the binary on macOS: with the pipe full, the request that had the next line to write got no answer, and `/healthz` still did. After 40 more such requests neither `/healthz` nor the metrics listener answered, and a `SIGTERM` did nothing. Once the pipe was read, all of them were answered and the process shut down.)

**What is kept** of these lines, and for how long, is decided by what collects the output. Neither reference deployment keeps everything:

- **journald** has a rate limit of its own for each unit, and it does not look at what a line says. With its defaults it drops what a service writes beyond 10000 lines in 30 seconds, times a factor that grows with the free space for the journal (4 with up to 4 GB free, 6 with up to 1 TB), and notes how many it dropped. The two budgets together come to 6000 lines in 30 seconds, so the budgeted lines alone stay below that. With lines about secrets on top it can be passed, and those lines are then dropped with the rest. The reference unit leaves the limit at journald's default. `LogRateLimitIntervalSec=0` in the `[Service]` section of a unit switches it off for that unit: the journal then takes every line, and its limits on size decide how far back it reaches.
- **Docker** keeps what the Compose file allows: five files of 10 MB at the most for each service. A client that keeps the budget of 100 lines a second in use fills the five of the app in about 25 minutes, and what is older is gone then, lines about secrets included. (This is computed from the two lines that a refused reveal writes, as Docker stores them. No flood was run.) Ship the log elsewhere, or raise `max-file`, to keep more.

## 9. Metrics

Set `ST_METRICS_LISTEN` to an address that only your monitoring can reach and scrape `GET /metrics` there. The format is the Prometheus text format. Every name begins with `secrets_transfer_`, which the table leaves out. Every counter exists from the start with the value 0, for every value of its labels, and no label value comes from a request.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `build_info` | gauge | `version` | Always 1. |
| `requests_total` | counter | `route`, `class` | Requests to the application. `route` as in the log. `class` is `2xx`, `3xx`, `4xx`, `5xx` or `cancelled`. |
| `request_duration_seconds` | histogram | `route`, `le` | Time to produce a response. Buckets at 0.005, 0.025, 0.1, 0.5, 2.5, 10 and 60 seconds. Cancelled requests are not in it. |
| `secrets_created_total` | counter | | Items stored. |
| `secrets_revealed_total` | counter | | Views counted. |
| `reveal_misses_total` | counter | | Reveals that found nothing. |
| `secrets_deleted_total` | counter | | Items destroyed on request. |
| `store_up` | gauge | | 1 while the store answers, 0 after two failed pings. Always 1 with the memory store. |
| `store_errors_total` | counter | `op`, `kind` | Store operations that failed or got no answer: every `store_error` and `store_unanswered` line. |
| `store_full_total` | counter | | Creates refused because the store was full. |
| `store_server_restarts_total` | counter | | Restarts of the store's server that the service has seen: each `store_warning` with the reason `server_restarted`. |
| `rate_limited_total` | counter | `limit` | Requests refused with `429`. `limit` is `upload` or `reveal`. |
| `client_ip_unresolved_total` | counter | | Requests through a trusted proxy whose client could not be told. |
| `connections_active` | gauge | | Open connections on all listeners. |
| `connections_rejected_total` | counter | | Connections closed on any listener, and requests through a proxy refused, because their client had its share already ([section 3](#connections)). |
| `connections_failed_total` | counter | `kind` | Connections that ended badly below the application: `tls_handshake`, `tls_handshake_timeout`, `malformed` (not HTTP, answered with a bare 400, or the preface of HTTP/2, which gets no answer), `head_too_large` (a bare 431: a head of more than 16 KiB or of more than 100 header lines, and also a `Content-Length` of 18446744073709551614 or 18446744073709551615 with no `Transfer-Encoding` line before it), `head_timeout`, `incomplete`, `deadline`, `other`. A probe that opens the TLS port and closes it counts as `tls_handshake`. |
| `inflight_bytes` | gauge | `direction` | Bytes taken of the room for transfers. `direction` is `upload` or `reveal`. |
| `tls_reload_failures_total` | counter | | Certificate reloads that failed. |
| `panics_total` | counter | | Panics. |
| `log_lines_suppressed_total` | counter | | Log lines that the budget dropped. |
| `log_write_failures_total` | counter | | Log lines that standard output did not take, in whole or in part: lines that are lost or cut short ([section 8](#the-budget-for-high-volume-lines)). |
| `memory_store_bytes`, `memory_store_quota_bytes`, `memory_store_items` | gauge | | What the items of the memory store are charged, which is 2024 bytes for each chunk in use, its quota in whole chunks (268435024 with the default), and how many items it holds. A store without a free chunk shows the first two equal. Only with the memory store. |
| `memory_store_expired_total` | counter | | Items the memory store removed at expiry. Only with the memory store. |

There is no metric for what a Redis or Valkey server holds: ask the server ([the store is full](#the-store-is-full)). The process does not report its own memory or CPU.

### Alerts worth having

These are rules for Prometheus. The two numbers in them are settings of the instance, here the defaults: half of `ST_MAX_INFLIGHT_BYTES`, and `ST_MAX_CONNECTIONS`. Add a rule of your own for an instance that cannot be scraped.

```yaml
groups:
  - name: secrets-transfer
    rules:
      - alert: StoreDown
        expr: secrets_transfer_store_up == 0
        for: 1m
      - alert: StoreErrors
        expr: sum by (op, kind) (increase(secrets_transfer_store_errors_total[10m])) > 0
      - alert: CreatesRefusedStoreFull
        expr: increase(secrets_transfer_store_full_total[10m]) > 0
      - alert: MemoryStoreNearlyFull
        expr: secrets_transfer_memory_store_bytes / secrets_transfer_memory_store_quota_bytes > 0.8
        for: 10m
      - alert: CertificateReloadFailed
        expr: increase(secrets_transfer_tls_reload_failures_total[15m]) > 0
      - alert: ServerErrors
        expr: sum(rate(secrets_transfer_requests_total{class="5xx"}[5m])) / sum(rate(secrets_transfer_requests_total[5m])) > 0.05
        for: 5m
      - alert: Panics
        expr: increase(secrets_transfer_panics_total[1h]) > 0
      - alert: ClientAddressUnresolved
        expr: increase(secrets_transfer_client_ip_unresolved_total[15m]) > 0
      - alert: TransfersNearBudget
        expr: max_over_time(secrets_transfer_inflight_bytes[10m]) > 0.8 * 67108864
      - alert: ConnectionsNearCap
        expr: secrets_transfer_connections_active > 0.8 * 512
        for: 5m
      - alert: LogLinesSuppressed
        expr: increase(secrets_transfer_log_lines_suppressed_total[10m]) > 0
      - alert: LogLinesLost
        expr: increase(secrets_transfer_log_write_failures_total[10m]) > 0
```

| Alert | What it tells you |
|---|---|
| `StoreDown`, `StoreErrors` | The store's server is gone or failing: [the store is down](#the-store-is-down). |
| `CreatesRefusedStoreFull`, `MemoryStoreNearlyFull` | [The store is full](#the-store-is-full), or will be. |
| `CertificateReloadFailed` | [A certificate reload failed](#a-certificate-reload-failed). The expiry date itself needs the check of [section 4](#watching-the-expiry-date). |
| `ServerErrors` | More than one answer in twenty is a 5xx. `busy` and `unavailable` are among them. |
| `Panics` | A fault in the program. The `panic` line has the place: report it. |
| `ClientAddressUnresolved` | A proxy sends requests without a usable `X-Forwarded-For`: its configuration changed, or `ST_TRUSTED_PROXIES` names something that is no proxy. |
| `TransfersNearBudget`, `ConnectionsNearCap` | [Busy](#the-instance-answers-busy) is near. |
| `LogLinesSuppressed` | More lines a second than the budget of [section 8](#the-budget-for-high-volume-lines) lets through: a flood, or a client in a loop. |
| `LogLinesLost` | Standard output did not take lines of the log, and they are gone, lines about secrets among them ([section 8](#the-budget-for-high-volume-lines)). Look at what reads the output of the service. A running process cannot be given a new output: when its own is gone for good, restart the service, and with the memory store choose the moment, because the restart loses the waiting secrets. |

## 10. Health checks

| | `GET /healthz` | `GET /readyz` |
|---|---|---|
| Says | The process serves requests. | The instance should be sent requests. |
| Answers | `200` with the body `ok`. One exception: behind a proxy, a request for a client that has its share of the connections in progress is answered `503 busy` on every route, this one included ([section 3](#connections)). A probe that arrives without `X-Forwarded-For`, from the host itself or through a balancer that adds none, never gets that answer. | `200` with `ok`, or `503 unavailable` with `Retry-After: 5` while the store is down or the process is shutting down. The exception of `/healthz` holds here too. |
| Costs | Nothing: no flag is read. | Nothing: two flags are read, and the store is not called. |
| For | A supervisor that decides whether to restart the process. | A balancer that decides where to send requests, and monitoring. |

Do not restart an instance because `/readyz` fails. A store outage is not cured by a restart of the service, which recovers by itself, and with the memory store a restart destroys every waiting secret. Both paths also answer `HEAD`.

A probe that is answered 200 writes no log line. Each failed `/readyz` writes a `request` line. Over built-in TLS, a probe that only opens the port counts as a failed handshake in the metrics. Once shutdown has begun, the listener is closed: a new probe is refused by the system, and only a request that was already on its way is answered 503.

## 11. Runbooks

### A reported link is to be taken down

The service cannot read what it stores ("The content itself" in [SECURITY.md](../SECURITY.md#what-it-does-not-protect-against) says what follows from that), so a report cannot be checked by looking, and there is nothing to scan. What can be done is to destroy the item. Anyone who has the link, or only its id, can do that. The id is the 32 hex characters after `#1.` in the link.

**With the link.** Use the reference client from a checkout of this repository, with Node 22 or newer. It sends the id and nothing else, and it does not open the secret. Do not open the link in a browser to use the page's button: the button appears only after the secret has been revealed.

1. Run this and paste the link when asked. The link is read from standard input, so it stays out of the shell history and the process list.

   ```sh
   node examples/st.mjs destroy -
   ```

2. It answers `st: destroyed`. The service gives the same answer whether or not the item still existed.
3. To know which it was, work out the item's tag (below) and look for a `secret_deleted` line with it. If there is none, the item was gone already: its earlier lines say when it was created and how often it was opened.

**With only the id.**

1. Send the delete yourself. `204` is the answer for every id.

   ```sh
   curl -sS -o /dev/null -w '%{http_code}\n' -X POST https://secrets.example.com/api/v1/secrets/delete -H 'Content-Type: application/json' --data '{"id":"00112233445566778899aabbccddeeff"}'
   ```

2. Work out the tag that the log has for this id, and the key it is stored under:

   ```sh
   node -e '
   const { createHash } = require("node:crypto");
   const hash = (label, bytes) => createHash("sha256").update(label + "\0").update(bytes).digest();
   const key = hash("secrets-transfer v1 store key", Buffer.from(process.argv[1], "hex"));
   console.log("item tag  " + hash("secrets-transfer v1 item tag", key).toString("hex").slice(0, 12));
   console.log("store key st1:" + key.toString("hex"));
   ' 00112233445566778899aabbccddeeff
   ```

   For the id above it prints the tag `66670687e9af` and the key `st1:06fea1ae4c7a4318b89c8e3882c2dcf3d9a83585c40105e861e9ec64a988fa94`.
3. Search the log for the tag, as in [section 8](#secrets).

**With neither.** A tag from the log, a time or a client address destroys nothing through the service: the tag is a one-way function of the id. What is left:

- Wait. The `secret_created` line of the item has `ttl_secs`, and no item lives longer than `ST_MAX_TTL_SECS`.
- With the memory store, restart the service. That destroys every waiting secret.
- With Redis or Valkey, someone who administers the server can find the key by its tag and delete it. The user of the service cannot list keys, and the reference stack has no other user: there, a restart of Valkey destroys every waiting secret. With an administrator, this prints the key whose tag is `66670687e9af`:

  ```sh
  valkey-cli --user admin --askpass --scan --pattern 'st1:*' | node -e '
  const { createHash } = require("node:crypto");
  for (const key of require("node:fs").readFileSync(0, "utf8").split("\n")) {
    const tag = createHash("sha256").update("secrets-transfer v1 item tag\0").update(Buffer.from(key.slice(4), "hex")).digest("hex").slice(0, 12);
    if (tag === process.argv[1]) console.log(key);
  }' 66670687e9af
  ```

  Delete that key with `DEL`. The next reveal of the link gets `404`.

To keep one sender from coming back, the levers are `ST_CREATE_ALLOW_CIDRS` and a network edge of your own. The service has no block list. The `secret_created` line of an item has the address that it was stored from, in `client`, unless `ST_LOG_CLIENT_IP=false`.

### The store is full

Signs: creates are answered `507 storage_full`, `store_full` lines, `secrets_transfer_store_full_total` rises, or `store_warning` with the reason `full` at start. Nothing is lost: every stored secret is still handed out, and every last view, every delete and every expiry makes room.

1. See how full it is. With the memory store, compare `secrets_transfer_memory_store_bytes` with `secrets_transfer_memory_store_quota_bytes`. With the reference stack, ask the server, which the user of the service may do: `used_memory` against `maxmemory`, and the number of keys.

   ```sh
   docker compose exec valkey valkey-cli --user st-app info memory
   docker compose exec valkey valkey-cli --user st-app info keyspace
   ```

2. See who fills it. The `secret_created` lines have the sizes, the lifetimes and, in `client`, where each item came from. They are never suppressed, which the `request` lines can be.
3. If the load is honest, wait, or give the store more room. With Redis or Valkey that is `maxmemory` in `valkey.conf` and the memory limit of the container ([section 6](#the-redis-or-valkey-server)), and a restart of the server, which with the reference configuration discards what is waiting. With the memory store it is `ST_MEMORY_MAX_BYTES` and a restart of the service, which discards what is waiting too. Choose the moment.
4. If it is not honest, make filling harder for what comes next: a smaller `ST_MAX_TTL_SECS`, a smaller `ST_UPLOAD_BYTES_PER_HOUR`, or `ST_CREATE_ALLOW_CIDRS`. These need a restart and do not touch what is stored. To empty a store on purpose there is only the restart of step 3.

### The store is down

Signs: `503 unavailable` on create, reveal and delete, `/readyz` 503, `store_down` in the log, `secrets_transfer_store_up` 0.

1. Leave the service running. It reconnects by itself, and with systemd or Compose a restart gains nothing.
2. Look at the server: is its container or process up, does it answer `PING` to the user of the service, was it killed for memory? In the reference stack: `docker compose ps` and `docker compose logs valkey`.
3. Read the `kind` of the `store_error` lines. `connection` is a server that is not there or not reachable. Over `rediss://` it is also one that accepts a new connection and does not answer the TLS handshake. `timeout` is one that has taken a connection and does not answer on it. `server` is one that answers with an error, such as while it loads its data. If `timeout` lines come for requests and no `store_down` follows, the server answers, and not fast enough for the requests that wait for their turn.
4. When the server is back, `store_up` is logged and `/readyz` turns 200 within seconds. Check that a create works.
5. Know what was lost. A server without persistence comes back empty: every link that was waiting now gets `404`. `store_warning` with the reason `server_restarted` says that the server behind the new connection is not the one from before, and `secrets_transfer_store_server_restarts_total` counts it. `store_unanswered` lines from the time of the outage name the items whose fate is not known.
6. If the service itself has ended with exit code 1 and `stopped: the store's maintenance task has ended`, see [section 5](#what-ends-the-process): the next start says why.

### A certificate reload failed

Signs: `tls_reload_failed` in the log, `secrets_transfer_tls_reload_failures_total` rises. The old certificate is still being served, so nothing is broken yet. It will be when that certificate runs out.

1. Read the `reason` and look it up in [section 4](#when-the-files-are-read-again).
2. Check the files as the user of the service: `check` loads them exactly as a reload does, and names the setting and the fault. Run from a shell, it also sees the directories that the reference unit hides from the service (`cert_unreadable` in [section 4](#when-the-files-are-read-again)).

   ```sh
   runuser -u secrets-transfer -- /usr/local/bin/secrets-transfer check --config /etc/secrets-transfer/config.env
   ```

3. Put the files right. If a renewal produced them, run its hook again.
4. Reload: `systemctl reload secrets-transfer`. The log must say `tls_loaded`.
5. Check from outside what is served, with the command of [section 4](#watching-the-expiry-date).

### The instance answers busy

`503 busy` has three causes. Tell them apart by who gets it.

1. **One client gets it, others do not.** That client has four transfers in progress, or behind a proxy as many requests as one client may have connections ([section 3](#connections)). `secrets_transfer_connections_rejected_total` rises in the second case. Nothing is wrong with the instance. If "one client" is all your users, the service is seeing a proxy or a NAT gateway as one client: see the two mistakes in [section 3](#3-network-and-proxies).
2. **Everybody gets it on uploads or on reveals.** The room for transfers is used up: `secrets_transfer_inflight_bytes` for that direction is near half of `ST_MAX_INFLIGHT_BYTES`. Transfers in progress end by themselves, each within its time limit, so wait and look again. If it happens under honest load, raise `ST_MAX_INFLIGHT_BYTES` and the memory of the process with it ([section 6](#6-sizing)).
3. **It stays although nobody you know is transferring.** A few clients are starting transfers and stalling them. With the default settings six stalled transfers of the largest size, from two addresses, are enough, and each holds its room until its limit cuts it: an upload for up to 210 seconds, a reveal for 250 ([section 6](#time-limits)). A stalled upload ends as a `request` line with the error `timeout` and a `duration_ms` of minutes, which has the client's address. A stalled reveal leaves an ordinary line with the status 200, and its connection is cut at the limit, counted in `secrets_transfer_connections_failed_total` under the kind `deadline` and logged as `connection_dropped` with the reason `deadline` and the address. The levers are a network edge in front that limits such clients, `ST_CREATE_ALLOW_CIDRS`, and a budget that is larger in proportion to `ST_MAX_SECRET_BYTES`. None of them ends this for someone with many addresses: see "Availability" in [SECURITY.md](../SECURITY.md#what-it-does-not-protect-against).

A refused request has changed nothing. A reveal that was answered `busy` used no view.

### The service exits with code 2

The settings are refused. The service will not run until they are changed, and starting it again as it is changes nothing.

1. Read the last lines of the log. Each `config_error` has a `reason`, and a `key` for a known setting or a `line` of the config file.
2. If the reason is `unknown setting` and no key is given, a name is misspelt. The log does not repeat such a name: `check` does.

   ```sh
   runuser -u secrets-transfer -- /usr/local/bin/secrets-transfer check --config /etc/secrets-transfer/config.env
   docker compose run --rm app check
   ```

   The first line is for the systemd deployment, the second for the Compose stack.
3. If the key is `ST_TLS_CERT` or `ST_TLS_KEY`, a file does not load: [section 4](#when-the-files-are-read-again) has the reasons.
4. If the key is `ST_REDIS_URL` and the reason begins `check at start-up`, the server is set up wrongly, not the service: [section 5](#the-checks-at-start-up) has the steps. `check` cannot see this, because it does not connect.
5. Change what is wrong, run `check` again until it prints the settings, and start the service. Under systemd it stays stopped until you do (`systemctl start secrets-transfer`). Under Compose it has been restarting in a loop, with Caddy answering `502` meanwhile, and `docker compose up -d` applies a changed `secrets/app.env`.

### The Valkey password is to be rotated

This is for the Compose stack, and [`init.sh`](../deploy/compose/init.sh) is the authority: its header has the steps. They discard every waiting secret, because Valkey is created anew on the way. Choose the moment.

1. In `deploy/compose`, stop and remove the stack: `docker compose down`.
2. Save the lines you added to `secrets/app.env`, which is every line but `ST_REDIS_URL`, in a place outside the checkout. Then remove the directory `secrets/`. Keep no copy of the three files or of the directory inside the checkout: the repository ignores `secrets/` and the usual names of such copies, but no rule knows every name, and a copy that is committed carries the password.
3. Run `sh init.sh`. It makes a new password and writes it to the three files that have to agree: `secrets/app.env`, `secrets/valkey.env` and `secrets/users.acl`. Add your lines to the new `secrets/app.env`.
4. Start the stack: `docker compose up -d`.
5. Check: `docker compose exec valkey valkey-cli --user st-app ping` answers `PONG`, the log of the app has a `startup` line with `"store":"redis"`, and a secret can be created and opened.

A container that was only stopped and started keeps the old password in its environment, which is why step 1 removes the containers. The same steps are the answer when the password may have leaked. Until they are done, whoever has it and can reach Valkey can destroy items, change their counters and copy ciphertext. The table in [SECURITY.md](../SECURITY.md#what-a-compromise-exposes) says what such a copy is worth: nothing without the link, and everything to someone who later gets the link.

A server that has an administrator can be given a new password without losing what waits in it. Stop the service first: a service that meets a refused login while it runs ends with exit code 1 ([section 5](#what-ends-the-process)). Then set the user's new password on the server (`ACL SETUSER st-app resetpass '#<SHA-256 of the new password in hex>'`, and the same line in the ACL file, so that it holds after a restart of the server), change `ST_REDIS_URL`, run `check` and start the service. The reference stack has no administrator, which is why its way is the one above.

## 12. Upgrade and rollback

**What is versioned.** Three markers name the formats that this version stores, reads and serves. It touches no key on a Redis or Valkey server outside its prefix, stores no blob with another first byte, and has nothing under `/api/` but `/api/v1`.

| Marker | Where | Version 0.2 |
|---|---|---|
| The key prefix | Every key on a Redis or Valkey server | `st1:` |
| The first byte of a blob | Every stored item | `0x01` |
| The API path | Every API request | `/api/v1` |

Whether one version reads what another has stored is decided by these markers and by nothing else in the stored data: an item is a key, a counter byte, a lifetime and a blob. Compare them before you move between versions. [PROTOCOL.md](PROTOCOL.md#1-scope-and-versions) has the blob and the API. The version of a running instance is in `secrets-transfer --version`, in the `startup` line, in `secrets_transfer_build_info` and in `GET /api/v1/config`.

**Nothing needs a backup.** The service has no state of its own beyond the store. With the memory store, and with the reference Valkey configuration, the stored items are in memory only and are meant to be gone when they are gone. What you do have to keep is your configuration: the config file with the store's password, and the TLS key. A backup of them is as sensitive as they are ([SECURITY.md](../SECURITY.md#what-a-compromise-exposes)).

**What a restart costs.**

| | Memory store | Redis or Valkey |
|---|---|---|
| Waiting secrets | All lost. `shutdown_complete` says how many. | Kept. |
| Requests in progress | Finished, for up to 20 seconds ([section 14](#14-shutdown)). | The same. |
| New connections during the restart | Refused until the new process listens. | The same, unless a second instance on the same server takes them. |
| Rate limits and counters | Start again from nothing. | The same. |

An upgrade is a new binary and a restart. For the systemd deployment: build the binary (the header of the [`Containerfile`](../Containerfile) has the command), run `check` with the new binary against your config file, install it over the old one as the unit file's header installs it, and `systemctl restart secrets-transfer`. For the Compose stack the header of [`compose.yaml`](../deploy/compose/compose.yaml) has the commands, and says when they restart Valkey. The pages are served with `Cache-Control: no-store`, so browsers get the new pages with their next request.

**Which binary.** The binary to run is the one that the container build makes. It is built inside the build image, so the paths that it carries are that image's and say nothing of the machine that ran the build. Built for linux/amd64 it is a static position-independent executable, which the kernel loads at a random address on every start (CI checks this); built for linux/arm64 it is not, because Rust's musl target links there at a fixed address: the program's own code is then at the same address on every start, known to whoever tries to use a memory fault in the program, and only stack, heap and mappings are randomised. Where that defence is wanted, run the amd64 build. A binary that `cargo build` makes on a machine of your own serves the same, and carries paths of that machine: the place of a panic inside a library is the path of its source under the builder's home directory. Whoever has the binary can read those paths out of it, and a `panic` line of the log shows one when the fault is inside a library ([section 8](#the-process)). The option of Cargo that trims such paths (`trim-paths`) is not stable in the pinned toolchain. This keeps the home directory out of a native build:

```sh
RUSTFLAGS="--remap-path-prefix=$HOME=/build" cargo build --release --locked
```

Run on macOS with the pinned toolchain: the binary that was built without the flag held 312 strings with the home directory, 270 under `~/.cargo` and 42 under `~/.rustup`. The binary that was built with it held none, and started and served as the other does. It holds the same paths from `/build` on: the names and versions of the libraries, and the name of the toolchain, which names the platform of the build host. The flag covers what lies under the home directory, where Cargo and rustup keep their sources unless `CARGO_HOME` or `RUSTUP_HOME` name another place. A place outside it needs a `--remap-path-prefix` of its own.

**Rollback** is the same with the old binary. Keep the binary you replace. Items that the newer version stored stay readable as long as the three markers are the same in both.

## 13. Checking what an instance serves

The binary carries its pages, and reports one hash for all of them: the **manifest hash**. `secrets-transfer --version` prints it as `assets sha256:<64 hex>`, the `startup` line has it as `assets_sha256`, and `GET /api/v1/config` returns it as `assets`. It is defined in [`src/assets.rs`](../src/assets.rs): for every file under `web/`, one line made of the SHA-256 of the file in hex, two spaces, the path of the file below `web/`, and a line feed. The lines are sorted by path, byte by byte, and the hash is the SHA-256 of those lines. These are the lines that `shasum` prints, so in a checkout this prints the manifest hash of that checkout:

```sh
cd web && find . -type f | sed 's|^\./||' | LC_ALL=C sort | xargs shasum -a 256 | shasum -a 256
```

(`sha256sum` prints the same lines where there is no `shasum`.) A binary built from the checkout reports the same value. The checkout must be clean: a stray file under `web/` changes the result.

The hash that an instance reports comes from the instance. To compare what it really serves, fetch every file and compare the bytes. Run this in a checkout of the commit that the instance is meant to run, with its origin in the first line:

```sh
origin=https://secrets.example.com
cd web
for file in $(find . -type f | sed 's|^\./||' | LC_ALL=C sort); do
	case $file in
	index.html) page=/ ;;
	s.html) page=/s ;;
	generate.html) page=/generate ;;
	about.html) page=/about ;;
	404.html) page=/a-page-that-does-not-exist ;;
	*) page=/$file ;;
	esac
	if curl -sS "$origin$page" | cmp -s - "$file"; then echo "same       $file"; else echo "DIFFERENT  $file"; fi
done
```

Every line must say `same`. The pages are served byte for byte, so one differing byte is a finding: another version, a proxy that rewrites or compresses, or tampering. This recipe was run against a binary built from a checkout, where all 16 files were the same, and against a binary whose `about.html` had been changed by one space, where it printed `DIFFERENT  about.html` and that binary reported another manifest hash.

**What the check is worth.** It shows what the instance sent to you, at that moment. It cannot show what another visitor receives or what the instance sends later, and an instance that means to deceive can serve the checker the genuine files. It finds a wrong build, a proxy that alters files, and tampering that is served to everyone. [ROADMAP.md](ROADMAP.md#what-you-can-check-today) says the same in more words, and [item 1](ROADMAP.md#item-1-verifiable-client-code) there is the work that would let a browser check the code it is given.

## 14. Shutdown

`SIGTERM` and `SIGINT` do the same thing, in this order:

1. `/readyz` begins to fail and `shutdown_started` is logged.
2. Every listener is closed. New connections are refused by the system from this moment.
3. Connections that have sent nothing are closed. A request that has begun, if only with the first bytes of its head, is finished and answered. Requests in progress get 20 seconds. One that is not done by then is cut when the process ends, and logged as `cancelled`.
4. No store operation is begun any more: a request that is still running and comes to need one is answered `503 unavailable`. One that was begun and that the store's server has not been sent yet, because it still waited for its turn, is not sent: it ends at once as one that was not carried out, with a `store_error` line of the kind `timeout`. The one that the server was already sent gets up to 5 more seconds for its answer, so that it can write its line. If the answer does not come in that time, that operation is cut and writes `store_unanswered` with the kind `timeout`: it may have been carried out.
5. The rest of the process gets up to 3 seconds.
6. `shutdown_complete` is logged, with `items_dropped` for the memory store, and the process ends with exit code 0.

An idle instance ends at once. The longest shutdown takes 28 seconds, and both reference deployments allow 30 before they kill the process (`TimeoutStopSec=30`, `stop_grace_period: 30s`). Measured with one upload stalled: 20.0 seconds. A second signal during the shutdown does not hurry it.

The same sequence runs when the process stops because one of its tasks ended, and then the exit code is 1.
