#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
//! The binary, as an operator meets it: its command line, its exit codes,
//! and what it writes to its two output streams.
//!
//! Every test runs the built binary in an environment that holds nothing
//! but what the test puts there. Where the service has to listen, it is told
//! to take a loopback port that the system picks, and the test reads the
//! address from the first line of the log.

use std::{
    fs,
    io::{BufRead as _, BufReader, Read, Write as _},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    os::unix::fs::PermissionsExt as _,
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use secrets_transfer::{
    VERSION, assets,
    config::{Config, MEMORY_ITEM_OVERHEAD},
    telemetry::LOG_KEYS,
};
use serde_json::Value;

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

const BINARY: &str = env!("CARGO_BIN_EXE_secrets-transfer");

/// No step below takes a second. This only keeps a broken one from hanging
/// the test run.
const PATIENCE: Duration = Duration::from_secs(60);

/// A value that is put where a value does not belong, and must then be in
/// nothing that the binary writes.
const CANARY: &str = "Zq7Lk2Vw9Xb4Tn6Rm1Jc8Hd3Fs5Gp0Ya";

/// The binary with `arguments`, in an environment of `environment` and
/// nothing else.
fn command(arguments: &[&str], environment: &[(&str, &str)]) -> Command {
    let mut command = Command::new(BINARY);
    command.args(arguments);
    isolated(command, environment)
}

/// The same binary, started by a shell that first lowers the number of file
/// descriptors that the process may have open.
fn command_with_descriptors(limit: u32, environment: &[(&str, &str)]) -> Command {
    let mut command = Command::new("/bin/sh");
    // `exec` puts the binary in the place of the shell, so that the process
    // which the test signals and waits for is the service itself.
    let script = format!("ulimit -n {limit} && exec \"$0\"");
    command.args(["-c", &script, BINARY]);
    isolated(command, environment)
}

fn isolated(mut command: Command, environment: &[(&str, &str)]) -> Command {
    command
        .env_clear()
        .envs(environment.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// Reads a stream to its end on a thread of its own, so that a process which
/// writes more than a pipe holds is never kept waiting.
fn collect(mut stream: impl Read + Send + 'static) -> thread::JoinHandle<String> {
    thread::spawn(move || {
        let mut text = String::new();
        stream.read_to_string(&mut text).unwrap();
        text
    })
}

/// Waits for the process to end. One that does not is ended here: a service
/// that should have refused to start would otherwise run for ever.
fn wait(child: &mut Child) -> ExitStatus {
    let deadline = Instant::now() + PATIENCE;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() > deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("the process did not end");
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// A run of the binary that has ended.
struct Ended {
    /// `None` if a signal ended it.
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Ended {
    fn stdout_lines(&self) -> Vec<&str> {
        self.stdout.lines().collect()
    }

    fn stderr_lines(&self) -> Vec<&str> {
        self.stderr.lines().collect()
    }

    /// Stdout as the log stream it is in service mode: every line is one
    /// JSON object, and has no field that the log may not have.
    fn log(&self) -> Vec<Value> {
        self.stdout.lines().map(log_line).collect()
    }
}

fn log_line(line: &str) -> Value {
    let parsed: Value = serde_json::from_str(line).expect("every stdout line is JSON");
    for key in parsed.as_object().expect("a JSON object").keys() {
        assert!(LOG_KEYS.contains(&key.as_str()), "unexpected field {key}");
    }
    parsed
}

fn events(log: &[Value]) -> Vec<&str> {
    log.iter()
        .map(|line| line["event"].as_str().unwrap())
        .collect()
}

/// Runs the binary to its end.
fn run(arguments: &[&str], environment: &[(&str, &str)]) -> Ended {
    let mut child = command(arguments, environment).spawn().unwrap();
    let stdout = collect(child.stdout.take().unwrap());
    let stderr = collect(child.stderr.take().unwrap());
    let status = wait(&mut child);
    Ended {
        code: status.code(),
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    }
}

/// A config file of a test, removed again when the test is over.
struct ConfigFile(PathBuf);

impl ConfigFile {
    /// `name` has to differ from test to test: they run at the same time.
    fn write(name: &str, mode: u32, text: &str) -> Self {
        let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        let path = directory.join(format!("cli-{}-{name}.env", std::process::id()));
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        Self(path)
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for ConfigFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// A running service.
struct Service {
    child: Child,
    /// Where it listens, as its first log line says.
    address: SocketAddr,
    /// The lines of stdout as they are written.
    lines: mpsc::Receiver<String>,
    /// The lines that were read so far.
    log: Vec<Value>,
    stderr: Option<thread::JoinHandle<String>>,
}

impl Service {
    /// Starts the service on a loopback port that the system picks, and
    /// returns once it listens there.
    fn start(arguments: &[&str], environment: &[(&str, &str)]) -> Self {
        let mut environment = environment.to_vec();
        environment.push(("ST_LISTEN", "127.0.0.1:0"));
        Self::started(command(arguments, &environment))
    }

    /// The same, in a process that may have `limit` file descriptors open.
    fn start_with_descriptors(limit: u32) -> Self {
        let environment = [("ST_LISTEN", "127.0.0.1:0")];
        Self::started(command_with_descriptors(limit, &environment))
    }

    fn started(mut command: Command) -> Self {
        let mut child = command.spawn().unwrap();
        let (sender, lines) = mpsc::channel();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        thread::spawn(move || {
            for line in stdout.lines() {
                if sender.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        let stderr = collect(child.stderr.take().unwrap());
        let mut service = Self {
            child,
            // Not known yet: the first line of the log says it.
            address: SocketAddr::from(([127, 0, 0, 1], 0)),
            lines,
            log: Vec::new(),
            stderr: Some(stderr),
        };
        // The service binds its port before it writes its first line, and
        // that line names the port that was bound, not the 0 of the setting.
        let startup = service.wait_for("startup");
        assert_eq!(service.log.len(), 1, "a line before the startup line");
        service.address = startup["listen"].as_str().unwrap().parse().unwrap();
        assert!(service.address.ip().is_loopback());
        assert_ne!(service.address.port(), 0);
        service
    }

    /// Reads the log up to the next line of `event` and returns that line.
    fn wait_for(&mut self, event: &str) -> Value {
        loop {
            let line = match self.lines.recv_timeout(PATIENCE) {
                Ok(line) => log_line(&line),
                Err(mpsc::RecvTimeoutError::Timeout) => panic!("no {event} line was logged"),
                // Stdout is closed: the service has ended instead.
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let (code, _, stderr) = self.ended();
                    panic!("the service ended before it logged {event}: {code:?} {stderr}");
                }
            };
            self.log.push(line.clone());
            if line["event"] == event {
                return line;
            }
        }
    }

    /// Sends `signal` with the `kill` command, as an operator or systemd would.
    fn signal(&self, signal: &str) {
        let sent = Command::new("kill")
            .arg(format!("-{signal}"))
            .arg(self.child.id().to_string())
            .status()
            .unwrap();
        assert!(sent.success());
    }

    fn is_running(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    /// Waits for the service to end. Returns its exit code, every line that
    /// it logged from its start, and what it wrote to stderr.
    fn ended(&mut self) -> (Option<i32>, Vec<Value>, String) {
        let status = wait(&mut self.child);
        // The channel closes when stdout does.
        let rest: Vec<Value> = self.lines.iter().map(|line| log_line(&line)).collect();
        self.log.extend(rest);
        let stderr = self.stderr.take().unwrap().join().unwrap();
        (status.code(), self.log.clone(), stderr)
    }

    fn get(&self, path: &str) -> Reply {
        let request = format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n");
        exchange(self.address, request.as_bytes())
    }

    fn post(&self, path: &str, content_type: &str, body: &[u8]) -> Reply {
        let mut request = format!(
            "POST {path} HTTP/1.1\r\nHost: test\r\nContent-Type: {content_type}\r\n\
             Content-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(body);
        exchange(self.address, &request)
    }
}

impl Drop for Service {
    /// A test that fails half-way must not leave its service running.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What came back on one connection, up to its end.
struct Reply {
    status: u16,
    /// The header lines, in lower case.
    head: String,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.head
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

fn connect(address: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(address).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    stream.set_write_timeout(Some(PATIENCE)).unwrap();
    stream
}

/// Reads until the server closes the connection, which it does after every
/// response.
fn read_reply(stream: &mut TcpStream) -> Reply {
    let mut received = Vec::new();
    stream.read_to_end(&mut received).unwrap();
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
    Reply {
        status,
        head,
        body: received[end + 4..].to_vec(),
    }
}

/// Sends `request` whole on a connection of its own and returns the answer.
fn exchange(address: SocketAddr, request: &[u8]) -> Reply {
    let mut stream = connect(address);
    stream.write_all(request).unwrap();
    read_reply(&mut stream)
}

/// A blob that the server accepts: the version byte and then anything.
fn blob(len: usize) -> Vec<u8> {
    let mut bytes: Vec<u8> = (0..len)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect();
    bytes[0] = 0x01;
    bytes
}

fn manifest_hex() -> String {
    assets::manifest_sha256()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

// ---------------------------------------------------------------------------
// --version, --help and what is neither
// ---------------------------------------------------------------------------

#[test]
fn version_prints_the_version_and_the_hash_of_the_embedded_pages() {
    let hash = manifest_hex();
    assert_eq!(hash.len(), 64);
    for flag in ["--version", "-V"] {
        let ended = run(&[flag], &[]);
        assert_eq!(ended.code, Some(0));
        assert_eq!(
            ended.stdout,
            format!("secrets-transfer {VERSION}\nassets sha256:{hash}\n")
        );
        assert_eq!(ended.stderr, "");
    }
}

#[test]
fn help_prints_the_usage_and_says_where_the_settings_are_listed() {
    for flag in ["--help", "-h"] {
        let ended = run(&[flag], &[]);
        assert_eq!(ended.code, Some(0));
        assert_eq!(ended.stderr, "");
        for expected in [
            "secrets-transfer [--config FILE]",
            "secrets-transfer check [--config FILE]",
            "--help",
            "--version",
            "deploy/systemd/config.env.example",
            "\"secrets-transfer check\" prints the settings",
        ] {
            assert!(ended.stdout.contains(expected), "{expected}");
        }
    }
}

#[test]
fn anything_else_gets_the_usage_line_and_exit_code_2() {
    for arguments in [
        &["--verbose"][..],
        &["serve"],
        &["check", "now"],
        &["--config"],
        &["check", "--config"],
        &["--config", "one", "two"],
        &["--help", "--version"],
        // What is not understood is not repeated either.
        &[CANARY],
        &["--config", "file", CANARY],
    ] {
        let ended = run(arguments, &[]);
        assert_eq!(ended.code, Some(2), "{arguments:?}");
        assert_eq!(ended.stdout, "", "{arguments:?}");
        let lines = ended.stderr_lines();
        assert_eq!(lines.len(), 1, "{arguments:?}");
        assert!(lines[0].starts_with("usage: secrets-transfer [--config FILE] | "));
        assert!(!ended.stderr.contains(CANARY));
    }
}

// ---------------------------------------------------------------------------
// check
// ---------------------------------------------------------------------------

#[test]
fn check_prints_every_setting_with_its_source() {
    let text = "# The settings of a test.\n\
                ST_MAX_SECRET_BYTES=1048576\n\
                ST_DEFAULT_TTL_SECS=3600\n\
                ST_CONTACT=ops@example.com\n";
    let file = ConfigFile::write("good", 0o644, text);
    let environment = [
        ("ST_DEFAULT_TTL_SECS", "7200"),
        ("ST_LOG_CLIENT_IP", "false"),
    ];
    let ended = run(&["check", "--config", file.path()], &environment);
    assert_eq!(ended.stderr, "");
    assert_eq!(ended.code, Some(0));

    // Every setting, in the order of the documentation, and then the two
    // lines that are worked out from them.
    let lines = ended.stdout_lines();
    assert_eq!(lines.len(), 25);
    for expected in [
        "ST_LISTEN=127.0.0.1:8080 (default)",
        "ST_TLS_CERT is unset (default)",
        "ST_MAX_SECRET_BYTES=1048576 (file)",
        // The environment wins over the file.
        "ST_DEFAULT_TTL_SECS=7200 (env)",
        "ST_LOG_CLIENT_IP=false (env)",
        "ST_CONTACT=ops@example.com (file)",
        // A default that follows another setting: four uploads of 1 MiB.
        "ST_UPLOAD_BYTES_PER_HOUR=4194304 (default)",
    ] {
        assert!(lines.contains(&expected), "{expected}\n{}", ended.stdout);
    }
    assert_eq!(lines[0], "ST_LISTEN=127.0.0.1:8080 (default)");
    assert_eq!(lines[22], "ST_CONTACT=ops@example.com (file)");
    assert_eq!(lines[23], "storage backend: memory");
    // 640 MiB: the quota of 256 MiB and a quarter of it, of the 128 MiB in
    // flight the upload half twice and the reveal half once, and 256 KiB for
    // each of the 512 connections.
    assert_eq!(lines[24], "memory ceiling: 671088640 bytes");

    // It is what the service would start with: the same loader, given the
    // same file and the same environment, renders the same.
    let config = Config::load(Some(text), environment).unwrap();
    let rendered: Vec<String> = config.redacted().iter().map(ToString::to_string).collect();
    assert_eq!(lines[..23], rendered);

    // Without a file and without a setting, the defaults.
    let ended = run(&["check"], &[]);
    assert_eq!(ended.code, Some(0));
    assert_eq!(ended.stdout_lines().len(), 25);
    assert!(
        ended
            .stdout
            .contains("ST_MAX_SECRET_BYTES=10485760 (default)\n")
    );
}

#[test]
fn check_names_every_mistake_and_never_prints_a_value() {
    let text = format!(
        "ST_LISTEN={CANARY}\n\
         ST_MAX_READS=0x{CANARY}\n\
         {CANARY}\n\
         ST_TYPO={CANARY}\n"
    );
    let file = ConfigFile::write("bad", 0o600, &text);
    let ended = run(
        &["check", "--config", file.path()],
        &[("ST_REVEALS_PER_MIN", CANARY)],
    );
    assert_eq!(ended.code, Some(2));
    assert_eq!(ended.stdout, "");
    assert_eq!(
        ended.stderr_lines(),
        [
            "line 1: ST_LISTEN: must be an IP address and port, for example 127.0.0.1:8080",
            "line 2: ST_MAX_READS: must be a whole number",
            "line 3: expected ST_NAME=value",
            "line 4: ST_TYPO: unknown setting",
            "environment: ST_REVEALS_PER_MIN: must be a whole number",
        ]
    );
    assert!(!ended.stderr.contains(CANARY));

    // A file that is not there is a mistake like any other.
    let missing = format!("{}.missing", file.path());
    let ended = run(&["check", "--config", &missing], &[]);
    assert_eq!(ended.code, Some(2));
    assert_eq!(ended.stdout, "");
    assert_eq!(ended.stderr, "the config file does not exist\n");
}

/// The one setting that holds a credential is the Redis URL.
///
/// TEMPORARY: until the Redis backend is built (phase 5) the URL is refused
/// whatever it says, so `check` gets no chance to print it. From then on
/// the first two cases have to show the URL without its password instead.
#[test]
fn check_never_prints_a_credential() {
    let url = format!("redis://app:{CANARY}@valkey.internal:6379");
    let text = format!("ST_REDIS_URL={url}\n");

    let private = ConfigFile::write("credentials", 0o600, &text);
    let from_file = run(&["check", "--config", private.path()], &[]);
    let from_environment = run(&["check"], &[("ST_REDIS_URL", &url)]);
    // A file that every local user can read must not hold a password.
    let public = ConfigFile::write("credentials-public", 0o644, &text);
    let from_public_file = run(&["check", "--config", public.path()], &[]);

    for ended in [&from_file, &from_environment, &from_public_file] {
        assert_eq!(ended.code, Some(2));
        assert_eq!(ended.stdout, "");
        let lines = ended.stderr_lines();
        assert_eq!(lines.len(), 1, "{}", ended.stderr);
        assert!(lines[0].starts_with("ST_REDIS_URL: "), "{}", ended.stderr);
        assert!(!ended.stderr.contains(CANARY));
        assert!(!ended.stderr.contains("app:"));
    }
    assert!(from_public_file.stderr.contains("make the file mode 600"));
}

// ---------------------------------------------------------------------------
// The service refuses to start
// ---------------------------------------------------------------------------

/// TEMPORARY: goes with `Config::refuse_unbuilt`.
///
/// A setting whose feature is not built yet stops `check` and the service
/// alike. Neither goes on without what the operator asked for.
#[test]
fn settings_whose_feature_is_not_built_yet_are_refused() {
    let features: [&[(&str, &str)]; 5] = [
        &[
            ("ST_TLS_CERT", "/etc/secrets-transfer/tls/fullchain.pem"),
            ("ST_TLS_KEY", "/etc/secrets-transfer/tls/privkey.pem"),
        ],
        &[
            ("ST_HTTP_REDIRECT_LISTEN", "127.0.0.1:0"),
            ("ST_PUBLIC_ORIGIN", "https://secrets.example.com"),
        ],
        &[("ST_METRICS_LISTEN", "127.0.0.1:0")],
        &[("ST_REDIS_URL", "redis://valkey.internal:6379")],
        &[
            ("ST_REDIS_URL", "rediss://valkey.internal:6380"),
            ("ST_REDIS_CA_FILE", "/etc/secrets-transfer/valkey-ca.pem"),
        ],
    ];
    let mut refused = Vec::new();
    for settings in features {
        // Were the service to start after all, it would take a port that the
        // system picks, and be ended by this test when its patience is over.
        let mut environment = settings.to_vec();
        environment.push(("ST_LISTEN", "127.0.0.1:0"));

        let checked = run(&["check"], &environment);
        assert_eq!(checked.code, Some(2), "{settings:?}");
        assert_eq!(checked.stdout, "");
        let complaints = checked.stderr_lines();

        let served = run(&[], &environment);
        assert_eq!(served.code, Some(2), "{settings:?}");
        assert_eq!(served.stderr, "");
        let log = served.log();

        // One complaint and one log line for each setting of the feature,
        // and both give the same reason.
        assert_eq!(complaints.len(), settings.len(), "{}", checked.stderr);
        assert_eq!(log.len(), settings.len(), "{}", served.stdout);
        for (((key, _), complaint), line) in settings.iter().zip(complaints).zip(&log) {
            let reason = complaint
                .strip_prefix(&format!("{key}: "))
                .unwrap_or_else(|| panic!("{complaint} does not name {key}"));
            assert!(reason.contains("does not have yet"), "{reason}");
            assert_eq!(line["event"], "config_error");
            assert_eq!(line["level"], "ERROR");
            assert_eq!(line["key"], *key);
            assert_eq!(line["reason"], reason);
            refused.push(*key);
        }
    }
    refused.sort_unstable();
    refused.dedup();
    assert_eq!(
        refused,
        [
            "ST_HTTP_REDIRECT_LISTEN",
            "ST_METRICS_LISTEN",
            "ST_PUBLIC_ORIGIN",
            "ST_REDIS_CA_FILE",
            "ST_REDIS_URL",
            "ST_TLS_CERT",
            "ST_TLS_KEY",
        ]
    );
}

#[test]
fn a_configuration_error_stops_the_service_with_exit_code_2() {
    let text = format!("ST_DEFAULT_READS=3\nST_CONTACT={CANARY}\nST_MAX_SECRET_BYTES={CANARY}\n");
    let file = ConfigFile::write("refused", 0o600, &text);
    let ended = run(
        &["--config", file.path()],
        &[
            ("ST_LISTEN", CANARY),
            ("ST_MAX_READS", "2"),
            ("ST_NO_SUCH_SETTING", CANARY),
        ],
    );
    assert_eq!(ended.code, Some(2));
    // In service mode stdout is the log, and the log is where the errors go.
    assert_eq!(ended.stderr, "");
    let log = ended.log();
    assert_eq!(events(&log), ["config_error"; 4]);
    let told: Vec<(Option<&str>, Option<u64>, &str)> = log
        .iter()
        .map(|line| {
            (
                line["key"].as_str(),
                line["line"].as_u64(),
                line["reason"].as_str().unwrap(),
            )
        })
        .collect();
    // The file first, then the environment, then how the settings fit
    // together: the order in which `check` prints them.
    assert_eq!(
        told,
        [
            (
                Some("ST_MAX_SECRET_BYTES"),
                Some(3),
                "must be a whole number"
            ),
            // A name that is no setting's is not copied into the log.
            (None, None, "unknown setting"),
            (
                Some("ST_LISTEN"),
                None,
                "must be an IP address and port, for example 127.0.0.1:8080"
            ),
            (
                Some("ST_DEFAULT_READS"),
                None,
                "must not exceed ST_MAX_READS"
            ),
        ]
    );
    assert!(!ended.stdout.contains(CANARY));
    assert!(!ended.stdout.contains("ST_NO_SUCH_SETTING"));

    // A config file that is not there: one line, which names no setting.
    let missing = format!("{}.missing", file.path());
    let ended = run(&["--config", &missing], &[]);
    assert_eq!(ended.code, Some(2));
    assert_eq!(ended.stderr, "");
    let log = ended.log();
    assert_eq!(events(&log), ["config_error"]);
    assert_eq!(log[0]["reason"], "the config file does not exist");
    assert_eq!(log[0].get("key"), None);
}

#[test]
fn an_address_that_cannot_be_bound_is_a_failure_at_run_time() {
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = taken.local_addr().unwrap().to_string();
    let ended = run(&[], &[("ST_LISTEN", &listen)]);
    assert_eq!(ended.code, Some(1));
    assert_eq!(
        ended.stderr,
        "cannot start: the address of ST_LISTEN is already in use\n"
    );
    // It never served, so it says neither that it started nor that it stopped.
    assert_eq!(ended.stdout, "");

    // The same for an address that no interface of this host has: this one
    // is reserved for documentation (RFC 5737).
    let ended = run(
        &[],
        &[("ST_LISTEN", "192.0.2.1:0"), ("ST_TRUSTED_PROXIES", "none")],
    );
    assert_eq!(ended.code, Some(1));
    assert_eq!(
        ended.stderr,
        "cannot start: the address of ST_LISTEN is not an address of this host\n"
    );
    assert_eq!(ended.stdout, "");
}

// ---------------------------------------------------------------------------
// The service runs
// ---------------------------------------------------------------------------

/// From start to exit: the service answers, stores and hands out a secret,
/// and on SIGTERM fails its readiness check at once, finishes the request
/// that is in progress, and then ends with exit code 0.
#[test]
fn the_service_serves_and_then_drains_on_sigterm() {
    let file = ConfigFile::write("service", 0o600, "ST_MAX_SECRET_BYTES=65536\n");
    let mut service = Service::start(
        &["--config", file.path()],
        &[("ST_CONTACT", "ops@example.com")],
    );

    // The first line says what is running: the settings from the file and
    // from the environment, and the pages that `--version` names.
    let startup = service.log[0].clone();
    assert_eq!(startup["event"], "startup");
    assert_eq!(startup["version"], VERSION);
    assert_eq!(startup["assets_sha256"], manifest_hex());
    assert_eq!(startup["max_secret_bytes"], 65_536);
    assert_eq!(startup["store"], "memory");
    assert_eq!(startup["tls"], false);

    let health = service.get("/healthz");
    assert_eq!((health.status, &health.body[..]), (200, &b"ok\n"[..]));
    assert_eq!(service.get("/readyz").status, 200);
    let page = service.get("/");
    assert_eq!(page.status, 200);
    let on_disk = fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/web/index.html")).unwrap();
    assert!(page.body == on_disk);
    let settings = service.get("/api/v1/config").json();
    assert_eq!(settings["max_bytes"], 65_536);
    assert_eq!(settings["contact"], "ops@example.com");

    // One secret, from its upload to its only read.
    let secret = blob(1053);
    let created = service.post(
        "/api/v1/secrets?ttl=300",
        "application/octet-stream",
        &secret,
    );
    assert_eq!(created.status, 201);
    let id = created.json()["id"].as_str().unwrap().to_owned();
    assert_eq!(created.json()["expires_in"], 300);
    let id_body = format!(r#"{{"id":"{id}"}}"#);
    let revealed = service.post(
        "/api/v1/secrets/reveal",
        "application/json",
        id_body.as_bytes(),
    );
    assert_eq!(revealed.status, 200);
    assert!(revealed.body == secret);
    assert_eq!(revealed.header("x-reads-remaining"), Some("0"));
    let again = service.post(
        "/api/v1/secrets/reveal",
        "application/json",
        id_body.as_bytes(),
    );
    assert_eq!(again.status, 404);

    // Two connections for what follows. The first sends the first line of
    // its request and keeps the rest for after the signal, when no new
    // connection is taken any more. (A connection that had sent nothing by
    // then would be closed: it has no request to wait for.) The second is an
    // upload that waits to be asked for its body, and the server asks once
    // the handler reads. So from here on a request is in progress, and the
    // first connection, which was earlier in the listener's queue, has been
    // taken and read as well.
    let mut probe = connect(service.address);
    probe.write_all(b"GET /readyz HTTP/1.1\r\n").unwrap();
    let mut upload = connect(service.address);
    let head = "POST /api/v1/secrets?reads=3 HTTP/1.1\r\nHost: test\r\n\
                Content-Type: application/octet-stream\r\nContent-Length: 2048\r\n\
                Expect: 100-continue\r\n\r\n";
    upload.write_all(head.as_bytes()).unwrap();
    let mut interim = [0_u8; 25];
    upload.read_exact(&mut interim).unwrap();
    assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");

    service.signal("TERM");
    service.wait_for("shutdown_started");

    // Readiness fails from the moment that line is written, while the
    // process is alive and still serves the requests that had begun.
    probe.write_all(b"Host: test\r\n\r\n").unwrap();
    let ready = read_reply(&mut probe);
    assert_eq!(ready.status, 503);
    assert_eq!(ready.body, br#"{"error":"unavailable"}"#);
    assert_eq!(ready.header("retry-after"), Some("5"));
    assert!(service.is_running());

    // The upload in progress is finished and answered.
    upload.write_all(&blob(2048)).unwrap();
    let answer = read_reply(&mut upload);
    assert_eq!(answer.status, 201);
    let late_id = answer.json()["id"].as_str().unwrap().to_owned();

    let (code, log, stderr) = service.ended();
    assert_eq!(code, Some(0));
    assert_eq!(stderr, "");

    // What was logged. Pages and health checks that were served are counted
    // and not written. A request's own line and the line of what it did to a
    // secret come from two tasks, so the order of those two is left open.
    let mut logged = events(&log);
    assert_eq!(logged.first(), Some(&"startup"));
    assert_eq!(logged.last(), Some(&"shutdown_complete"));
    logged.sort_unstable();
    assert_eq!(
        logged,
        [
            "request",
            "request",
            "request",
            "request",
            "request",
            "request",
            "reveal_miss",
            "secret_created",
            "secret_created",
            "secret_revealed",
            "shutdown_complete",
            "shutdown_started",
            "startup",
        ]
    );
    let position = |found: &dyn Fn(&Value) -> bool| -> usize {
        let mut places = log.iter().enumerate().filter(|(_, line)| found(line));
        let (place, _) = places.next().expect("the line was logged");
        assert!(places.next().is_none(), "the line was logged twice");
        place
    };
    let early = position(&|line| line["event"] == "secret_created" && line["size"] == 1053);
    let read = position(&|line| line["event"] == "secret_revealed");
    assert_eq!(log[early]["ttl_secs"], 300);
    assert_eq!(log[read]["item"], log[early]["item"]);
    assert_eq!(log[read]["remaining"], 0);

    // After the signal: the readiness check that failed, and the upload
    // that was finished and stored all the same.
    let signal = position(&|line| line["event"] == "shutdown_started");
    let unready = position(&|line| line["route"] == "/readyz");
    let late = position(&|line| line["event"] == "secret_created" && line["size"] == 2048);
    let stored = position(&|line| line["route"] == "/api/v1/secrets" && line["bytes_in"] == 2048);
    assert!(signal < unready && signal < late && signal < stored);
    assert_eq!(log[unready]["status"], 503);
    assert_eq!(log[unready]["error"], "unavailable");
    assert_eq!(log[late]["reads"], 3);
    assert_eq!(log[late]["delivered"], true);
    assert_eq!(log[stored]["status"], 201);
    // The one secret that nobody had read went with the process.
    assert_eq!(log[log.len() - 1]["items_dropped"], 1);

    // No line holds an id, and the contact is not the log's business.
    let text: String = log.iter().map(Value::to_string).collect();
    assert!(!text.contains(&id) && !text.contains(&late_id));
    assert!(!text.contains("ops@example.com"));
}

#[test]
fn the_service_ends_cleanly_on_sigint_as_well() {
    let mut service = Service::start(&[], &[]);
    assert_eq!(service.get("/healthz").status, 200);
    service.signal("INT");
    let (code, log, stderr) = service.ended();
    assert_eq!(code, Some(0));
    assert_eq!(stderr, "");
    assert_eq!(
        events(&log),
        ["startup", "shutdown_started", "shutdown_complete"]
    );
    assert_eq!(log[2]["items_dropped"], 0);
}

/// The store that the service builds has the quota of the settings: here
/// room for one secret of the largest size, to the byte.
#[test]
fn the_service_stores_as_much_as_its_quota_holds() {
    let quota = (65_536 + MEMORY_ITEM_OVERHEAD).to_string();
    let mut service = Service::start(
        &[],
        &[
            ("ST_MAX_SECRET_BYTES", "65536"),
            ("ST_MEMORY_MAX_BYTES", &quota),
        ],
    );
    assert_eq!(
        service.log[0]["memory_max_bytes"],
        65_536 + MEMORY_ITEM_OVERHEAD
    );
    let create = |service: &Service, len: usize| {
        service.post(
            "/api/v1/secrets?reads=1",
            "application/octet-stream",
            &blob(len),
        )
    };

    let first = create(&service, 65_536);
    assert_eq!(first.status, 201);
    // The store is full: nothing more fits, however small it is.
    for len in [65_536, 29] {
        let refused = create(&service, len);
        assert_eq!(refused.status, 507);
        assert_eq!(refused.body, br#"{"error":"storage_full"}"#);
    }
    // Its one read takes the secret out, and the room is there again.
    let id_body = format!(r#"{{"id":"{}"}}"#, first.json()["id"].as_str().unwrap());
    let revealed = service.post(
        "/api/v1/secrets/reveal",
        "application/json",
        id_body.as_bytes(),
    );
    assert_eq!((revealed.status, revealed.body.len()), (200, 65_536));
    assert_eq!(create(&service, 65_536).status, 201);

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    let full = log.iter().filter(|line| line["event"] == "store_full");
    assert_eq!(full.count(), 2);
    assert_eq!(log[log.len() - 1]["items_dropped"], 1);
}

/// A process that is out of file descriptors cannot accept. It must not spin
/// on the connection that it cannot take, and not write a line for every
/// attempt: it waits, says so once, and serves again as soon as it can.
#[test]
fn a_service_out_of_file_descriptors_says_so_once_and_recovers() {
    // The process may have 32 descriptors open. It needs about ten for
    // itself, so it is out of them well before it has taken 32 connections.
    const DESCRIPTORS: u32 = 32;
    let mut service = Service::start_with_descriptors(DESCRIPTORS);

    for _ in 0..2 {
        let held: Vec<TcpStream> = (0..DESCRIPTORS).map(|_| connect(service.address)).collect();
        service.wait_for("accept_error");
        // The loop asks again every tenth of a second for as long as this
        // lasts, and here it lasts for a few of those attempts.
        thread::sleep(Duration::from_millis(350));
        // The clients say that they are done, and each waits until the
        // server has closed its side: first those that were taken, and then
        // those that could only be taken once there was a descriptor for
        // them. After the last one the process has every descriptor back.
        for stream in &held {
            // An error here is a connection that the server has closed.
            let _ = stream.shutdown(Shutdown::Write);
        }
        for mut stream in held {
            let mut sent = Vec::new();
            stream.read_to_end(&mut sent).unwrap();
            assert_eq!(sent, b"");
        }
        // The shortage is over, and the next connection is served.
        let health = service.get("/healthz");
        assert_eq!((health.status, &health.body[..]), (200, &b"ok\n"[..]));
    }

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    // One line for each of the two times it happened, whatever the number
    // of attempts that failed, and nothing else in between.
    assert_eq!(
        events(&log),
        [
            "startup",
            "accept_error",
            "accept_error",
            "shutdown_started",
            "shutdown_complete"
        ]
    );
    assert_eq!(log[1]["level"], "ERROR");
}
