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
//!
//! The certificates and keys of the tests that need them are made when the
//! test runs, in a directory of its own outside this checkout, which the
//! test removes again.

mod hidden;

use std::{
    fs,
    io::{self, BufRead as _, BufReader, Read, Write as _},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    os::unix::fs::{DirBuilderExt as _, PermissionsExt as _},
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc},
    thread,
    time::{Duration, Instant},
};

use hidden::{Hidden, assert_holds_none};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, ServerName},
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

/// The tests that open sixty connections and more take turns. A shell on
/// macOS lets a process have 256 files open unless it is told otherwise,
/// and this process is all of these tests at once.
static MANY_CONNECTIONS: Mutex<()> = Mutex::new(());

fn many_connections() -> MutexGuard<'static, ()> {
    // A test that failed while it had its turn is no reason for the others
    // to fail.
    MANY_CONNECTIONS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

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

    fn started(command: Command) -> Self {
        let mut service = Self::spawned(command);
        service.await_startup();
        service
    }

    /// Starts the process, and does not wait for it to listen: its address
    /// is not known until [`Service::await_startup`] has returned.
    fn spawned(mut command: Command) -> Self {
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
        Self {
            child,
            // Not known yet: the first line of the log says it.
            address: SocketAddr::from(([127, 0, 0, 1], 0)),
            lines,
            log: Vec::new(),
            stderr: Some(stderr),
        }
    }

    /// Returns once the service listens, and knows where from then on.
    fn await_startup(&mut self) {
        // The service binds its port before it writes its first line, and
        // that line names the port that was bound, not the 0 of the setting.
        let startup = self.wait_for("startup");
        assert_eq!(self.log.len(), 1, "a line before the startup line");
        self.address = startup["listen"].as_str().unwrap().parse().unwrap();
        assert!(self.address.ip().is_loopback());
        assert_ne!(self.address.port(), 0);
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
        get(self.address, path)
    }

    fn post(&self, path: &str, content_type: &str, body: &[u8]) -> Reply {
        exchange(self.address, &post_request(path, content_type, body))
    }
}

/// A POST of `body` as the clients of this service send it.
fn post_request(path: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: test\r\nContent-Type: {content_type}\r\n\
         Content-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    request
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
fn read_reply(stream: &mut impl Read) -> Reply {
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

fn get(address: SocketAddr, path: &str) -> Reply {
    let request = format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n");
    exchange(address, request.as_bytes())
}

/// The address of a listener as a log line names it.
fn address_in(line: &Value, field: &str) -> SocketAddr {
    let address: SocketAddr = line[field].as_str().unwrap().parse().unwrap();
    assert!(address.ip().is_loopback());
    assert_ne!(address.port(), 0);
    address
}

/// Waits until nothing listens at `address` any more. A connection that
/// arrived before the listener was closed is never taken either, so the
/// refusal comes within a few attempts.
fn wait_until_closed(address: SocketAddr) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        match TcpStream::connect(address) {
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => return,
            _ => assert!(Instant::now() < deadline, "{address} still listens"),
        }
        thread::sleep(Duration::from_millis(5));
    }
}

// ---------------------------------------------------------------------------
// Certificates, and a client that speaks TLS
// ---------------------------------------------------------------------------

/// A directory of one test's own, under the system's directory for
/// temporary files and so outside this checkout. It is removed with
/// everything in it when the test ends, also when the test fails.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let mut tag = [0_u8; 8];
        aws_lc_rs::rand::fill(&mut tag).unwrap();
        let tag: String = tag.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = std::env::temp_dir().join(format!("secrets-transfer-cli-{tag}"));
        // The files are keys, if only those of a test: nobody else's to
        // read. And the directory must be new.
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    /// Writes the file `name`, in place of what it held, and returns its
    /// path.
    fn write(&self, name: &str, text: &str) -> String {
        let path = self.0.join(name);
        fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_owned()
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }

    /// Puts a named pipe where the file `name` would be, and returns its
    /// path. Whoever opens a pipe waits until its other end is opened too.
    fn pipe(&self, name: &str) -> String {
        let path = self.0.join(name);
        let _ = fs::remove_file(&path);
        let made = Command::new("mkfifo").arg(&path).status().unwrap();
        assert!(made.success());
        path.to_str().unwrap().to_owned()
    }

    /// What is this directory's alone: the last part of its name. Where
    /// the files of a certificate are is the operator's business, and
    /// nothing that the binary writes unasked may say it.
    fn tag(&self) -> Hidden {
        let name = self.0.file_name().unwrap().to_str().unwrap();
        let (_, tag) = name.rsplit_once('-').unwrap();
        hidden::hidden("the directory of the certificate files", tag.as_bytes())
    }
}

/// Opens the pipe at `path` for writing. A pipe is open for writing once
/// its other end is open for reading: when this returns, the service is
/// reading the pipe, and it is given nothing to read for as long as the
/// returned end stays open and unwritten.
fn open_for_writing(path: &str) -> fs::File {
    let (opened, open) = mpsc::channel();
    let path = path.to_owned();
    thread::spawn(move || {
        let _ = opened.send(fs::OpenOptions::new().write(true).open(path));
    });
    open.recv_timeout(PATIENCE)
        .expect("the service opens the pipe to read it")
        .unwrap()
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A key and a certificate for `localhost` that is signed with that key. A
/// client that trusts this certificate accepts a server that presents it.
struct Identity {
    key: rcgen::KeyPair,
    certificate: rcgen::Certificate,
}

impl Identity {
    fn new() -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        Self { key, certificate }
    }

    fn cert_pem(&self) -> String {
        self.certificate.pem()
    }

    fn key_pem(&self) -> String {
        self.key.serialize_pem()
    }

    fn der(&self) -> &CertificateDer<'static> {
        self.certificate.der()
    }

    /// The two files of this identity in `scratch`, in place of what they
    /// held: the settings `ST_TLS_CERT` and `ST_TLS_KEY`.
    fn files(&self, scratch: &Scratch) -> (String, String) {
        let cert = scratch.write("cert.pem", &self.cert_pem());
        let key = scratch.write("key.pem", &self.key_pem());
        (cert, key)
    }

    /// Everything of this pair that no output of the binary may hold, in
    /// whatever form: the bytes of the key and of the certificate, and the
    /// text that stands for them in the two files.
    fn hidden(&self, whose: &str) -> [Hidden; 4] {
        hidden::pair(
            whose,
            &self.cert_pem(),
            self.der(),
            &self.key_pem(),
            &self.key.serialize_der(),
        )
    }
}

/// The canary of these tests as a value that is looked for in every form.
fn canary() -> Hidden {
    hidden::hidden("the canary", CANARY.as_bytes())
}

/// A TLS connection to `address` of a client that trusts `trusted` and
/// nothing else, with the handshake done. An error is a handshake that
/// failed, on either side.
fn tls_connect(
    address: SocketAddr,
    trusted: &[&Identity],
) -> io::Result<StreamOwned<ClientConnection, TcpStream>> {
    let mut roots = RootCertStore::empty();
    for identity in trusted {
        roots.add(identity.der().clone()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from("localhost").unwrap();
    let connection = ClientConnection::new(Arc::new(config), name).unwrap();
    let mut stream = StreamOwned::new(connection, connect(address));
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    Ok(stream)
}

/// Which of `trusted` the server at `address` presents to a new connection.
fn presented<'a>(address: SocketAddr, trusted: &[&'a Identity]) -> &'a Identity {
    let stream = tls_connect(address, trusted).unwrap();
    let chain = stream.conn.peer_certificates().unwrap();
    assert_eq!(chain.len(), 1);
    trusted
        .iter()
        .find(|identity| identity.der() == &chain[0])
        .expect("the server presents a certificate that the client trusts")
}

/// Sends `request` whole on a TLS connection of its own and returns the
/// answer.
fn exchange_tls(address: SocketAddr, trusted: &Identity, request: &[u8]) -> Reply {
    let mut stream = tls_connect(address, &[trusted]).unwrap();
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
    // 704 MiB: the quota of 256 MiB and a quarter of it, of the 128 MiB in
    // flight the upload half twice and the reveal half once, and 384 KiB for
    // each of the 512 connections.
    assert_eq!(lines[24], "memory ceiling: 738197504 bytes");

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
/// alike. Neither goes on without what the operator asked for. What is not
/// built yet is the Redis backend, and nothing else.
#[test]
fn settings_whose_feature_is_not_built_yet_are_refused() {
    let features: [&[(&str, &str)]; 2] = [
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
    assert_eq!(refused, ["ST_REDIS_CA_FILE", "ST_REDIS_URL"]);
}

/// The two listeners that an operator can add are part of the settings
/// that `check` accepts and shows. It only reads the settings: every
/// address here is taken, and it listens on none of them.
#[test]
fn check_shows_the_listeners_that_are_asked_for_and_listens_on_nothing() {
    let taken: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let taken: Vec<String> = taken
        .iter()
        .map(|listener| listener.local_addr().unwrap().to_string())
        .collect();
    let environment = [
        ("ST_LISTEN", taken[0].as_str()),
        ("ST_HTTP_REDIRECT_LISTEN", taken[1].as_str()),
        ("ST_PUBLIC_ORIGIN", "https://secrets.example.com"),
        ("ST_METRICS_LISTEN", taken[2].as_str()),
    ];
    let ended = run(&["check"], &environment);
    assert_eq!(ended.stderr, "");
    assert_eq!(ended.code, Some(0));
    let lines = ended.stdout_lines();
    assert_eq!(lines.len(), 25);
    for expected in [
        format!("ST_LISTEN={} (env)", taken[0]),
        "ST_TLS_CERT is unset (default)".to_owned(),
        "ST_TLS_KEY is unset (default)".to_owned(),
        format!("ST_HTTP_REDIRECT_LISTEN={} (env)", taken[1]),
        "ST_PUBLIC_ORIGIN=https://secrets.example.com (env)".to_owned(),
        format!("ST_METRICS_LISTEN={} (env)", taken[2]),
    ] {
        assert!(lines.contains(&expected.as_str()), "{expected}");
    }
    // 734 MiB. The two listeners have 64 and 16 connections of their own,
    // which are counted like the 512 of the application's: 30 MiB more than
    // without them.
    assert_eq!(lines[24], "memory ceiling: 769654784 bytes");
}

/// Two listeners cannot have one address. Settings that say so can never
/// start, and that is told as what it is, a mistake in the settings: by
/// `check`, and by the service before it listens on anything.
#[test]
fn two_listeners_with_one_address_are_a_mistake_in_the_settings() {
    let reason = "is the address of another listener: ST_LISTEN, ST_HTTP_REDIRECT_LISTEN \
                  and ST_METRICS_LISTEN each need an address of their own";
    let origin = ("ST_PUBLIC_ORIGIN", "https://secrets.example.com");
    // An address that is taken: a service that started after all could not
    // have it either.
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = taken.local_addr().unwrap().to_string();
    let here = taken.as_str();
    for (settings, setting) in [
        (
            vec![("ST_LISTEN", here), ("ST_METRICS_LISTEN", here)],
            "ST_METRICS_LISTEN",
        ),
        (
            vec![
                ("ST_LISTEN", here),
                ("ST_HTTP_REDIRECT_LISTEN", here),
                origin,
            ],
            "ST_HTTP_REDIRECT_LISTEN",
        ),
        (
            vec![
                ("ST_LISTEN", "127.0.0.1:0"),
                ("ST_HTTP_REDIRECT_LISTEN", here),
                origin,
                ("ST_METRICS_LISTEN", here),
            ],
            "ST_METRICS_LISTEN",
        ),
    ] {
        let checked = run(&["check"], &settings);
        assert_eq!(checked.code, Some(2), "{setting}");
        assert_eq!(checked.stdout, "");
        assert_eq!(checked.stderr, format!("{setting}: {reason}\n"));

        // The service says the same, before it listens on anything.
        let served = run(&[], &settings);
        assert_eq!(served.code, Some(2), "{setting}");
        assert_eq!(served.stderr, "");
        let log = served.log();
        assert_eq!(events(&log), ["config_error"]);
        assert_eq!(log[0]["key"], setting);
        assert_eq!(log[0]["reason"], reason);
    }
}

/// A certificate and key that the settings name and that do not load are a
/// mistake in the settings: `check` says so, the service does not start, and
/// both name the setting whose file is at fault. Neither says anything of
/// what the files hold, nor where they are.
#[test]
fn a_certificate_or_key_that_does_not_load_stops_check_and_the_service() {
    let scratch = Scratch::new();
    let (ours, theirs) = (Identity::new(), Identity::new());
    let (cert, key) = ours.files(&scratch);
    let missing = format!("{}/no-such-file.pem", scratch.path());
    let their_key = scratch.write("their-key.pem", &theirs.key_pem());
    let no_pem = scratch.write("no-pem.pem", &format!("{CANARY} and nothing else\n"));
    let damaged = scratch.write("damaged.pem", &format!("-----BEGIN {CANARY}-----\nAAAA\n"));
    let unreadable = "the file cannot be read: it is missing, it is not a regular file \
                      (a directory, a pipe or a device), or this user may not read it";
    let cases = [
        (missing.as_str(), key.as_str(), "ST_TLS_CERT", unreadable),
        (cert.as_str(), missing.as_str(), "ST_TLS_KEY", unreadable),
        (
            cert.as_str(),
            their_key.as_str(),
            "ST_TLS_KEY",
            "the key is not the key of the first certificate of ST_TLS_CERT",
        ),
        (
            cert.as_str(),
            no_pem.as_str(),
            "ST_TLS_KEY",
            "the file holds no key that is not encrypted (PKCS#8, SEC1 or PKCS#1)",
        ),
        (
            cert.as_str(),
            damaged.as_str(),
            "ST_TLS_KEY",
            "the file is damaged: it is not valid PEM (a key that is encrypted with a passphrase is not supported)",
        ),
        (
            no_pem.as_str(),
            key.as_str(),
            "ST_TLS_CERT",
            "the file holds no certificate",
        ),
    ];
    for (cert, key, setting, reason) in cases {
        // Were the service to start after all, it would take a port that the
        // system picks, and be ended by this test when its patience is over.
        let environment = [
            ("ST_LISTEN", "127.0.0.1:0"),
            ("ST_TLS_CERT", cert),
            ("ST_TLS_KEY", key),
        ];
        let checked = run(&["check"], &environment);
        assert_eq!(checked.code, Some(2), "{setting}: {reason}");
        assert_eq!(checked.stdout, "");
        assert_eq!(checked.stderr, format!("{setting}: {reason}\n"));

        let served = run(&[], &environment);
        assert_eq!(served.code, Some(2), "{setting}: {reason}");
        assert_eq!(served.stderr, "");
        let log = served.log();
        assert_eq!(events(&log), ["config_error"]);
        assert_eq!(log[0]["level"], "ERROR");
        assert_eq!(log[0]["key"], setting);
        assert_eq!(log[0]["reason"], reason);
        assert_eq!(log[0].get("line"), None);

        // Nothing of the two pairs is in what either wrote, in whatever
        // form, nothing of the file that holds no pair, and not where the
        // files are.
        let mut kept_out = vec![canary(), scratch.tag()];
        kept_out.extend(ours.hidden("our"));
        kept_out.extend(theirs.hidden("their"));
        for output in [&checked.stderr, &served.stdout] {
            assert_holds_none(output, &kept_out);
        }
    }

    // A pair that loads passes, and `check` shows where it is. Nothing is
    // listened on for it: the address here is taken.
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = taken.local_addr().unwrap().to_string();
    let environment = [
        ("ST_LISTEN", taken.as_str()),
        ("ST_TLS_CERT", cert.as_str()),
        ("ST_TLS_KEY", key.as_str()),
    ];
    let checked = run(&["check"], &environment);
    assert_eq!(checked.stderr, "");
    assert_eq!(checked.code, Some(0));
    let lines = checked.stdout_lines();
    assert_eq!(lines.len(), 25);
    assert!(lines.contains(&format!("ST_TLS_CERT={cert} (env)").as_str()));
    assert!(lines.contains(&format!("ST_TLS_KEY={key} (env)").as_str()));
    // It names the files, and shows nothing of what is in them.
    assert_holds_none(&checked.stdout, &ours.hidden("our"));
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

/// Every listener is bound before anything is served. A service that cannot
/// have the port of its redirect listener or of its metrics listener has
/// served nobody on the others, and says which setting it is about.
#[test]
fn a_taken_address_of_another_listener_is_a_failure_at_run_time_as_well() {
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = taken.local_addr().unwrap().to_string();
    let origin = ("ST_PUBLIC_ORIGIN", "https://secrets.example.com");
    let free = "127.0.0.1:0";
    for (settings, setting) in [
        (
            [
                ("ST_HTTP_REDIRECT_LISTEN", taken.as_str()),
                origin,
                ("ST_METRICS_LISTEN", free),
            ],
            "ST_HTTP_REDIRECT_LISTEN",
        ),
        (
            [
                ("ST_HTTP_REDIRECT_LISTEN", free),
                origin,
                ("ST_METRICS_LISTEN", taken.as_str()),
            ],
            "ST_METRICS_LISTEN",
        ),
    ] {
        let mut environment = settings.to_vec();
        environment.push(("ST_LISTEN", free));
        let ended = run(&[], &environment);
        assert_eq!(ended.code, Some(1), "{setting}");
        assert_eq!(
            ended.stderr,
            format!("cannot start: the address of {setting} is already in use\n")
        );
        // It never served, so it says neither that it started nor that it
        // stopped, and it names no address.
        assert_eq!(ended.stdout, "");
        assert!(!ended.stderr.contains(&taken));
    }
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

    // The upload in progress is finished and answered: the service waits
    // for it. A service that did not wait would be on its way out by now,
    // and gone a moment later. Nothing can be waited for here but the end
    // that must not come, so the test looks again after that moment.
    thread::sleep(Duration::from_millis(200));
    assert!(service.is_running());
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

// ---------------------------------------------------------------------------
// Built-in TLS
// ---------------------------------------------------------------------------

/// With a certificate and its key in the settings the service speaks TLS
/// itself: a client that trusts the certificate is served, from a page to
/// a secret's upload and its read, and nobody else is.
#[test]
fn the_service_serves_over_tls_with_the_certificate_of_its_settings() {
    let scratch = Scratch::new();
    let identity = Identity::new();
    let (cert, key) = identity.files(&scratch);
    let mut service = Service::start(&[], &[("ST_TLS_CERT", &cert), ("ST_TLS_KEY", &key)]);
    assert_eq!(service.log[0]["tls"], true);
    assert_eq!(service.log[0]["hsts"], true);
    // The certificate is in use from the start, and the log says so in
    // its second line.
    service.wait_for("tls_loaded");
    assert_eq!(events(&service.log), ["startup", "tls_loaded"]);
    assert_eq!(service.log[1]["level"], "INFO");

    let address = service.address;
    assert_eq!(presented(address, &[&identity]).der(), identity.der());
    let health = exchange_tls(
        address,
        &identity,
        b"GET /healthz HTTP/1.1\r\nHost: test\r\n\r\n",
    );
    assert_eq!((health.status, &health.body[..]), (200, &b"ok\n"[..]));
    // A service that speaks TLS tells browsers to ask for nothing else.
    let hsts = Some("max-age=63072000");
    assert_eq!(health.header("strict-transport-security"), hsts);

    // One secret, from its upload to its only read.
    let secret = blob(70_000);
    let upload = post_request(
        "/api/v1/secrets?ttl=300",
        "application/octet-stream",
        &secret,
    );
    let created = exchange_tls(address, &identity, &upload);
    assert_eq!(created.status, 201);
    assert_eq!(created.header("strict-transport-security"), hsts);
    let id = created.json()["id"].as_str().unwrap().to_owned();
    let id_body = format!(r#"{{"id":"{id}"}}"#);
    let reveal = post_request(
        "/api/v1/secrets/reveal",
        "application/json",
        id_body.as_bytes(),
    );
    let revealed = exchange_tls(address, &identity, &reveal);
    assert_eq!(revealed.status, 200);
    assert!(revealed.body == secret);
    assert_eq!(revealed.header("x-reads-remaining"), Some("0"));
    assert_eq!(revealed.header("strict-transport-security"), hsts);
    assert_eq!(exchange_tls(address, &identity, &reveal).status, 404);

    // A client that trusts another certificate gives the handshake up, and
    // one that speaks no TLS gets no answer in HTTP.
    let stranger = Identity::new();
    assert!(tls_connect(address, &[&stranger]).is_err());
    let mut plain = connect(address);
    plain
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: test\r\n\r\n")
        .unwrap();
    let mut answer = Vec::new();
    // An error is a connection that the server has reset.
    let _ = plain.read_to_end(&mut answer);
    assert!(!answer.starts_with(b"HTTP/"), "{answer:?}");
    // The service is none the worse for either.
    let health = exchange_tls(
        address,
        &identity,
        b"GET /healthz HTTP/1.1\r\nHost: test\r\n\r\n",
    );
    assert_eq!(health.status, 200);

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    let mut logged = events(&log);
    assert_eq!(logged.last(), Some(&"shutdown_complete"));
    logged.sort_unstable();
    assert_eq!(
        logged,
        [
            "request",
            "request",
            "request",
            "reveal_miss",
            "secret_created",
            "secret_revealed",
            "shutdown_complete",
            "shutdown_started",
            "startup",
            "tls_loaded",
        ]
    );
    // Nothing of the two files is in the log, and not where they are.
    let text: String = log.iter().map(Value::to_string).collect();
    let mut kept_out = vec![scratch.tag()];
    kept_out.extend(identity.hidden("the"));
    assert_holds_none(&text, &kept_out);
}

/// SIGHUP is what `systemctl reload` sends. A service without a certificate
/// has nothing to reload, and must not be ended by it either.
#[test]
fn sighup_without_tls_changes_nothing() {
    let mut service = Service::start(&[], &[]);
    for _ in 0..3 {
        service.signal("HUP");
        assert_eq!(service.get("/healthz").status, 200);
        assert!(service.is_running());
    }
    // It ends when it is asked to, and in the way it always does. A process
    // that a signal had ended would have no exit code.
    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    assert_eq!(
        events(&log),
        ["startup", "shutdown_started", "shutdown_complete"]
    );
}

/// A certificate is renewed by replacing the two files and sending SIGHUP.
/// New connections are then served with the new certificate. Files that do
/// not load leave the certificate in use that was loaded last, and the log
/// says what is wrong with them, in a fixed word and nothing else.
#[test]
fn sighup_loads_a_renewed_certificate_and_keeps_the_old_one_if_the_files_are_bad() {
    let scratch = Scratch::new();
    let (first, second, third) = (Identity::new(), Identity::new(), Identity::new());
    let all = [&first, &second, &third];
    let (cert, key) = first.files(&scratch);
    let mut service = Service::start(
        &[],
        &[
            ("ST_TLS_CERT", &cert),
            ("ST_TLS_KEY", &key),
            ("ST_METRICS_LISTEN", "127.0.0.1:0"),
        ],
    );
    let address = service.address;
    let metrics = address_in(&service.log[0], "metrics_listen");
    service.wait_for("tls_loaded");
    assert_eq!(presented(address, &all).der(), first.der());

    // Renewed: both files are replaced, and then the service is told. Every
    // step below waits for the line that its SIGHUP leads to before it
    // touches the files again, so no load ever reads a file half-written.
    second.files(&scratch);
    service.signal("HUP");
    service.wait_for("tls_loaded");
    assert_eq!(presented(address, &all).der(), second.der());
    // Only the new certificate is served now.
    assert!(tls_connect(address, &[&first]).is_err());

    // A key file that holds no key. The certificate that was loaded last
    // stays in use, and is served as before.
    let no_key = format!("{CANARY} and nothing else\n");
    scratch.write("key.pem", &no_key);
    service.signal("HUP");
    let failed = service.wait_for("tls_reload_failed");
    assert_eq!(failed["reason"], "no_key");
    assert_eq!(failed["level"], "ERROR");
    assert_eq!(presented(address, &all).der(), second.der());
    let health = exchange_tls(
        address,
        &second,
        b"GET /healthz HTTP/1.1\r\nHost: test\r\n\r\n",
    );
    assert_eq!(health.status, 200);

    // A renewal that is caught half-way: the new certificate is there, and
    // the key is still the one that holds none. Then a key that is not this
    // certificate's.
    scratch.write("cert.pem", &third.cert_pem());
    service.signal("HUP");
    assert_eq!(service.wait_for("tls_reload_failed")["reason"], "no_key");
    scratch.write("key.pem", &second.key_pem());
    service.signal("HUP");
    let failed = service.wait_for("tls_reload_failed");
    assert_eq!(failed["reason"], "key_mismatch");
    assert_eq!(presented(address, &all).der(), second.der());

    // The key has followed, and the next reload makes up for all of it.
    third.files(&scratch);
    service.signal("HUP");
    service.wait_for("tls_loaded");
    assert_eq!(presented(address, &all).der(), third.der());

    let scraped = String::from_utf8(get(metrics, "/metrics").body).unwrap();
    assert!(
        scraped.contains("\nsecrets_transfer_tls_reload_failures_total 3\n"),
        "{scraped}"
    );

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!(code, Some(0));
    assert_eq!(
        events(&log),
        [
            "startup",
            "tls_loaded",
            "tls_loaded",
            "tls_reload_failed",
            "tls_reload_failed",
            "tls_reload_failed",
            "tls_loaded",
            "shutdown_started",
            "shutdown_complete",
        ]
    );
    // What the bad file held is in neither stream, in whatever form, and
    // nothing else of the files is.
    let text: String = log.iter().map(Value::to_string).collect();
    let mut kept_out = vec![canary(), scratch.tag()];
    for (identity, whose) in [
        (&first, "the first"),
        (&second, "the second"),
        (&third, "the third"),
    ] {
        kept_out.extend(identity.hidden(whose));
    }
    assert_holds_none(&text, &kept_out);
    assert_eq!(stderr, "");
}

/// A pipe in the place of a certificate or key file is refused, and it is
/// refused without being opened. To open a pipe is to wait for whoever
/// writes to it: a service that did so would stand still at its start
/// without a word, and a reload would never end. Here nobody writes, so a
/// process that waited would be ended by this test when its patience is
/// over.
#[test]
fn a_pipe_in_place_of_a_certificate_or_key_file_is_refused_and_not_waited_for() {
    let scratch = Scratch::new();
    let identity = Identity::new();
    let (cert, key) = identity.files(&scratch);
    let pipe = scratch.pipe("pipe.pem");
    let unreadable = "the file cannot be read: it is missing, it is not a regular file \
                      (a directory, a pipe or a device), or this user may not read it";

    // When the service starts, and for `check`: a mistake in the settings.
    for (cert, key, setting) in [
        (pipe.as_str(), key.as_str(), "ST_TLS_CERT"),
        (cert.as_str(), pipe.as_str(), "ST_TLS_KEY"),
    ] {
        let environment = [
            ("ST_LISTEN", "127.0.0.1:0"),
            ("ST_TLS_CERT", cert),
            ("ST_TLS_KEY", key),
        ];
        let checked = run(&["check"], &environment);
        assert_eq!(checked.code, Some(2), "{setting}");
        assert_eq!(checked.stdout, "");
        assert_eq!(checked.stderr, format!("{setting}: {unreadable}\n"));

        let served = run(&[], &environment);
        assert_eq!(served.code, Some(2), "{setting}");
        assert_eq!(served.stderr, "");
        let log = served.log();
        assert_eq!(events(&log), ["config_error"]);
        assert_eq!(log[0]["key"], setting);
        assert_eq!(log[0]["reason"], unreadable);
    }

    // While the service runs: the certificate file becomes a pipe, and the
    // service is told to load. The reload fails at once, and says why.
    let mut service = Service::start(&[], &[("ST_TLS_CERT", &cert), ("ST_TLS_KEY", &key)]);
    service.wait_for("tls_loaded");
    let address = service.address;
    fs::remove_file(&cert).unwrap();
    scratch.pipe("cert.pem");
    service.signal("HUP");
    let failed = service.wait_for("tls_reload_failed");
    assert_eq!(failed["reason"], "cert_unreadable");
    // The service serves as before, with the certificate that it has.
    assert_eq!(presented(address, &[&identity]).der(), identity.der());
    let health = b"GET /healthz HTTP/1.1\r\nHost: test\r\n\r\n";
    assert_eq!(exchange_tls(address, &identity, health).status, 200);

    // And the reloader is still there: files in the place of the pipe are
    // loaded when it is told again.
    let renewed = Identity::new();
    fs::remove_file(&cert).unwrap();
    renewed.files(&scratch);
    service.signal("HUP");
    service.wait_for("tls_loaded");
    assert_eq!(
        presented(address, &[&identity, &renewed]).der(),
        renewed.der()
    );

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    assert_eq!(
        events(&log),
        [
            "startup",
            "tls_loaded",
            "tls_reload_failed",
            "tls_loaded",
            "shutdown_started",
            "shutdown_complete"
        ]
    );
}

/// SIGHUP is what `systemctl reload` sends, and it can come at any time:
/// also while the service is still reading its settings. It is taken over
/// before that, so it never ends the service.
///
/// The config file is a pipe here, which makes the moment one that the
/// test can wait for: the service reads its settings for as long as the
/// test has not written them.
#[test]
fn a_sighup_while_the_settings_are_being_read_does_not_end_the_service() {
    let scratch = Scratch::new();
    let file = scratch.pipe("config.env");
    let environment = [("ST_LISTEN", "127.0.0.1:0")];
    let mut service = Service::spawned(command(&["--config", &file], &environment));

    // The service reads its settings now, and is given none yet.
    let mut settings = open_for_writing(&file);
    service.signal("HUP");
    settings.write_all(b"ST_CONTACT=ops@example.com\n").unwrap();
    drop(settings);

    // It is still there to read them: it starts with the settings that it
    // was given, and serves. A process that the signal had ended would
    // write no line, and would be found to have ended here.
    service.await_startup();
    assert_eq!(service.get("/healthz").status, 200);
    let contact = service.get("/api/v1/config").json()["contact"].clone();
    assert_eq!(contact, "ops@example.com");

    // It ends when it is asked to, and in the way it always does. A process
    // that a signal had ended would have no exit code.
    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    // The one line of a request is that of the settings which were asked
    // for.
    assert_eq!(
        events(&log),
        [
            "startup",
            "request",
            "shutdown_started",
            "shutdown_complete"
        ]
    );
}

// ---------------------------------------------------------------------------
// The listeners for redirects and for metrics
// ---------------------------------------------------------------------------

/// The settings of a service with both of the listeners that can be added,
/// each on a loopback port that the system picks.
const BOTH_LISTENERS: [(&str, &str); 3] = [
    ("ST_HTTP_REDIRECT_LISTEN", "127.0.0.1:0"),
    ("ST_PUBLIC_ORIGIN", "https://secrets.example.com"),
    ("ST_METRICS_LISTEN", "127.0.0.1:0"),
];

/// One series of an exposition.
fn sample(exposition: &str, series: &str) -> u64 {
    let prefix = format!("secrets_transfer_{series} ");
    let line = exposition
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap_or_else(|| panic!("no series {series}"));
    line[prefix.len()..].parse().unwrap()
}

#[test]
fn the_listeners_for_redirects_and_for_metrics_serve_what_they_are_for() {
    let mut service = Service::start(&[], &BOTH_LISTENERS);
    // The first line says where each of the three is to be found.
    let main = service.address;
    let redirect = address_in(&service.log[0], "redirect_listen");
    let metrics = address_in(&service.log[0], "metrics_listen");
    assert!(main != redirect && main != metrics && redirect != metrics);

    // The redirect listener sends a page on to the public origin, whatever
    // host the request names, and has nothing else.
    for (target, location) in [
        ("/s", "https://secrets.example.com/s"),
        ("/", "https://secrets.example.com/"),
        (
            "/s?next=//elsewhere.example/",
            "https://secrets.example.com/s",
        ),
        (
            "http://elsewhere.example/about",
            "https://secrets.example.com/about",
        ),
    ] {
        let reply = get(redirect, target);
        assert_eq!(reply.status, 308, "{target}");
        assert_eq!(reply.header("location"), Some(location));
        assert_eq!(reply.header("cache-control"), Some("no-store"));
        assert_eq!(reply.header("content-length"), Some("0"));
        assert_eq!(reply.body, b"");
        // It is no part of the application, and has none of its headers.
        assert_eq!(reply.header("x-request-id"), None);
    }
    for request in [
        post_request("/s", "application/octet-stream", &blob(64)),
        post_request("/api/v1/secrets", "application/octet-stream", &blob(64)),
        b"GET /api/v1/config HTTP/1.1\r\nHost: test\r\n\r\n".to_vec(),
        b"GET /metrics HTTP/1.1\r\nHost: test\r\n\r\n".to_vec(),
        b"GET /s/ HTTP/1.1\r\nHost: test\r\n\r\n".to_vec(),
    ] {
        let reply = exchange(redirect, &request);
        assert_eq!(reply.status, 404);
        assert_eq!(reply.header("location"), None);
        assert_eq!(reply.body, b"");
    }

    // The metrics listener has the metrics, and nothing else.
    let reply = get(metrics, "/metrics");
    assert_eq!(reply.status, 200);
    assert_eq!(
        reply.header("content-type"),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    assert_eq!(
        reply.header("content-length"),
        Some(reply.body.len().to_string().as_str())
    );
    let exposition = String::from_utf8(reply.body).unwrap();
    assert!(exposition.contains(&format!(
        "\nsecrets_transfer_build_info{{version=\"{VERSION}\"}} 1\n"
    )));
    let head = exchange(metrics, b"HEAD /metrics HTTP/1.1\r\nHost: test\r\n\r\n");
    assert_eq!(head.status, 200);
    assert!(
        head.header("content-length")
            .is_some_and(|length| length != "0")
    );
    assert_eq!(head.body, b"");
    for path in ["/", "/s", "/healthz", "/api/v1/config"] {
        let reply = get(metrics, path);
        assert_eq!((reply.status, &reply.body[..]), (404, &b""[..]), "{path}");
    }

    // The listener of the application has no metrics, and serves its pages
    // itself.
    let reply = service.get("/metrics");
    assert_eq!(reply.status, 404);
    assert_eq!(
        reply.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert!(!String::from_utf8_lossy(&reply.body).contains("secrets_transfer_"));
    assert_eq!(service.get("/s").status, 200);

    // What the two listeners answered is no request of the application: it
    // is not counted among its requests, and the log has no line for it.
    let exposition = String::from_utf8(get(metrics, "/metrics").body).unwrap();
    let requests = |route: &str, class: &str| {
        sample(
            &exposition,
            &format!("requests_total{{route=\"{route}\",class=\"{class}\"}}"),
        )
    };
    assert_eq!(requests("static", "2xx"), 1);
    assert_eq!(requests("unmatched", "4xx"), 1);
    let every_request: u64 = exposition
        .lines()
        .filter(|line| line.starts_with("secrets_transfer_requests_total{"))
        .map(|line| line.rsplit_once(' ').unwrap().1.parse::<u64>().unwrap())
        .sum();
    assert_eq!(every_request, 2);
    // Their connections are counted like all others: this scrape is one.
    assert!(sample(&exposition, "connections_active") >= 1);

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    // The one line of a request is the page that the application does not
    // have.
    assert_eq!(
        events(&log),
        [
            "startup",
            "request",
            "shutdown_started",
            "shutdown_complete"
        ]
    );
    assert_eq!(log[1]["route"], "unmatched");
    for address in [main, redirect, metrics] {
        wait_until_closed(address);
    }
}

/// A service with a certificate of its own is what the redirect listener
/// is there for: it speaks plain HTTP, to the clients that did not ask for
/// HTTPS, and sends them on. The metrics listener speaks plain HTTP as
/// well. Neither is served with the certificate, which is the business of
/// the application's listener alone.
#[test]
fn with_a_certificate_the_listeners_for_redirects_and_for_metrics_speak_plain_http() {
    let scratch = Scratch::new();
    let identity = Identity::new();
    let (cert, key) = identity.files(&scratch);
    let mut settings = BOTH_LISTENERS.to_vec();
    settings.extend([("ST_TLS_CERT", cert.as_str()), ("ST_TLS_KEY", key.as_str())]);
    let mut service = Service::start(&[], &settings);
    service.wait_for("tls_loaded");
    assert_eq!(service.log[0]["tls"], true);
    let redirect = address_in(&service.log[0], "redirect_listen");
    let metrics = address_in(&service.log[0], "metrics_listen");

    // The application is served over TLS, and over nothing else.
    let health = b"GET /healthz HTTP/1.1\r\nHost: test\r\n\r\n";
    assert_eq!(exchange_tls(service.address, &identity, health).status, 200);
    // A page that is asked for in plain HTTP is sent on to the origin.
    for (target, location) in [
        ("/s", "https://secrets.example.com/s"),
        ("/", "https://secrets.example.com/"),
    ] {
        let reply = get(redirect, target);
        assert_eq!(reply.status, 308, "{target}");
        assert_eq!(reply.header("location"), Some(location));
        assert_eq!(reply.body, b"");
    }
    // The metrics are read in plain HTTP.
    let reply = get(metrics, "/metrics");
    assert_eq!(reply.status, 200);
    assert_eq!(
        reply.header("content-type"),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    assert!(
        reply
            .body
            .starts_with(b"# HELP secrets_transfer_build_info ")
    );
    // And a client that begins a handshake on either gets none.
    for plain in [redirect, metrics] {
        assert!(tls_connect(plain, &[&identity]).is_err());
    }

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    assert_eq!(
        events(&log),
        [
            "startup",
            "tls_loaded",
            "shutdown_started",
            "shutdown_complete"
        ]
    );
}

/// On SIGTERM every listener stops taking connections at the same moment,
/// and each waits for its requests in progress, all of them at the same
/// time: none has to wait until another is done, and the service does not
/// end before the last of them is.
#[test]
fn on_sigterm_every_listener_closes_at_once_and_finishes_its_requests() {
    // Once for each of the three listeners as the one whose request is the
    // last to be finished.
    for last in 0..3 {
        let mut service = Service::start(&[], &BOTH_LISTENERS);
        let main = service.address;
        let redirect = address_in(&service.log[0], "redirect_listen");
        let metrics = address_in(&service.log[0], "metrics_listen");

        // A request in progress on each of the three. On the listener of
        // the application it is an upload that waits to be asked for its
        // body, and the server asks once the handler reads. On the two
        // smaller listeners it is the first line of a request, whose rest
        // follows after the signal. A second request on the same listener
        // is answered before the test goes on: connections are taken in
        // the order they arrive, so the first has been taken by then, and
        // what it sent is there to be read.
        let mut upload = connect(main);
        let head = "POST /api/v1/secrets HTTP/1.1\r\nHost: test\r\n\
                    Content-Type: application/octet-stream\r\nContent-Length: 2048\r\n\
                    Expect: 100-continue\r\n\r\n";
        upload.write_all(head.as_bytes()).unwrap();
        let mut interim = [0_u8; 25];
        upload.read_exact(&mut interim).unwrap();
        assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
        let mut begun = vec![(upload, blob(2048), 201)];
        for (address, path, status) in [(redirect, "/s", 308), (metrics, "/metrics", 200)] {
            let mut connection = connect(address);
            let first_line = format!("GET {path} HTTP/1.1\r\n");
            connection.write_all(first_line.as_bytes()).unwrap();
            assert_eq!(get(address, path).status, status);
            begun.push((connection, b"Host: test\r\n\r\n".to_vec(), status));
        }

        service.signal("TERM");
        service.wait_for("shutdown_started");

        // All three are closed while all three requests are in progress.
        for address in [main, redirect, metrics] {
            wait_until_closed(address);
        }
        assert!(service.is_running());

        // Two of the requests are finished and answered. The service is
        // then still there for the third: it does not end while that is in
        // progress. Nothing can be waited for here but the end that must
        // not come, so the test looks again after a moment.
        let (mut last_connection, rest, status) = begun.remove(last);
        for (mut connection, rest, status) in begun {
            connection.write_all(&rest).unwrap();
            assert_eq!(read_reply(&mut connection).status, status);
        }
        thread::sleep(Duration::from_millis(200));
        assert!(service.is_running(), "listener {last}");
        last_connection.write_all(&rest).unwrap();
        assert_eq!(read_reply(&mut last_connection).status, status);

        let (code, log, stderr) = service.ended();
        assert_eq!((code, stderr.as_str()), (Some(0), ""));
        let logged = events(&log);
        assert_eq!(logged.first(), Some(&"startup"));
        assert_eq!(logged.last(), Some(&"shutdown_complete"));
        let started = logged.iter().filter(|event| **event == "shutdown_started");
        assert_eq!(started.count(), 1);
        for address in [main, redirect, metrics] {
            wait_until_closed(address);
        }
    }
}

/// The requests in progress have twenty seconds at shutdown, and no more.
/// One that is not done by then is cut when the process ends. It is not
/// lost without a trace: it has its line in the log, which says that it got
/// no answer, and that line comes before the one which says that the
/// process is done. The process ends as one that was asked to, with exit
/// code 0.
///
/// This test takes the twenty seconds that it is about.
#[test]
fn a_request_that_outlasts_the_wait_at_shutdown_is_cut_and_is_on_record() {
    const WAIT_AT_SHUTDOWN: Duration = Duration::from_secs(20);
    let mut service = Service::start(&[], &[]);

    // An upload that waits to be asked for its body, and the server asks
    // once the handler reads: a request in progress. Its body never comes.
    // The time that an upload has for its body is longer than the wait at
    // shutdown, so nothing but the end of the process ends it.
    let mut upload = connect(service.address);
    let head = "POST /api/v1/secrets HTTP/1.1\r\nHost: test\r\n\
                Content-Type: application/octet-stream\r\nContent-Length: 2048\r\n\
                Expect: 100-continue\r\n\r\n";
    upload.write_all(head.as_bytes()).unwrap();
    let mut interim = [0_u8; 25];
    upload.read_exact(&mut interim).unwrap();
    assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");

    let asked = Instant::now();
    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    // The request was waited for, for all of the time that it has. The
    // wait began no earlier than the signal was sent.
    assert!(asked.elapsed() >= WAIT_AT_SHUTDOWN);
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    assert_eq!(
        events(&log),
        [
            "startup",
            "shutdown_started",
            "request",
            "shutdown_complete"
        ]
    );
    assert_eq!(log[2]["route"], "/api/v1/secrets");
    assert_eq!(log[2]["error"], "cancelled");
    assert_eq!(log[2].get("status"), None);
    assert_eq!(log[2]["bytes_in"], 0);
    assert_eq!(log[3]["items_dropped"], 0);

    // The client finds its connection closed, with no answer on it. (An
    // error is a connection that was reset.)
    let mut answer = Vec::new();
    let _ = upload.read_to_end(&mut answer);
    assert_eq!(answer, b"");
}

/// Every listener has a number of connections of its own that it serves at
/// a time: what the settings say for the application's, and 64 and 16 for
/// the two smaller ones, whatever the settings say. A connection beyond
/// that is not turned away. It waits to be taken, and is taken when
/// another has gone.
#[test]
fn every_listener_serves_its_own_number_of_connections_at_a_time() {
    let _turn = many_connections();
    let mut settings = BOTH_LISTENERS.to_vec();
    settings.push(("ST_MAX_CONNECTIONS", "8"));
    let mut service = Service::start(&[], &settings);
    let redirect = address_in(&service.log[0], "redirect_listen");
    let metrics = address_in(&service.log[0], "metrics_listen");

    for (address, at_a_time, path, status) in [
        (service.address, 8, "/healthz", 200),
        (redirect, 64, "/s", 308),
        (metrics, 16, "/metrics", 200),
    ] {
        // As many connections as the listener serves at a time, each with
        // the first line of a request, so that each is kept for as long as
        // a head may take.
        let first_line = format!("GET {path} HTTP/1.1\r\n");
        let mut held: Vec<TcpStream> = (0..at_a_time)
            .map(|_| {
                let mut connection = connect(address);
                connection.write_all(first_line.as_bytes()).unwrap();
                connection
            })
            .collect();

        // One more, with a whole request. Connections are taken in the
        // order they arrive, so the listener has its full number before
        // this one, and leaves it where it is: it gets no answer, and it is
        // not closed either. Nothing can be waited for here but the answer
        // that must not come, so the test gives it a moment.
        let mut waiting = connect(address);
        let request = format!("{first_line}Host: test\r\n\r\n");
        waiting.write_all(request.as_bytes()).unwrap();
        waiting
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let unanswered = waiting.read(&mut [0_u8; 1]).unwrap_err();
        assert!(
            matches!(
                unanswered.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "{path}: {:?}",
            unanswered.kind()
        );

        // One of the others goes, and the one that waited is served.
        drop(held.pop());
        waiting.set_read_timeout(Some(PATIENCE)).unwrap();
        assert_eq!(read_reply(&mut waiting).status, status, "{path}");
        drop(held);
    }

    service.signal("TERM");
    let (code, _, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
}

// ---------------------------------------------------------------------------
// The connections of one client
// ---------------------------------------------------------------------------

/// How many connections one client may have.
const CONNECTIONS_PER_CLIENT: usize = 64;

/// The head of a request that stays in progress: an upload that is refused
/// for a lifetime which no item may have, and is then read away while its
/// body does not arrive. `forwarded` is a header line that a proxy would
/// add, or nothing.
fn held_upload(forwarded: &str) -> String {
    format!(
        "POST /api/v1/secrets?ttl=1 HTTP/1.1\r\nHost: test\r\n{forwarded}\
         Content-Type: application/octet-stream\r\nContent-Length: 1000\r\n\r\n"
    )
}

/// Scrapes the metrics until `series` has the value `expected`.
fn wait_for_sample(metrics: SocketAddr, series: &str, expected: u64) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let exposition = String::from_utf8(get(metrics, "/metrics").body).unwrap();
        let found = sample(&exposition, series);
        if found == expected {
            return;
        }
        assert!(Instant::now() < deadline, "{series} is {found}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// One client may have 64 connections open. One more is closed as soon as
/// it is accepted, with nothing sent on it, and is counted. The count is
/// exact here: this process has no other clients.
#[test]
fn one_client_has_64_connections_and_no_more() {
    let _turn = many_connections();
    let mut service = Service::start(&[], &BOTH_LISTENERS);
    let redirect = address_in(&service.log[0], "redirect_listen");
    let metrics = address_in(&service.log[0], "metrics_listen");
    let mut held: Vec<TcpStream> = (0..CONNECTIONS_PER_CLIENT)
        .map(|_| {
            let mut connection = connect(service.address);
            connection.write_all(held_upload("").as_bytes()).unwrap();
            connection
        })
        .collect();

    // Connections are taken, and counted for their client, in the order
    // they arrive. So these find the 64 before them, and each is closed
    // without a word. They send nothing themselves: a connection that is
    // closed with a request unread is reset, and this test wants to see it
    // closed in good order.
    for turned_away in 1..=3 {
        let mut refused = connect(service.address);
        let mut sent = Vec::new();
        refused.read_to_end(&mut sent).unwrap();
        assert_eq!(sent, b"");
        wait_for_sample(metrics, "connections_rejected_total", turned_away);
    }
    // The two smaller listeners have no such cap, and what a client has
    // open on the application's listener is not held against it there:
    // every scrape above came from the address that is at its cap, and a
    // redirect is served to it as well.
    assert_eq!(get(redirect, "/s").status, 308);

    // One of the 64 goes. Once the gauge shows that (the 63 that are left,
    // and the scrape that asks), its client has a place again.
    drop(held.pop());
    wait_for_sample(metrics, "connections_active", 64);
    assert_eq!(service.get("/healthz").status, 200);
    wait_for_sample(metrics, "connections_rejected_total", 3);

    drop(held);
    service.signal("TERM");
    let (code, _, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
}

/// Behind a trusted proxy the 64 are the requests in progress that the
/// proxy passes on for one client. The proxy's own connections are not
/// capped: they carry everybody's requests.
#[test]
fn one_client_behind_a_proxy_has_64_requests_in_progress_and_no_more() {
    const BEYOND: usize = 6;
    let _turn = many_connections();
    let mut service = Service::start(
        &[],
        &[
            ("ST_TRUSTED_PROXIES", "127.0.0.1"),
            ("ST_METRICS_LISTEN", "127.0.0.1:0"),
        ],
    );
    let metrics = address_in(&service.log[0], "metrics_listen");
    let health = |client: &str| {
        let request =
            format!("GET /healthz HTTP/1.1\r\nHost: test\r\nX-Forwarded-For: {client}\r\n\r\n");
        exchange(service.address, request.as_bytes())
    };

    // Six requests more than one client may have in progress, all of them
    // of one client and all of the kind that stays in progress. A request
    // is counted when the application gets to it, in whatever order that
    // is: 64 of them find a place and keep it, and six are turned away.
    // Nothing else of this client is sent meanwhile, which could take the
    // place of one of the 64.
    let mut requests: Vec<TcpStream> = (0..CONNECTIONS_PER_CLIENT + BEYOND)
        .map(|_| {
            let mut connection = connect(service.address);
            let head = held_upload("X-Forwarded-For: 192.0.2.1\r\n");
            connection.write_all(head.as_bytes()).unwrap();
            connection
        })
        .collect();
    wait_for_sample(metrics, "connections_rejected_total", 6);

    // With its 64 in progress the client is turned away, whatever it asks
    // for, and each time is counted.
    for turned_away in 7..=9 {
        let reply = health("192.0.2.1");
        assert_eq!(reply.status, 503);
        assert_eq!(reply.body, br#"{"error":"busy"}"#);
        assert_eq!(reply.header("retry-after"), Some("2"));
        wait_for_sample(metrics, "connections_rejected_total", turned_away);
    }
    // Another client is served through the same proxy, and so is a request
    // of the proxy's own that names nobody.
    assert_eq!(health("192.0.2.2").status, 200);
    assert_eq!(service.get("/healthz").status, 200);

    // Half of the requests go, which is more than were turned away, and
    // the client is served again as soon as the service has noticed.
    requests.truncate(CONNECTIONS_PER_CLIENT / 2);
    let deadline = Instant::now() + PATIENCE;
    while health("192.0.2.1").status != 200 {
        assert!(
            Instant::now() < deadline,
            "the client is never served again"
        );
        thread::sleep(Duration::from_millis(5));
    }

    drop(requests);
    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    // Every request that was turned away has its line in the log, with the
    // client that the proxy named: the six uploads, and what was asked for
    // after them.
    let refused: Vec<&Value> = log
        .iter()
        .filter(|line| line["event"] == "request" && line["status"] == 503)
        .collect();
    assert!(refused.len() >= 9, "{}", refused.len());
    for line in &refused {
        assert_eq!(line["error"], "busy");
        assert_eq!(line["client"], "192.0.2.1");
    }
    let uploads = refused
        .iter()
        .filter(|line| line["route"] == "/api/v1/secrets");
    assert_eq!(uploads.count(), 6);
}
