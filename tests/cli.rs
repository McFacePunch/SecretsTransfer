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
//!
//! # The server of the Redis tests
//!
//! The tests of the Redis backend run the binary against the server that
//! `TEST_REDIS_URL` names, as `redis://user:password@host:port` for the user
//! that the service logs in as: the one that `deploy/compose/init.sh` makes.
//! The binary is handed that URL as its setting. It never sees the variable,
//! whose name is outside the `ST_` namespace on purpose.
//!
//! Some of them need a server that is set up in another way: with another
//! limit, with persistence, or for a user with fewer rights. They arrange
//! that themselves, as the user of `TEST_REDIS_ADMIN_URL`, who may do
//! anything and does nothing else, and put it back when they are done. What
//! they change is the server's and so everybody's: such a test has the
//! server to itself while it runs, and the others wait (see `SETTINGS`).
//!
//! Without a variable, the tests that need it say so in one line on stderr
//! and pass. Where `CI` is set they fail, so that CI can never pass for
//! having skipped them. Every secret of these tests is stored under an id
//! that the service drew, and every user of a test has a name of its own,
//! so the server can be shared.
//!
//! Six tests are about what no real server does when a test would like it
//! to: to be started anew between two pings of the service, to keep the
//! answer to a take back until the test lets it go, and to carry a take out
//! and never answer it. They bring a server of their own (`OwnServer`),
//! which speaks as much of the protocol as the service asks for, and they
//! need no variable.

mod hidden;

use std::{
    collections::HashMap,
    fs,
    io::{self, BufRead as _, BufReader, Read, Write as _},
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream},
    os::unix::{
        fs::{DirBuilderExt as _, PermissionsExt as _},
        process::ExitStatusExt as _,
    },
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use hidden::{Hidden, assert_holds_none};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
};
use secrets_transfer::{
    VERSION, assets,
    config::Config,
    store::{memory::CHUNK_BYTES, redis::START_UP_WAIT},
    telemetry::LOG_KEYS,
};
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    sync::watch,
};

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
    /// How long the process ran, from its start to its end. A test that
    /// holds a run to a time holds it to this one, and not to its own
    /// clock: what the process wrote can be complete later than that. On
    /// macOS a pipe of this process can be inherited by the child that
    /// another test starts at the same moment, and is then open for as long
    /// as that child runs.
    took: Duration,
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
    let started = Instant::now();
    let mut child = command(arguments, environment).spawn().unwrap();
    let stdout = collect(child.stdout.take().unwrap());
    let stderr = collect(child.stderr.take().unwrap());
    let status = wait(&mut child);
    let took = started.elapsed();
    Ended {
        code: status.code(),
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
        took,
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
    /// When the process was found to have ended. See [`Ended::took`] for
    /// why a test asks this and not its own clock.
    exited: Option<Instant>,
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
    fn start_with_descriptors(limit: u32, environment: &[(&str, &str)]) -> Self {
        let mut environment = environment.to_vec();
        environment.push(("ST_LISTEN", "127.0.0.1:0"));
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
            exited: None,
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
        self.wait_until(event, |line| line["event"] == event)
    }

    /// Reads the log up to the next line that is `wanted`, and returns that
    /// line. `what` says which one that is, to whoever waits in vain.
    fn wait_until(&mut self, what: &str, wanted: impl Fn(&Value) -> bool) -> Value {
        loop {
            let line = match self.lines.recv_timeout(PATIENCE) {
                Ok(line) => log_line(&line),
                Err(mpsc::RecvTimeoutError::Timeout) => panic!("not logged: {what}"),
                // Stdout is closed: the service has ended instead.
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let (code, _, stderr) = self.ended();
                    panic!("the service ended before it logged {what}: {code:?} {stderr}");
                }
            };
            self.log.push(line.clone());
            if wanted(&line) {
                return line;
            }
        }
    }

    /// What the service said of its store when it started: the reasons of
    /// its `store_warning` lines, in their order.
    ///
    /// They follow the first line at once, or the line of a service with
    /// a certificate which says that this is in use, before anything is
    /// served. So all of them are there when a request has been logged,
    /// and one is made here for that: the settings are asked for.
    fn store_warnings(&mut self) -> Vec<String> {
        assert_eq!(self.get("/api/v1/config").status, 200);
        self.wait_for("request");
        let said: Vec<&Value> = self.log[1..]
            .iter()
            .skip_while(|line| line["event"] == "tls_loaded")
            .take_while(|line| line["event"] == "store_warning")
            .collect();
        // And nowhere else in the log.
        let warnings = self
            .log
            .iter()
            .filter(|line| line["event"] == "store_warning");
        assert_eq!(warnings.count(), said.len());
        said.iter()
            .map(|line| {
                assert_eq!(line["level"], "WARN");
                line["reason"].as_str().unwrap().to_owned()
            })
            .collect()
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
        self.exited = Some(Instant::now());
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
    // A little over 675 MiB: 2304 bytes for each of the 132,626 chunks that
    // the quota of 256 MiB holds, of the 128 MiB in flight the upload half
    // twice and the reveal half once, and 384 KiB for each of the 512
    // connections.
    assert_eq!(lines[24], "memory ceiling: 708223488 bytes");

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

/// The one setting that holds a credential is the Redis URL. `check` shows
/// where the server is, and neither the user name nor the password.
#[test]
fn check_never_prints_a_credential() {
    let url = format!("redis://app-{CANARY}:{CANARY}@valkey.internal:6379/0");
    let text = format!("ST_REDIS_URL={url}\n");

    let private = ConfigFile::write("credentials", 0o600, &text);
    let from_file = run(&["check", "--config", private.path()], &[]);
    let from_environment = run(&["check"], &[("ST_REDIS_URL", &url)]);
    for (ended, source) in [(&from_file, "file"), (&from_environment, "env")] {
        assert_eq!(ended.stderr, "");
        assert_eq!(ended.code, Some(0));
        let lines = ended.stdout_lines();
        assert_eq!(lines.len(), 25);
        let shown = format!("ST_REDIS_URL=redis://valkey.internal:6379 ({source})");
        assert!(lines.contains(&shown.as_str()), "{}", ended.stdout);
        assert_eq!(lines[23], "storage backend: redis");
        // 454 MiB. The store is elsewhere, and what it takes here is its
        // one connection: 70 MiB, seven times the largest secret. Then of
        // the 128 MiB in flight the upload half twice and the reveal half
        // once, and 384 KiB for each of the 512 connections.
        assert_eq!(lines[24], "memory ceiling: 476053504 bytes");
        assert_holds_none(&ended.stdout, &[canary()]);
        assert!(!ended.stdout.contains("app-"), "{}", ended.stdout);
    }

    // A file that every local user can read must not hold a password.
    let public = ConfigFile::write("credentials-public", 0o644, &text);
    let from_public_file = run(&["check", "--config", public.path()], &[]);
    assert_eq!(from_public_file.code, Some(2));
    assert_eq!(from_public_file.stdout, "");
    assert_eq!(
        from_public_file.stderr,
        "ST_REDIS_URL: holds credentials in a config file that every local user can read; \
         make the file mode 600\n"
    );
}

/// The quota of the memory store has to hold one item of the largest size
/// where the memory store is the store. Where a server is, nothing reads
/// the quota: `check` passes, prints it as it was set, and works out the
/// same ceiling as without it. A quota that is no number is a mistake with
/// either store.
#[test]
fn check_holds_the_memory_quota_to_an_item_with_the_memory_store_only() {
    let quota = ("ST_MEMORY_MAX_BYTES", "1048576");
    let server = ("ST_REDIS_URL", "redis://127.0.0.1:0");

    let ended = run(&["check"], &[quota]);
    assert_eq!(ended.code, Some(2));
    assert_eq!(ended.stdout, "");
    assert_eq!(
        ended.stderr,
        "ST_MEMORY_MAX_BYTES: must hold at least one item of ST_MAX_SECRET_BYTES: an item is \
         kept in pieces of 2016 bytes and takes 2024 bytes for each piece\n"
    );

    let ended = run(&["check"], &[quota, server]);
    assert_eq!((ended.code, ended.stderr.as_str()), (Some(0), ""));
    let lines = ended.stdout_lines();
    assert_eq!(lines.len(), 25);
    assert_eq!(lines[8], "ST_REDIS_URL=redis://127.0.0.1:0 (env)");
    assert_eq!(lines[10], "ST_MEMORY_MAX_BYTES=1048576 (env)");
    assert_eq!(lines[23], "storage backend: redis");
    let without_the_quota = run(&["check"], &[server]);
    assert_eq!(without_the_quota.code, Some(0));
    assert_eq!(lines[24], without_the_quota.stdout_lines()[24]);

    for store in [&[][..], &[server]] {
        let mut settings = vec![("ST_MEMORY_MAX_BYTES", "1048576 bytes")];
        settings.extend(store);
        let ended = run(&["check"], &settings);
        assert_eq!(ended.code, Some(2));
        assert_eq!(ended.stdout, "");
        assert_eq!(
            ended.stderr,
            "environment: ST_MEMORY_MAX_BYTES: must be a whole number\n"
        );
    }
}

// ---------------------------------------------------------------------------
// The service refuses to start
// ---------------------------------------------------------------------------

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
    // The two listeners have 64 and 16 connections of their own, which are
    // counted like the 512 of the application's: 30 MiB more than the
    // 708223488 bytes without them.
    assert_eq!(lines[24], "memory ceiling: 739680768 bytes");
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
            "store_warning",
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
    // Each of the two says who asked for it: the request, by the id that
    // its answer carried, and the client, which is this host.
    for (line, answer) in [(&log[early], &created), (&log[read], &revealed)] {
        let request_id = answer.header("x-request-id").unwrap();
        assert_eq!(line["request_id"], request_id);
        assert_eq!(line["client"], "127.0.0.1");
        let own = position(&|line| line["event"] == "request" && line["request_id"] == request_id);
        assert_eq!(log[own]["client"], "127.0.0.1");
    }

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

/// A service whose log has lost its reader goes on, and counts what it
/// could not write. Its standard output is a pipe here. The test reads the
/// two lines of a start from it and then closes its end, and from then on
/// the service can write no line. It still stores a secret and hands it
/// out, and says that it is ready. The one sign is in the metrics: four
/// lines that standard output did not take, which are the line of each of
/// the two requests and the line of what each did to the secret. Nothing
/// is written to standard error, and the service ends as ever when it is
/// asked to.
///
/// The pipe is one with a name, of which this test has both ends: it has to
/// know that the reader is gone before it asks anything of the service, and
/// it finds that out by writing to the pipe itself. To close an end is not
/// enough for that: every descriptor of this process is held for a moment
/// by the child that another test starts just then.
#[test]
fn a_service_whose_log_has_lost_its_reader_serves_on_and_counts_the_lines_it_could_not_write() {
    let scratch = Scratch::new();
    let pipe = scratch.pipe("log");
    // The reader of the log: it takes two lines, and goes away.
    let (read, lines_read) = mpsc::channel();
    let reader = {
        let pipe = pipe.clone();
        thread::spawn(move || {
            let mut log = BufReader::new(fs::File::open(pipe).unwrap());
            for _ in 0..2 {
                let mut line = String::new();
                log.read_line(&mut line).unwrap();
                let _ = read.send(line);
            }
        })
    };
    // A pipe is open for writing once its other end is open for reading.
    let writing = fs::OpenOptions::new().write(true).open(&pipe).unwrap();

    let mut command = command(
        &[],
        &[
            ("ST_LISTEN", "127.0.0.1:0"),
            ("ST_METRICS_LISTEN", "127.0.0.1:0"),
        ],
    );
    command.stdout(writing.try_clone().unwrap());
    let mut child = command.spawn().unwrap();
    let stderr = collect(child.stderr.take().unwrap());
    // The service as the other tests have it, but for its log: that is
    // read above, so no line ever comes here.
    let (_, lines) = mpsc::channel();
    let mut service = Service {
        child,
        address: SocketAddr::from(([127, 0, 0, 1], 0)),
        lines,
        log: Vec::new(),
        stderr: Some(stderr),
        exited: None,
    };
    let next_line = || {
        let line = lines_read.recv_timeout(PATIENCE);
        log_line(&line.expect("the service writes the two lines of a start"))
    };
    let startup = next_line();
    assert_eq!(startup["event"], "startup");
    service.address = address_in(&startup, "listen");
    let metrics = address_in(&startup, "metrics_listen");
    // The second line is the last that a service writes unasked.
    assert_eq!(next_line()["event"], "store_warning");

    // The reader is gone when a write to the pipe fails for the want of
    // one. A byte that the pipe still takes is read by nobody.
    reader.join().unwrap();
    let deadline = Instant::now() + PATIENCE;
    loop {
        match (&writing).write(b"\n") {
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => break,
            Err(error) => panic!("the pipe of the log: {:?}", error.kind()),
            Ok(_) => assert!(Instant::now() < deadline, "the pipe is still read"),
        }
        thread::sleep(Duration::from_millis(5));
    }

    let secret = blob(1053);
    let id = create(&service, "?ttl=300", &secret);
    let revealed = reveal(&service, &id);
    assert_eq!(revealed.status, 200);
    assert!(revealed.body == secret);
    assert_eq!(service.get("/readyz").status, 200);
    let exposition = String::from_utf8(get(metrics, "/metrics").body).unwrap();
    assert_eq!(sample(&exposition, "secrets_created_total"), 1);
    assert_eq!(sample(&exposition, "secrets_revealed_total"), 1);
    assert_eq!(sample(&exposition, "log_write_failures_total"), 4);

    service.signal("TERM");
    let (code, _, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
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
        [
            "startup",
            "store_warning",
            "shutdown_started",
            "shutdown_complete"
        ]
    );
    assert_eq!(log[3]["items_dropped"], 0);
}

/// The service gives its runtime the number of its threads and the size of
/// their stacks itself. A runtime that is given no number takes it from
/// `TOKIO_WORKER_THREADS`, and panics at its start where the value there is
/// no positive number: the process would end with exit code 101 before it
/// had read a setting. A thread that is given no size for its stack gets
/// the one that `RUST_MIN_STACK` says, and on a stack of the smallest size
/// the process would end at its first request, by a stack that overflows.
/// Neither name is a setting of the service. With a word that is no number
/// in the first, and with 1 in the second, which asks for the smallest
/// stack that the system gives, the service starts, stores a secret and
/// hands it out, which is work on the threads of the runtime, and ends as
/// it does without. `check`, which builds no runtime, prints what it prints
/// without the two names.
#[test]
fn the_service_takes_neither_the_number_nor_the_stack_size_of_its_threads_from_the_environment() {
    let no_number = ("TOKIO_WORKER_THREADS", "many");
    let smallest_stack = ("RUST_MIN_STACK", "1");

    for name in [no_number, smallest_stack] {
        let mut service = Service::start(&[], &[name]);
        assert_eq!(service.get("/healthz").status, 200, "{}", name.0);
        let secret = blob(1053);
        let id = create(&service, "?ttl=300", &secret);
        let revealed = reveal(&service, &id);
        assert_eq!(revealed.status, 200, "{}", name.0);
        assert!(revealed.body == secret, "{}", name.0);
        service.signal("TERM");
        let (code, log, stderr) = service.ended();
        assert_eq!((code, stderr.as_str()), (Some(0), ""), "{}", name.0);
        // The lines of the two requests and of the secret, in whatever
        // order they came: each is written where what holds it is dropped.
        let mut logged = events(&log);
        assert_eq!(logged.last(), Some(&"shutdown_complete"), "{}", name.0);
        logged.sort_unstable();
        assert_eq!(
            logged,
            [
                "request",
                "request",
                "secret_created",
                "secret_revealed",
                "shutdown_complete",
                "shutdown_started",
                "startup",
                "store_warning",
            ],
            "{}",
            name.0
        );
    }

    let with_the_names = run(&["check"], &[no_number, smallest_stack]);
    let without = run(&["check"], &[]);
    assert_eq!((without.code, without.stderr.as_str()), (Some(0), ""));
    assert_eq!(with_the_names.code, Some(0));
    assert_eq!(with_the_names.stderr, "");
    assert_eq!(with_the_names.stdout, without.stdout);
    assert_eq!(without.stdout_lines().len(), 25);
}

/// The store that the service builds has the quota of the settings: here
/// room for one secret of the largest size, to the byte. That secret has
/// 32 times the 2016 bytes that a chunk holds and 1024 more, so it takes 33
/// chunks.
#[test]
fn the_service_stores_as_much_as_its_quota_holds() {
    let quota = 33 * CHUNK_BYTES;
    let mut service = Service::start(
        &[],
        &[
            ("ST_MAX_SECRET_BYTES", "65536"),
            ("ST_MEMORY_MAX_BYTES", &quota.to_string()),
        ],
    );
    assert_eq!(service.log[0]["memory_max_bytes"], quota);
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

/// What a read of `stream` finds at this moment, without waiting for more:
/// a byte, the end of the connection, or an error, which is `WouldBlock`
/// when there is nothing to read yet.
fn look(mut stream: &TcpStream) -> Result<usize, io::ErrorKind> {
    stream.set_nonblocking(true).unwrap();
    let found = stream.read(&mut [0]).map_err(|error| error.kind());
    stream.set_nonblocking(false).unwrap();
    found
}

/// How much processor time the process `pid` has used so far, in the
/// hundredths of a second in which Linux counts it. No other system is
/// asked: there this is `None`.
fn processor_time(pid: u32) -> Option<u64> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    // The name of the program stands in brackets and may hold anything, so
    // the fields are counted from the bracket that closes it: the time in
    // user mode and the time in the kernel are the twelfth and the
    // thirteenth after it.
    let (_, fields) = stat.rsplit_once(')').unwrap();
    let times: Vec<u64> = fields
        .split_whitespace()
        .skip(11)
        .take(2)
        .map(|time| time.parse().unwrap())
        .collect();
    assert_eq!(times.len(), 2, "{stat}");
    Some(times.iter().sum())
}

/// A process that is out of file descriptors cannot accept. It must not spin
/// on the connection that it cannot take, and not write a line for every
/// attempt, nor for every time that it runs out: it waits, says so once in
/// a minute, and serves again as soon as it can.
#[test]
fn a_service_out_of_file_descriptors_says_so_once_and_recovers() {
    // The process may have 32 descriptors open. It needs about ten for
    // itself, so it is out of them well before it has taken 32 connections.
    const DESCRIPTORS: u32 = 32;
    let mut service = Service::start_with_descriptors(DESCRIPTORS, &[]);
    let pid = service.child.id();
    let began = Instant::now();

    for shortage in 1..=2 {
        let since = Instant::now();
        // Connections are taken in the order in which they were made, and
        // the process cannot have all of these at once. So the one that was
        // made last is not taken for as long as the others are held, and
        // the request that it carries is not answered. (The others say
        // nothing, and the server keeps such a connection for ten seconds:
        // far longer than any of this takes.)
        let mut held: Vec<TcpStream> = (0..DESCRIPTORS).map(|_| connect(service.address)).collect();
        let mut last = held.pop().unwrap();
        last.write_all(b"GET /healthz HTTP/1.1\r\nHost: test\r\n\r\n")
            .unwrap();
        // The first time, the service says that it cannot accept. The
        // second time is within a minute of that line, so it says nothing,
        // and there is nothing to wait for but the shortage itself.
        if shortage == 1 {
            service.wait_for("accept_error");
        }
        // The loop asks again every tenth of a second for as long as this
        // lasts, and here it lasts for a few of those attempts.
        let used_before = processor_time(pid);
        thread::sleep(Duration::from_millis(350));

        // That the loop waits before it asks again is seen by what the
        // system does with a connection that cannot be taken. Linux leaves
        // it in the queue. A loop that did not wait would ask for it again
        // and again and do nothing else: it would have used a processor for
        // 35 hundredths of a second by now, and the loop that waits has
        // used next to nothing.
        if let Some((before, now)) = used_before.zip(processor_time(pid)) {
            let used = now - before;
            assert!(used < 10, "{used} hundredths of a second: the loop spins");
        }
        // macOS closes it, one connection at every attempt and the oldest
        // first. A read finds the end of such a connection, and on one that
        // is open it finds nothing yet. A loop that waits has let a tenth
        // of a second pass between every two that are closed by now, and a
        // loop that did not wait would have had all that it could not take
        // closed at once.
        let nothing_yet = Err(io::ErrorKind::WouldBlock);
        let closed = held
            .iter()
            .filter(|stream| look(stream) != nothing_yet)
            .count();
        let waits = u32::try_from(closed.saturating_sub(1)).unwrap();
        let took = since.elapsed();
        assert!(
            took >= Duration::from_millis(100) * waits,
            "{closed} connections were closed within {took:?}"
        );
        // No byte has come back in that time: the request that waits has
        // not been answered, whether its connection is among the closed or
        // not.
        let answered = matches!(look(&last), Ok(1..));
        assert!(!answered, "served without a descriptor to serve it with");

        // The clients say that they are done, and each waits until the
        // server has closed its side: first those that were taken, and then
        // those that could only be taken once there was a descriptor for
        // them.
        for stream in &held {
            // An error here is a connection that the server has closed.
            let _ = stream.shutdown(Shutdown::Write);
        }
        for mut stream in held {
            let mut sent = Vec::new();
            stream.read_to_end(&mut sent).unwrap();
            assert_eq!(sent, b"");
        }
        // The request that waited is answered now, unless macOS closed its
        // connection before the shortage was over.
        let mut answer = Vec::new();
        // An error is a connection that the system has reset.
        let _ = last.read_to_end(&mut answer);
        assert!(
            answer.is_empty() || answer.starts_with(b"HTTP/1.1 200 OK\r\n"),
            "{answer:?}"
        );
        // The shortage is over, and the next connection is served.
        let health = service.get("/healthz");
        assert_eq!((health.status, &health.body[..]), (200, &b"ok\n"[..]));
    }
    // All of this was within a minute of the line. The test takes about a
    // second: should it ever take a minute, a second line would be right,
    // and nothing would have been learnt here.
    assert!(
        began.elapsed() < Duration::from_secs(60),
        "too slow to tell"
    );

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    // One line for the two times that it happened, whatever the number of
    // attempts that failed and of connections that were taken in between,
    // and nothing else.
    assert_eq!(
        events(&log),
        [
            "startup",
            "store_warning",
            "accept_error",
            "shutdown_started",
            "shutdown_complete"
        ]
    );
    assert_eq!(log[2]["level"], "ERROR");
}

/// The file descriptors are those of the process. When they are used up,
/// none of its listeners can accept: not the one whose connections took
/// them, and not the others. Each of them says so itself, in a line of its
/// own, also when another has said so within the same minute: the minute in
/// which a listener says nothing more is that listener's alone.
#[test]
fn every_listener_of_a_service_out_of_file_descriptors_says_so_itself() {
    // As in the test above. With three listeners the process needs about a
    // dozen of its descriptors for itself.
    const DESCRIPTORS: u32 = 32;
    // This test and the one above hold more than sixty connections between
    // them when they run at the same moment, so this one takes a turn with
    // the tests that open as many.
    let _turn = many_connections();
    let mut service = Service::start_with_descriptors(DESCRIPTORS, &BOTH_LISTENERS);
    let redirect = address_in(&service.log[0], "redirect_listen");
    let metrics = address_in(&service.log[0], "metrics_listen");
    let began = Instant::now();

    // The listener of the application takes connections until the process
    // has no descriptor left, and says that it cannot take the next one.
    // The connections say nothing, and the server keeps such a connection
    // for ten seconds, which is far longer than any of this takes: so the
    // process stays without a descriptor from here on.
    let held: Vec<TcpStream> = (0..DESCRIPTORS).map(|_| connect(service.address)).collect();
    service.wait_for("accept_error");
    // Then the two other listeners get a connection, one after the other.
    // Neither can take it, and each says so: the line that was written a
    // moment ago was another listener's, and does not count for this one.
    let mut waiting = Vec::new();
    for address in [redirect, metrics] {
        waiting.push(connect(address));
        service.wait_for("accept_error");
    }
    // All of this was within a minute of the first line, and in a minute no
    // listener writes a second one: the three lines are one from each.
    assert!(
        began.elapsed() < Duration::from_secs(60),
        "too slow to tell"
    );

    drop((held, waiting));
    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    // A line from each of the three listeners, and nothing else.
    assert_eq!(
        events(&log),
        [
            "startup",
            "store_warning",
            "accept_error",
            "accept_error",
            "accept_error",
            "shutdown_started",
            "shutdown_complete"
        ]
    );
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
            "store_warning",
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
        [
            "startup",
            "store_warning",
            "shutdown_started",
            "shutdown_complete"
        ]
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
            "store_warning",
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
            "store_warning",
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
            "store_warning",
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
            "store_warning",
            "request",
            "shutdown_started",
            "shutdown_complete"
        ]
    );
    assert_eq!(log[2]["route"], "unmatched");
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
            "store_warning",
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
            "store_warning",
            "shutdown_started",
            "request",
            "shutdown_complete"
        ]
    );
    assert_eq!(log[3]["route"], "/api/v1/secrets");
    assert_eq!(log[3]["error"], "cancelled");
    assert_eq!(log[3].get("status"), None);
    assert_eq!(log[3]["bytes_in"], 0);
    assert_eq!(log[4]["items_dropped"], 0);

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
///
/// All the connections of this test come from one host, and one client may
/// hold no more than its share of a listener's connections, which is eight
/// of the 64 and eight of the 16. So the service is told here that it
/// stands behind a balancer which names nobody: no client can then be told
/// from another, and nobody is held to a share, on any of the three
/// listeners.
#[test]
fn every_listener_serves_its_own_number_of_connections_at_a_time() {
    let _turn = many_connections();
    let mut settings = BOTH_LISTENERS.to_vec();
    settings.push(("ST_MAX_CONNECTIONS", "8"));
    settings.push(("ST_TRUSTED_PROXIES", "none"));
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
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    // Nobody was turned away for having as many connections as one client
    // may have: behind such a balancer there is no client to count them for.
    assert_eq!(dropped(&log), Vec::new());
}

// ---------------------------------------------------------------------------
// The connections of one client
// ---------------------------------------------------------------------------

/// How many connections one client may have of the 512 that the listener of
/// the application serves at a time with the default settings: an eighth.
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

/// What a log says of the connections that a listener let go of: the reason
/// of each `connection_dropped` line and the peer that it names, if it
/// names one, in their order. Every such line is held here to what it is:
/// a line at INFO with those two fields and no other.
fn dropped(log: &[Value]) -> Vec<(&str, Option<&str>)> {
    let lines = log
        .iter()
        .filter(|line| line["event"] == "connection_dropped");
    let dropped = lines.map(|line| {
        assert_eq!(line["level"], "INFO", "{line}");
        let of_the_line = ["timestamp", "level", "target", "event", "reason", "peer"];
        let fields = line.as_object().unwrap();
        assert!(
            fields
                .keys()
                .all(|field| of_the_line.contains(&field.as_str())),
            "{line}"
        );
        let peer = line.get("peer").map(|peer| peer.as_str().unwrap());
        (line["reason"].as_str().unwrap(), peer)
    });
    dropped.collect()
}

/// Returns once the server has closed `connection`, on which nothing may
/// have come: a connection that was turned away, or cut for saying nothing.
/// It sends nothing itself, so it is closed in good order and not reset.
#[track_caller]
fn closed_without_a_byte(mut connection: TcpStream) {
    let mut sent = Vec::new();
    connection.read_to_end(&mut sent).unwrap();
    assert_eq!(sent, b"");
}

/// Asks for `path` on a new connection until the listener at `address`
/// serves it, and returns the status of the answer.
///
/// This is for a client that was at its cap and has just let a connection
/// go. Until the listener has noticed that, a new connection is one too
/// many like those before it, and is closed without a word: the client then
/// asks again.
fn served_once_there_is_a_place(address: SocketAddr, path: &str) -> u16 {
    let request = format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n");
    let deadline = Instant::now() + PATIENCE;
    loop {
        let mut stream = connect(address);
        let mut received = Vec::new();
        // An error is a connection that was closed with the request unread,
        // which the system may report as a reset.
        let _ = stream.write_all(request.as_bytes());
        let _ = stream.read_to_end(&mut received);
        if let Some(status) = received.strip_prefix(b"HTTP/1.1 ") {
            let status = std::str::from_utf8(&status[..3]).unwrap();
            return status.parse().unwrap();
        }
        assert_eq!(received, b"", "what came is no answer in HTTP");
        assert!(
            Instant::now() < deadline,
            "the client is never served again"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

/// One client may have its share of the connections that a listener serves
/// at a time, on each of the three listeners: an eighth of them, at least 8
/// and at most 64. One more is closed as soon as it is accepted, with
/// nothing sent on it, is counted, and has a line in the log that says from
/// where. The counts are exact here: this process has no other clients.
///
/// The listener of the application has what `ST_MAX_CONNECTIONS` says: 512
/// by default, of which a client has 64, and 72 and 16 here as well, of
/// which a client has 9 and 8. With a cap of 64 whatever the listener has,
/// one address held every place of such a listener with connections that
/// say nothing, and nobody was ever turned away; and with an eighth of 16,
/// which is 2, a browser lost files of a page that it loads over six
/// connections at a time. The two smaller listeners always have 64 and 16,
/// of which a client has 8 on either, and each of the three counts for
/// itself: what a client has open on one is not held against it on another.
///
/// Whose connections are counted is the same on all three: everybody's but
/// those of the proxies that the service is told of. So a service that is
/// told of proxies, of which this host is none, holds this host to its
/// share on each listener like a service that is told of none.
#[test]
fn one_client_has_its_share_of_the_connections_of_each_listener_and_no_more() {
    let _turn = many_connections();
    // What `ST_MAX_CONNECTIONS` says, what one client has of that, whether
    // the log may name an address (`ST_LOG_CLIENT_IP`), and the proxies
    // that the service is told of, if any (`ST_TRUSTED_PROXIES`).
    for (places, share, addresses, proxies) in [
        ("512", 64, "true", None),
        ("72", 9, "true", Some("10.0.0.0/8")),
        ("16", 8, "false", None),
    ] {
        let mut settings = BOTH_LISTENERS.to_vec();
        settings.push(("ST_MAX_CONNECTIONS", places));
        settings.push(("ST_LOG_CLIENT_IP", addresses));
        settings.extend(proxies.map(|listed| ("ST_TRUSTED_PROXIES", listed)));
        let mut service = Service::start(&[], &settings);
        let redirect = address_in(&service.log[0], "redirect_listen");
        let metrics = address_in(&service.log[0], "metrics_listen");
        let this_host = (addresses == "true").then_some("127.0.0.1");
        // The line of a connection that was turned away. It is written
        // where the connection is counted, before the connection is closed.
        let turned_away = |service: &mut Service| {
            let line = service.wait_for("connection_dropped");
            assert_eq!(line["reason"], "client_cap", "{places}");
            assert_eq!(line.get("peer").and_then(Value::as_str), this_host);
        };

        // ----- the listener of the application -----
        // The client's share of it, as requests that stay in progress.
        let mut held: Vec<TcpStream> = (0..share)
            .map(|_| {
                let mut connection = connect(service.address);
                connection.write_all(held_upload("").as_bytes()).unwrap();
                connection
            })
            .collect();
        // Connections are taken, and counted for their client, in the order
        // they arrive. So these find the client's share before them, and
        // each is closed without a word.
        for _ in 0..3 {
            closed_without_a_byte(connect(service.address));
            turned_away(&mut service);
        }

        // ----- the listener that redirects to HTTPS -----
        // Each listener counts for itself: the client that is at its cap on
        // the listener of the application has eight connections of the 64
        // here. They say nothing, and such a connection is kept for ten
        // seconds, which is far longer than any of this takes.
        let mut on_redirect: Vec<TcpStream> = (0..8).map(|_| connect(redirect)).collect();
        closed_without_a_byte(connect(redirect));
        turned_away(&mut service);

        // ----- the listener for the metrics -----
        // Eight of its 16, and a ninth.
        let mut on_metrics: Vec<TcpStream> = (0..8).map(|_| connect(metrics)).collect();
        closed_without_a_byte(connect(metrics));
        turned_away(&mut service);
        // This host cannot ask for the metrics on a new connection now. It
        // asks on one of the eight that it has. Five connections were
        // turned away, and each was counted when its line was written.
        let mut asking = on_metrics.pop().unwrap();
        asking
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: test\r\n\r\n")
            .unwrap();
        let exposition = String::from_utf8(read_reply(&mut asking).body).unwrap();
        assert_eq!(sample(&exposition, "connections_rejected_total"), 5);

        // ----- a connection that goes gives its place back -----
        // One of the client's connections goes, on each of the first two
        // listeners, and the client is served there again.
        drop(held.pop());
        let health = served_once_there_is_a_place(service.address, "/healthz");
        assert_eq!(health, 200, "{places}");
        drop(on_redirect.pop());
        let sent_on = served_once_there_is_a_place(redirect, "/s");
        assert_eq!(sent_on, 308, "{places}");

        drop((held, on_redirect, on_metrics));
        service.signal("TERM");
        let (code, log, stderr) = service.ended();
        assert_eq!((code, stderr.as_str()), (Some(0), ""));
        // The log has the five lines of the connections that were turned
        // away, three on the first listener and one on each of the others.
        // It may have more of them: a line for each time that the client
        // asked again before a listener had noticed that it had a place.
        // And it has no line of that event for any other reason.
        let said = dropped(&log);
        assert!(said.len() >= 5, "{said:?}");
        for line in said {
            assert_eq!(line, ("client_cap", this_host), "{places}");
        }
    }
}

/// A connection that makes no use of its place is cut when its time is
/// over, on each of the three listeners, and each has a line in the log
/// that says why and from where: one that does not begin its TLS handshake
/// on the listener of the application, and one that sends no request on
/// each of the two that speak plain HTTP. The line is written where the
/// connection is counted, under the word that it is counted under.
///
/// What anybody does to an open port is counted and not written: here a
/// request in plain HTTP on the port that speaks TLS, and a request that
/// is no HTTP.
///
/// This test takes the ten seconds that a handshake and a request head are
/// given.
#[test]
fn every_listener_says_whose_connection_it_cut_for_making_no_request() {
    const TIME_FOR_A_HEAD: Duration = Duration::from_secs(10);
    let scratch = Scratch::new();
    let identity = Identity::new();
    let (cert, key) = identity.files(&scratch);
    let mut settings = BOTH_LISTENERS.to_vec();
    settings.extend([("ST_TLS_CERT", cert.as_str()), ("ST_TLS_KEY", key.as_str())]);
    let mut service = Service::start(&[], &settings);
    service.wait_for("tls_loaded");
    let redirect = address_in(&service.log[0], "redirect_listen");
    let metrics = address_in(&service.log[0], "metrics_listen");

    // One connection to each listener, which says nothing.
    let opened = Instant::now();
    let silent = [
        connect(service.address),
        connect(redirect),
        connect(metrics),
    ];

    // Meanwhile, what is counted and not written. A client that speaks no
    // TLS gets no answer in HTTP from the listener of the application, and
    // what is no HTTP gets the bare answer of the HTTP library.
    let mut speaks_no_tls = connect(service.address);
    speaks_no_tls
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: test\r\n\r\n")
        .unwrap();
    let mut answer = Vec::new();
    // An error is a connection that the server has reset.
    let _ = speaks_no_tls.read_to_end(&mut answer);
    assert!(!answer.starts_with(b"HTTP/"), "{answer:?}");
    assert_eq!(exchange(redirect, b"GARBAGE\r\n\r\n").status, 400);

    // Each of the three is closed without a byte, and none before its ten
    // seconds were over: a connection is given that time from when it is
    // taken, which is no earlier than when it was made.
    for connection in silent {
        closed_without_a_byte(connection);
    }
    assert!(
        opened.elapsed() >= TIME_FOR_A_HEAD,
        "{:?}",
        opened.elapsed()
    );
    for _ in 0..3 {
        service.wait_for("connection_dropped");
    }

    // Each was counted under the word that its line has, and so were the
    // two that have no line.
    let exposition = String::from_utf8(get(metrics, "/metrics").body).unwrap();
    for (kind, counted) in [
        ("tls_handshake_timeout", 1),
        ("head_timeout", 2),
        ("tls_handshake", 1),
        ("malformed", 1),
        ("deadline", 0),
        ("incomplete", 0),
        ("other", 0),
    ] {
        let series = format!("connections_failed_total{{kind=\"{kind}\"}}");
        assert_eq!(sample(&exposition, &series), counted, "{kind}");
    }
    assert_eq!(sample(&exposition, "connections_rejected_total"), 0);

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    assert_eq!(
        events(&log),
        [
            "startup",
            "tls_loaded",
            "store_warning",
            "connection_dropped",
            "connection_dropped",
            "connection_dropped",
            "shutdown_started",
            "shutdown_complete"
        ]
    );
    // The three were cut at the same moment, so their lines come in any
    // order.
    let mut said = dropped(&log);
    said.sort_unstable();
    let this_host = Some("127.0.0.1");
    assert_eq!(
        said,
        [
            ("head_timeout", this_host),
            ("head_timeout", this_host),
            ("tls_handshake_timeout", this_host)
        ]
    );
}

/// Behind a trusted proxy the 64 are the requests in progress that the
/// proxy passes on for one client. The proxy's own connections are not
/// capped: they carry everybody's requests. That holds on each of the three
/// listeners, which take the same peers for proxies.
#[test]
fn one_client_behind_a_proxy_has_64_requests_in_progress_and_no_more() {
    const BEYOND: usize = 6;
    let _turn = many_connections();
    let mut settings = BOTH_LISTENERS.to_vec();
    settings.push(("ST_TRUSTED_PROXIES", "127.0.0.1"));
    let mut service = Service::start(&[], &settings);
    let redirect = address_in(&service.log[0], "redirect_listen");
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

    // On the two other listeners this host is the same proxy, and its
    // connections are not counted there either. Ten of them are open at
    // once on each, where a client has eight: on the listener that
    // redirects, and on the listener for the metrics, whose 16 places have
    // room for them. Each is taken before any of them has sent a word, and
    // each is served: one that had been turned away would have no answer.
    for (address, path, status) in [(redirect, "/s", 308), (metrics, "/metrics", 200)] {
        let mut open: Vec<TcpStream> = (0..10).map(|_| connect(address)).collect();
        let request = format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n");
        for connection in &mut open {
            connection.write_all(request.as_bytes()).unwrap();
        }
        for connection in &mut open {
            assert_eq!(read_reply(connection).status, status, "{path}");
        }
    }
    wait_for_sample(metrics, "connections_rejected_total", 9);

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
    // Those were requests, and each was answered. No connection was turned
    // away: the only peer of this service is its proxy.
    assert_eq!(dropped(&log), Vec::new());
}

// ---------------------------------------------------------------------------
// The store that a service starts with
// ---------------------------------------------------------------------------

/// A service that keeps its secrets in memory says so once, when it starts:
/// whoever runs it should know that a restart loses all of them. It says it
/// in its second line, before it serves anybody, and never again.
#[test]
fn the_memory_backend_says_once_at_its_start_that_a_restart_loses_everything() {
    let mut service = Service::start(&[], &[]);
    assert_eq!(service.log[0]["store"], "memory");
    assert_eq!(service.store_warnings(), ["lost_on_restart"]);

    let created = service.post("/api/v1/secrets", "application/octet-stream", &blob(64));
    assert_eq!(created.status, 201);
    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    let warnings = log.iter().filter(|line| line["event"] == "store_warning");
    assert_eq!(warnings.count(), 1);
    assert_eq!(log[1]["event"], "store_warning");
    assert_eq!(log[1]["reason"], "lost_on_restart");
    assert_eq!(log[1]["level"], "WARN");
    // The time, the level, the target, the event and the reason.
    assert_eq!(log[1].as_object().unwrap().len(), 5);
}

/// `check` reads the settings and connects to nothing: not to the server
/// of `ST_REDIS_URL` either, whether there is one or not. It shows where
/// the settings say the server is, and passes.
#[test]
fn check_connects_to_no_server() {
    // A server of the test's own, which would see whoever came.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let nobody_came = || {
        let came = listener.accept().map(|_| ());
        came.is_err_and(|none| none.kind() == io::ErrorKind::WouldBlock)
    };
    let url = format!("redis://app-{CANARY}:{CANARY}@{address}/0");
    let ended = run(&["check"], &[("ST_REDIS_URL", &url)]);
    assert_eq!(ended.stderr, "");
    assert_eq!(ended.code, Some(0));
    let lines = ended.stdout_lines();
    assert_eq!(lines.len(), 25);
    let shown = format!("ST_REDIS_URL=redis://{address} (env)");
    assert!(lines.contains(&shown.as_str()), "{}", ended.stdout);
    assert_eq!(lines[23], "storage backend: redis");
    assert_holds_none(&ended.stdout, &[canary()]);
    assert!(nobody_came());

    // And where nothing listens, which port 0 is on every system, it
    // neither waits for a server nor misses one.
    let nowhere = format!("redis://app-{CANARY}:{CANARY}@127.0.0.1:0");
    let ended = run(&["check"], &[("ST_REDIS_URL", &nowhere)]);
    assert_eq!((ended.code, ended.stderr.as_str()), (Some(0), ""));
    assert!(ended.took < START_UP_WAIT / 2, "{:?}", ended.took);
    let lines = ended.stdout_lines();
    assert!(lines.contains(&"ST_REDIS_URL=redis://127.0.0.1:0 (env)"));
    assert_holds_none(&ended.stdout, &[canary()]);
}

/// A file of authorities that the settings name and that holds none is a
/// mistake in the settings: `check` says so, and the service does not
/// start. Both name the setting of the file, say nothing of what is in the
/// file or where it is, and neither goes on to connect to a server that it
/// could not verify.
#[test]
fn a_file_of_authorities_that_cannot_be_used_stops_check_and_the_service() {
    let scratch = Scratch::new();
    let missing = format!("{}/no-such-file.pem", scratch.path());
    let no_pem = scratch.write("no-pem.pem", &format!("{CANARY} and nothing else\n"));
    let only_a_key = scratch.write("only-a-key.pem", &Identity::new().key_pem());
    let damaged = scratch.write(
        "damaged.pem",
        &format!("-----BEGIN CERTIFICATE-----\n{CANARY}*\n-----END CERTIFICATE-----\n"),
    );
    // A server of the test's own, which would see whoever came.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let nobody_came = || {
        let came = listener.accept().map(|_| ());
        came.is_err_and(|none| none.kind() == io::ErrorKind::WouldBlock)
    };
    let url = format!("rediss://app-{CANARY}:{CANARY}@{address}");
    let unreadable = "the file cannot be read: it is missing, it is not a regular file \
                      (a directory, a pipe or a device), or this user may not read it";
    let cases = [
        (missing.as_str(), unreadable),
        (scratch.path(), unreadable),
        (no_pem.as_str(), "the file holds no certificate"),
        (only_a_key.as_str(), "the file holds no certificate"),
        (damaged.as_str(), "the file is damaged: it is not valid PEM"),
    ];
    let kept_out = [canary(), scratch.tag()];
    for (file, reason) in cases {
        // Were the service to start after all, it would take a port that
        // the system picks, and be ended by this test when its patience is
        // over.
        let environment = [
            ("ST_LISTEN", "127.0.0.1:0"),
            ("ST_REDIS_URL", url.as_str()),
            ("ST_REDIS_CA_FILE", file),
        ];
        let checked = run(&["check"], &environment);
        assert_eq!(checked.code, Some(2), "{reason}");
        assert_eq!(checked.stdout, "");
        assert_eq!(checked.stderr, format!("ST_REDIS_CA_FILE: {reason}\n"));

        let served = run(&[], &environment);
        assert_eq!(served.code, Some(2), "{reason}");
        assert_eq!(served.stderr, "");
        let log = served.log();
        assert_eq!(events(&log), ["config_error"]);
        assert_eq!(log[0]["level"], "ERROR");
        assert_eq!(log[0]["key"], "ST_REDIS_CA_FILE");
        assert_eq!(log[0]["reason"], reason);
        assert_eq!(log[0].get("line"), None);
        // Refused, and not waited for.
        assert!(served.took < START_UP_WAIT / 2, "{:?}", served.took);

        for output in [&checked.stderr, &served.stdout] {
            assert_holds_none(output, &kept_out);
        }
        assert!(nobody_came());
    }

    // A file that holds an authority passes, and `check` shows where it is
    // and nothing of what is in it. It still connects to nothing.
    let authority = Identity::new();
    let good = scratch.write("ca.pem", &authority.cert_pem());
    let environment = [
        ("ST_REDIS_URL", url.as_str()),
        ("ST_REDIS_CA_FILE", good.as_str()),
    ];
    let checked = run(&["check"], &environment);
    assert_eq!(checked.stderr, "");
    assert_eq!(checked.code, Some(0));
    let lines = checked.stdout_lines();
    assert!(lines.contains(&format!("ST_REDIS_URL=rediss://{address} (env)").as_str()));
    assert!(lines.contains(&format!("ST_REDIS_CA_FILE={good} (env)").as_str()));
    assert_holds_none(&checked.stdout, &authority.hidden("the authority's"));
    assert_holds_none(&checked.stdout, &[canary()]);
    assert!(nobody_came());
}

/// A URL that the settings take and the client library does not: the
/// address that is every address. That is a mistake in the settings as
/// well, for `check` and for the service.
#[test]
fn a_redis_url_that_the_client_library_does_not_take_stops_check_and_the_service() {
    let reason = "the client library does not take this URL: the host must not be 0.0.0.0 or ::, \
                  and the user name and the password must be UTF-8 once their percent-encoding \
                  is undone";
    for url in [
        format!("redis://app-{CANARY}:{CANARY}@0.0.0.0:6379"),
        format!("redis://app-{CANARY}:{CANARY}@[::]:6379"),
        format!("redis://app-{CANARY}:%ff{CANARY}@127.0.0.1:0"),
    ] {
        let environment = [("ST_LISTEN", "127.0.0.1:0"), ("ST_REDIS_URL", url.as_str())];
        let checked = run(&["check"], &environment);
        assert_eq!(checked.code, Some(2));
        assert_eq!(checked.stdout, "");
        assert_eq!(checked.stderr, format!("ST_REDIS_URL: {reason}\n"));

        let served = run(&[], &environment);
        assert_eq!(served.code, Some(2));
        assert_eq!(served.stderr, "");
        let log = served.log();
        assert_eq!(events(&log), ["config_error"]);
        assert_eq!(log[0]["key"], "ST_REDIS_URL");
        assert_eq!(log[0]["reason"], reason);
        for output in [&checked.stderr, &served.stdout] {
            assert_holds_none(output, &[canary()]);
        }
    }
}

/// Where nothing listens, the service waits for its server for thirty
/// seconds, in case the server is only late, and then ends with exit code
/// 1 and one line that says so: a failure at run time, after which a
/// supervisor tries again. Nothing was served, so nothing is in the log.
///
/// This test takes the thirty seconds that it is about.
#[test]
fn a_server_that_is_not_there_is_waited_for_for_thirty_seconds_and_then_given_up() {
    // Port 0 is the one port that nothing can listen on, on any system.
    let url = format!("redis://app-{CANARY}:{CANARY}@127.0.0.1:0");
    let ended = run(&[], &[("ST_LISTEN", "127.0.0.1:0"), ("ST_REDIS_URL", &url)]);
    assert!(ended.took >= START_UP_WAIT, "{:?}", ended.took);
    // And not much longer: the wait has an end, and the process ends at it.
    assert!(
        ended.took < START_UP_WAIT + START_UP_WAIT / 2,
        "{:?}",
        ended.took
    );
    assert_eq!(START_UP_WAIT, Duration::from_secs(30));
    assert_eq!(ended.code, Some(1));
    assert_eq!(ended.stdout, "");
    assert_eq!(
        ended.stderr,
        "cannot start: the server of ST_REDIS_URL did not answer for 30 seconds: it is not \
         there or cannot be reached, its certificate is not accepted, it closes every new \
         connection, as a server does that has no place left for another client (maxclients), \
         or it is still loading its data (last failure: connection)\n"
    );
    assert_holds_none(&ended.stderr, &[canary()]);
}

/// A server of a test's own that answers whatever it is sent with `answer`,
/// and tells the test each time that it was asked. What is returned is the
/// setting `ST_REDIS_URL` of a service that has this server for its store,
/// and where the telling arrives.
fn a_server_that_only_says(answer: &'static [u8]) -> (String, mpsc::Receiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("redis://{}", listener.local_addr().unwrap());
    let (asked, was_asked) = mpsc::channel();
    thread::spawn(move || {
        for connection in listener.incoming() {
            let mut connection = connection.unwrap();
            let mut command = [0_u8; 1024];
            // An error is the end of the process at the other end.
            while connection.read(&mut command).is_ok_and(|len| len > 0) {
                // An error is a test that is over.
                if asked.send(()).is_err() {
                    return;
                }
                if connection.write_all(answer).is_err() {
                    break;
                }
            }
        }
    });
    (url, was_asked)
}

/// A server that refuses the service at its start is no server to wait
/// for: the service ends at once, with exit code 2 and the one line that
/// names the setting and the check, and with nothing of the URL in it. The
/// same settings would be refused again, so a supervisor must not start
/// them again.
///
/// The server here is the test's own, and says to everything that it wants
/// a login first, which the URL has none of.
#[test]
fn a_server_that_refuses_the_service_at_its_start_ends_it_at_once_with_exit_code_2() {
    let (url, was_asked) = a_server_that_only_says(b"-NOAUTH Authentication required.\r\n");
    let ended = run(&[], &[("ST_LISTEN", "127.0.0.1:0"), ("ST_REDIS_URL", &url)]);
    assert!(ended.took < START_UP_WAIT / 2, "{:?}", ended.took);
    assert_eq!(ended.code, Some(2));
    assert_eq!(ended.stderr, "");
    let log = ended.log();
    assert_eq!(events(&log), ["config_error"]);
    assert_eq!(log[0]["level"], "ERROR");
    assert_eq!(log[0]["key"], "ST_REDIS_URL");
    assert_eq!(log[0]["reason"], REFUSED_AT_CONNECT);
    // The address of the server is the one part of the URL that this test
    // has to itself.
    let address = url.strip_prefix("redis://").unwrap();
    assert!(!ended.stdout.contains(address), "{}", ended.stdout);
    // It was asked once, and not again and again.
    assert_eq!(was_asked.try_iter().count(), 1);
}

/// A server that fails a check of the start without refusing anything has
/// failed, and nobody's settings are at fault for that: the service ends
/// with exit code 1 and one line that names the check and the kind of the
/// failure, and a supervisor tries again.
///
/// The server here is the test's own, and says to everything what a
/// server says to a ping. That passes the greeting of a connection without
/// a login, which is a ping, and the first check, and is no answer to the
/// second.
#[test]
fn a_server_that_fails_a_check_of_the_start_ends_the_service_with_exit_code_1() {
    let (url, was_asked) = a_server_that_only_says(b"+PONG\r\n");
    let ended = run(&[], &[("ST_LISTEN", "127.0.0.1:0"), ("ST_REDIS_URL", &url)]);
    assert!(ended.took < START_UP_WAIT / 2, "{:?}", ended.took);
    assert_eq!(ended.code, Some(1));
    assert_eq!(ended.stdout, "");
    assert_eq!(
        ended.stderr,
        "cannot start: the server of ST_REDIS_URL failed the check at start-up (INFO memory): \
         protocol\n"
    );
    // The ping that greets, the ping of the first check and the question
    // for the limit, and nothing after it.
    assert_eq!(was_asked.try_iter().count(), 3);
}

/// A server that is there, and says for all of the thirty seconds that it
/// is not ready, is given up like one that is not there: with exit code 1,
/// after which a supervisor tries again. The line says what kind of an
/// answer the service had. Nothing of what keeps a server from being
/// reached is the reason then, and the line names none of it.
///
/// The server here is the test's own, and says to everything that it is
/// still loading its data. It is asked again and again, with half a second
/// in between: sixty times at the most.
///
/// This test takes the thirty seconds that it is about.
#[test]
fn a_server_that_is_not_ready_for_thirty_seconds_is_given_up_in_a_line_of_its_own() {
    let loading = b"-LOADING the server is loading the dataset in memory\r\n";
    let (url, was_asked) = a_server_that_only_says(loading);
    let ended = run(&[], &[("ST_LISTEN", "127.0.0.1:0"), ("ST_REDIS_URL", &url)]);
    assert!(ended.took >= START_UP_WAIT, "{:?}", ended.took);
    assert!(
        ended.took < START_UP_WAIT + START_UP_WAIT / 2,
        "{:?}",
        ended.took
    );
    assert_eq!(ended.code, Some(1));
    assert_eq!(ended.stdout, "");
    assert_eq!(
        ended.stderr,
        "cannot start: the server of ST_REDIS_URL was not ready for 30 seconds: it is still \
         loading its data, it has no place left for another client (maxclients), or it answers \
         with another error that is no refusal (last failure: server)\n"
    );
    let asked = was_asked.try_iter().count();
    assert!((2..=60).contains(&asked), "{asked}");
}

/// What answers at the address of the settings and is no server of this
/// kind is given up in a line of its own as well: another service behind
/// the port, or a proxy that says in its own words that it has no server
/// to pass anything on to. It is asked for all of the thirty seconds, as a
/// proxy may be there before the server behind it is. Nothing that keeps a
/// server from answering is the reason then, and the line names none of
/// it.
///
/// The server here is the test's own, and says to everything what a web
/// server says to what is no request.
///
/// This test takes the thirty seconds that it is about.
#[test]
fn a_listener_that_is_no_server_of_this_kind_is_given_up_in_a_line_of_its_own() {
    let (url, was_asked) = a_server_that_only_says(b"HTTP/1.1 400 Bad Request\r\n\r\n");
    let ended = run(&[], &[("ST_LISTEN", "127.0.0.1:0"), ("ST_REDIS_URL", &url)]);
    assert!(ended.took >= START_UP_WAIT, "{:?}", ended.took);
    assert!(
        ended.took < START_UP_WAIT + START_UP_WAIT / 2,
        "{:?}",
        ended.took
    );
    assert_eq!(ended.code, Some(1));
    assert_eq!(ended.stdout, "");
    assert_eq!(
        ended.stderr,
        "cannot start: what answered at the address of ST_REDIS_URL for 30 seconds is no Redis \
         or Valkey server: it is another service, or a proxy that has no such server behind it \
         (last failure: protocol)\n"
    );
    let asked = was_asked.try_iter().count();
    assert!((2..=60).contains(&asked), "{asked}");
}

/// While a service waits for its server it serves nobody, and a SIGTERM
/// ends it on the spot, by the signal itself: there is nothing to finish,
/// and whoever stops a service that is still starting should not have to
/// wait for it.
///
/// The server here is the test's own. It answers every command by saying
/// that it is still loading its data, which is what the service waits out,
/// and it tells the test when it was asked: from then on the service is in
/// its wait.
#[test]
fn a_sigterm_during_the_wait_for_a_server_ends_the_process_on_the_spot() {
    let loading = b"-LOADING the server is loading the dataset in memory\r\n";
    let (url, was_asked) = a_server_that_only_says(loading);
    let environment = [("ST_LISTEN", "127.0.0.1:0"), ("ST_REDIS_URL", url.as_str())];
    let mut child = command(&[], &environment).spawn().unwrap();
    let stdout = collect(child.stdout.take().unwrap());
    let stderr = collect(child.stderr.take().unwrap());
    was_asked
        .recv_timeout(PATIENCE)
        .expect("the service asks its server");
    let asked_to_stop = Instant::now();
    let sent = Command::new("kill")
        .arg("-TERM")
        .arg(child.id().to_string())
        .status()
        .unwrap();
    assert!(sent.success());
    let status = wait(&mut child);
    // Ended by the signal, not by a handler that took it and then waited
    // for the server all the same.
    assert_eq!(status.code(), None);
    assert_eq!(status.signal(), Some(15));
    assert!(asked_to_stop.elapsed() < START_UP_WAIT / 2);
    assert_eq!(stdout.join().unwrap(), "");
    assert_eq!(stderr.join().unwrap(), "");
}

// ---------------------------------------------------------------------------
// The Redis backend: the service on a server of the tests' own
// ---------------------------------------------------------------------------

/// What a server of the tests' own calls itself, and what it calls itself
/// when it was started anew: a run id of forty hex characters, as a server
/// draws one for itself at every start.
const FIRST_RUN: &str = "5f0c3a9e7b1d4826a0c5e9f3b7d1a4c8e2f6b0d3";
const SECOND_RUN: &str = "a8d2f6b0c4e81357f9b3d7a1c5e90264b8f2d6a0";

/// What a server of the tests' own holds, how it is set up, and what it
/// was sent.
struct Kept {
    /// The values by their keys, each a counter and a blob.
    items: HashMap<Vec<u8>, Vec<u8>>,
    /// The names of the commands that it was sent. An `INFO` is named with
    /// the part of what a server says of itself that it asks for.
    received: Vec<String>,
    run_id: &'static str,
    /// Its rule for snapshots. None at all is a server that takes none.
    save: &'static str,
    /// How often it was started. A connection that it took in an earlier
    /// start is one that it has no more.
    starts: usize,
    /// Whether it carries the next take out and never answers it.
    silent_at_the_next_take: bool,
    /// Whether it carries the next take out and keeps its answer back.
    holds_at_the_next_take: bool,
    /// Whether it is keeping an answer back, until it is told to let go.
    holding: bool,
}

/// A server of the tests' own that does what a Redis or Valkey server does
/// as far as the service asks: it stores, hands out as the take script
/// does, deletes, and answers for itself as a server does that is set up as
/// the reference stack sets its own up, on this host and without a login.
///
/// It is no such server. What it shows is what the service makes of what a
/// server does, and it can be made to do what a real one does not do when
/// a test would like it to: to be started anew, to keep an answer back for
/// as long as the test says, and to fall silent.
struct OwnServer {
    address: SocketAddr,
    kept: Arc<Mutex<Kept>>,
}

impl OwnServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let kept = Arc::new(Mutex::new(Kept {
            items: HashMap::new(),
            received: Vec::new(),
            run_id: FIRST_RUN,
            save: "",
            starts: 1,
            silent_at_the_next_take: false,
            holds_at_the_next_take: false,
            holding: false,
        }));
        thread::spawn({
            let kept = Arc::clone(&kept);
            move || {
                for connection in listener.incoming() {
                    let (connection, kept) = (connection.unwrap(), Arc::clone(&kept));
                    thread::spawn(move || Self::serve(connection, &kept));
                }
            }
        });
        Self { address, kept }
    }

    /// The setting `ST_REDIS_URL` of a service that has this server for
    /// its store.
    fn url(&self) -> String {
        format!("redis://{}", self.address)
    }

    /// One connection, to its end.
    fn serve(mut connection: TcpStream, kept: &Mutex<Kept>) {
        let taken_in = kept.lock().unwrap().starts;
        let mut commands = BufReader::new(connection.try_clone().unwrap());
        while let Some(command) = Self::command(&mut commands) {
            let answer = {
                let mut kept = kept.lock().unwrap();
                // A server that was started anew has none of the
                // connections that it had: what is sent on one of them
                // finds it closed.
                if kept.starts != taken_in {
                    return;
                }
                Self::answer(&mut kept, &command)
            };
            // An answer that is kept back waits here until the test lets
            // go, and whoever waits for it waits that long.
            while kept.lock().unwrap().holding {
                thread::sleep(Duration::from_millis(5));
            }
            // Without an answer the connection stays as it is, and
            // whoever waits on it waits in vain.
            if let Some(answer) = answer
                && connection.write_all(&answer).is_err()
            {
                return;
            }
        }
    }

    /// The number behind the character `sign` in the next line.
    fn number(commands: &mut BufReader<TcpStream>, sign: u8) -> Option<usize> {
        let mut line = Vec::new();
        commands.read_until(b'\n', &mut line).ok()?;
        let digits = line.strip_prefix(&[sign])?.strip_suffix(b"\r\n")?;
        std::str::from_utf8(digits).ok()?.parse().ok()
    }

    /// The next command, as a client sends one: an array of bulk strings.
    /// `None` at the end of the connection.
    fn command(commands: &mut BufReader<TcpStream>) -> Option<Vec<Vec<u8>>> {
        let mut words = Vec::new();
        for _ in 0..Self::number(commands, b'*')? {
            let mut word = vec![0; Self::number(commands, b'$')? + 2];
            commands.read_exact(&mut word).ok()?;
            word.truncate(word.len() - 2);
            words.push(word);
        }
        Some(words)
    }

    /// What the server answers to `command`, and does for it. `None` is
    /// no answer at all.
    fn answer(kept: &mut Kept, command: &[Vec<u8>]) -> Option<Vec<u8>> {
        let word = |at: usize| String::from_utf8_lossy(&command[at]).into_owned();
        let bulk = |text: &str| format!("${}\r\n{text}\r\n", text.len()).into_bytes();
        let name = word(0).to_ascii_uppercase();
        kept.received.push(match name.as_str() {
            "INFO" => format!("INFO {}", word(1)),
            _ => name.clone(),
        });
        let answer = match name.as_str() {
            "PING" => b"+PONG\r\n".to_vec(),
            "INFO" => match word(1).as_str() {
                "memory" => {
                    bulk("# Memory\r\nmaxmemory:268435456\r\nmaxmemory_policy:noeviction\r\n")
                }
                "server" => {
                    let run_id = kept.run_id;
                    bulk(&format!("# Server\r\nrun_id:{run_id}\r\ntcp_port:6379\r\n"))
                }
                _ => bulk("# Replication\r\nrole:master\r\nconnected_slaves:0\r\n"),
            },
            // Each setting that it is asked for by name.
            "CONFIG" => {
                let settings = [
                    ("save", kept.save),
                    ("appendonly", "no"),
                    ("appendfsync", "everysec"),
                    ("no-appendfsync-on-rewrite", "no"),
                    ("shutdown-on-sigterm", "default"),
                    ("shutdown-on-sigint", "default"),
                ];
                let asked_for =
                    |name: &str| command[2..].iter().any(|asked| asked == name.as_bytes());
                let mut pairs = Vec::new();
                for (name, value) in settings {
                    if asked_for(name) {
                        pairs.extend([bulk(name), bulk(value)]);
                    }
                }
                [format!("*{}\r\n", pairs.len()).into_bytes(), pairs.concat()].concat()
            }
            "SET" if kept.items.contains_key(&command[1]) => b"$-1\r\n".to_vec(),
            "SET" => {
                kept.items.insert(command[1].clone(), command[2].clone());
                b"+OK\r\n".to_vec()
            }
            "EVAL" => {
                let taken = Self::take(kept, &command[3]);
                if std::mem::take(&mut kept.silent_at_the_next_take) {
                    return None;
                }
                kept.holding |= std::mem::take(&mut kept.holds_at_the_next_take);
                taken
            }
            "DEL" => match kept.items.remove(&command[1]) {
                Some(_) => b":1\r\n".to_vec(),
                None => b":0\r\n".to_vec(),
            },
            _ => b"-ERR unknown command\r\n".to_vec(),
        };
        Some(answer)
    }

    /// What the take script does to the item under `key`, and answers.
    fn take(kept: &mut Kept, key: &[u8]) -> Vec<u8> {
        let Some(value) = kept.items.get_mut(key) else {
            return b"$-1\r\n".to_vec();
        };
        let mut answer = format!("*2\r\n${}\r\n", value.len()).into_bytes();
        answer.extend_from_slice(value);
        answer.extend_from_slice(b"\r\n:299990\r\n");
        match value[0] {
            1 => drop(kept.items.remove(key)),
            255 => {}
            _ => value[0] -= 1,
        }
        answer
    }

    /// Starts the server anew, under another name of its own and with
    /// `save` as its rule for snapshots: it holds nothing any more, and
    /// has none of the connections that it had.
    fn restart(&self, run_id: &'static str, save: &'static str) {
        let mut kept = self.kept.lock().unwrap();
        kept.items.clear();
        kept.run_id = run_id;
        kept.save = save;
        kept.starts += 1;
    }

    /// The next take is carried out, and never answered.
    fn fall_silent_at_the_next_take(&self) {
        self.kept.lock().unwrap().silent_at_the_next_take = true;
    }

    /// The next take is carried out, and its answer is kept back until
    /// [`OwnServer::let_go`]: when the command has arrived, the answer is
    /// being kept.
    fn hold_the_answer_to_the_next_take(&self) {
        self.kept.lock().unwrap().holds_at_the_next_take = true;
    }

    fn let_go(&self) {
        self.kept.lock().unwrap().holding = false;
    }

    /// How many commands of this name the server was sent.
    fn sent(&self, name: &str) -> usize {
        let kept = self.kept.lock().unwrap();
        kept.received.iter().filter(|sent| *sent == name).count()
    }

    /// Waits until the server was sent `count` commands of this name.
    fn wait_until_sent(&self, name: &str, count: usize) {
        let deadline = Instant::now() + PATIENCE;
        while self.sent(name) < count {
            assert!(Instant::now() < deadline, "{name} was not sent");
            thread::sleep(Duration::from_millis(5));
        }
    }
}

/// A restart of the store's server takes every secret that was waiting with
/// it, where the server keeps nothing on disk, and all that the service
/// sees of it is a connection that was lost. So the service asks the server
/// behind every new connection who it is and how it is set up. A server
/// that was started anew is said in the log, once, and counted, and so is
/// what its settings have come to be since the service started.
///
/// The server here is the test's own. Nobody tells the service that it was
/// started anew: its next ping finds the connection gone, and the one after
/// that, five seconds later, has a new one.
///
/// This test takes the five to ten seconds of those two pings.
#[test]
fn a_restart_of_the_store_server_is_said_once_in_the_log_and_counted() {
    let server = OwnServer::start();
    let url = server.url();
    let settings = [
        ("ST_REDIS_URL", url.as_str()),
        ("ST_METRICS_LISTEN", "127.0.0.1:0"),
    ];
    let mut service = Service::start(&[], &settings);
    let metrics = address_in(&service.log[0], "metrics_listen");
    let restarts = || {
        let exposition = String::from_utf8(get(metrics, "/metrics").body).unwrap();
        sample(&exposition, "store_server_restarts_total")
    };
    // A server on this host that writes nothing to disk and stands alone.
    assert_eq!(service.store_warnings(), [] as [&str; 0]);
    let secret = blob(512);
    let id = create(&service, "?reads=2", &secret);
    assert!(reveal(&service, &id).body == secret);
    // The first ping of the service, and the questions behind it to the
    // last, which the checks at the start have asked once before: the
    // service knows by now who its server is, and that is news to nobody.
    server.wait_until_sent("INFO replication", 2);
    assert_eq!(server.sent("INFO server"), 1);
    assert_eq!(restarts(), 0);

    server.restart(SECOND_RUN, "900 1");
    let said = service.wait_for("store_warning");
    assert_eq!(said["reason"], "server_restarted");
    assert_eq!(said["level"], "WARN");
    // The time, the level, the target, the event and the reason.
    assert_eq!(said.as_object().unwrap().len(), 5);
    let said = service.wait_for("store_warning");
    assert_eq!(said["reason"], "persistence_can_restore");
    assert_eq!(restarts(), 1);
    // The secret went with the server that held it, and the service goes
    // on with the one that is there.
    assert_eq!(reveal(&service, &id).status, 404);
    assert_eq!(service.get("/readyz").status, 200);
    let again = create(&service, "", &secret);
    assert!(reveal(&service, &again).body == secret);

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    // Each was said once, and what a server calls itself is in no line.
    let warnings = log.iter().filter(|line| line["event"] == "store_warning");
    assert_eq!(warnings.count(), 2);
    let text: String = log.iter().map(Value::to_string).collect();
    assert!(!text.contains(FIRST_RUN) && !text.contains(SECOND_RUN));
    // The ping that found the connection gone is all that failed.
    let failed: Vec<&Value> = log.iter().filter(|line| line["level"] == "ERROR").collect();
    assert_eq!(failed.len(), 1, "{:?}", events(&log));
    assert_eq!(failed[0]["event"], "store_error");
    assert_eq!(failed[0]["op"], "ping");
    assert_eq!(failed[0]["kind"], "connection");
}

/// A reveal whose client has left while it waited for its turn at the store
/// is not sent when its turn comes: its take would use the view up for
/// nobody, and the client's second attempt would find nothing. It leaves no
/// line but that of the request that was given up, because nothing has
/// failed and nothing was used.
///
/// The server here is the test's own. It carries the take of a first reveal
/// out and keeps the answer back. A second reveal waits behind that one for
/// its turn, and its client leaves. Then the answer is let go, and the turn
/// of the second take comes.
///
/// Nothing here waits for a time of the service to run out, and no two such
/// times are run against each other: the turn comes when the test says so.
/// The settings give a store operation thirty seconds, for its turn and for
/// its answer, which is what the test has for the second that it takes.
#[test]
fn a_reveal_whose_client_has_left_is_not_sent_when_its_turn_at_the_store_comes() {
    let server = OwnServer::start();
    let url = server.url();
    // Room in flight for two reveals at a time: each holds room for the
    // largest secret until its take has said how large its own is.
    let settings = [
        ("ST_REDIS_URL", url.as_str()),
        ("ST_MAX_SECRET_BYTES", "104857600"),
        ("ST_MAX_INFLIGHT_BYTES", "419430400"),
    ];
    let mut service = Service::start(&[], &settings);
    let (sent, kept) = (blob(1053), blob(2077));
    let on_its_way = create(&service, "?reads=1", &sent);
    let waiting = create(&service, "?reads=1", &kept);

    let takes_before = server.sent("EVAL");
    server.hold_the_answer_to_the_next_take();
    let ask_for = |id: &str| {
        let mut client = connect(service.address);
        let request = post_request(REVEAL, "application/json", id_body(id).as_bytes());
        client.write_all(&request).unwrap();
        client
    };
    let mut first = ask_for(&on_its_way);
    server.wait_until_sent("EVAL", takes_before + 1);
    // The second one waits for the turn that the first one has. Nothing
    // shows from outside that it does, so it is given a moment to get
    // there. Then its client leaves, and the service gives its request up.
    let second = ask_for(&waiting);
    thread::sleep(Duration::from_secs(1));
    drop(second);
    service.wait_until("the line of the reveal that was given up", |line| {
        line["route"] == REVEAL && line["error"] == "cancelled"
    });

    // The first client has its secret, and the turn of the second take
    // comes.
    server.let_go();
    let revealed = read_reply(&mut first);
    assert_eq!(revealed.status, 200);
    assert!(revealed.body == sent);
    // It was not sent: whoever asks for its secret next, and waits, is
    // handed it. That take has its turn behind the one that was not sent.
    let revealed = reveal(&service, &waiting);
    assert_eq!(revealed.status, 200);
    assert!(revealed.body == kept);
    // Two takes reached the server: the first one, and this last one.
    assert_eq!(server.sent("EVAL"), takes_before + 2);

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    let log = without_the_monitor(&log);
    let count = |event: &str| log.iter().filter(|line| line["event"] == event).count();
    // The take that was not sent has no line of its own: not that of a
    // store that failed, and not that of a read.
    assert_eq!(count("store_error"), 0);
    assert_eq!(count("store_unanswered"), 0);
    assert_eq!(count("reveal_miss"), 0);
    // The two reads that the server carried out, each for a client that
    // was there.
    let read: Vec<&&Value> = log
        .iter()
        .filter(|line| line["event"] == "secret_revealed")
        .collect();
    assert_eq!(read.len(), 2);
    for line in read {
        assert_eq!(line["delivered"], true);
    }
}

/// A create whose client has left while it waited for its turn at the store
/// is not sent either when its turn comes: nobody is left to be told the id
/// of what it would store. Nothing has failed, so it leaves no line but
/// that of the request that was given up, and it gives back what the upload
/// held, as every create does that stored nothing: here that is all that
/// its client may upload in an hour.
///
/// The server here is the test's own. It keeps the answer to the take of a
/// reveal back, the create waits behind that take for its turn, and its
/// client leaves. Then the answer is let go, and the turn of the create
/// comes.
///
/// With these settings a store operation has five seconds, for its turn and
/// for its answer. The test takes one of them.
#[test]
fn a_create_whose_client_has_left_is_not_sent_when_its_turn_at_the_store_comes() {
    const CREATE: &str = "/api/v1/secrets";
    const UPLOADING: &str = "inflight_bytes{direction=\"upload\"}";
    let server = OwnServer::start();
    let url = server.url();
    // An upload counts as 64 KiB at the least against what its client may
    // upload in an hour, and with these settings an hour has no more.
    let settings = [
        ("ST_REDIS_URL", url.as_str()),
        ("ST_MAX_SECRET_BYTES", "65536"),
        ("ST_UPLOAD_BYTES_PER_HOUR", "65536"),
        ("ST_METRICS_LISTEN", "127.0.0.1:0"),
    ];
    let mut service = Service::start(&[], &settings);
    let metrics = address_in(&service.log[0], "metrics_listen");
    let secret = blob(1053);

    // A reveal of a secret that is not there: its take has the turn.
    let (takes_before, puts_before) = (server.sent("EVAL"), server.sent("SET"));
    server.hold_the_answer_to_the_next_take();
    let mut first = connect(service.address);
    let nothing = id_body(&"0".repeat(32));
    let request = post_request(REVEAL, "application/json", nothing.as_bytes());
    first.write_all(&request).unwrap();
    server.wait_until_sent("EVAL", takes_before + 1);
    // The create waits for the turn that the take has. Nothing shows from
    // outside that it does, so it is given a moment to get there. Then its
    // client leaves, and the service gives its request up.
    let mut second = connect(service.address);
    let request = post_request(CREATE, "application/octet-stream", &secret);
    second.write_all(&request).unwrap();
    thread::sleep(Duration::from_secs(1));
    drop(second);
    service.wait_until("the line of the create that was given up", |line| {
        line["route"] == CREATE && line["error"] == "cancelled"
    });

    // The reveal is answered, and the turn of the create comes.
    server.let_go();
    assert_eq!(read_reply(&mut first).status, 404);
    // It was not sent, and it gives back what it held: what it had taken
    // of its client's uploads of the hour, which was all of them, and then
    // its room in flight. The next create needs the whole hour again, and
    // is stored.
    wait_for_sample(metrics, UPLOADING, 0);
    let stored = create(&service, "?reads=1", &secret);
    assert_eq!(server.sent("SET"), puts_before + 1);
    assert!(reveal(&service, &stored).body == secret);

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    let log = without_the_monitor(&log);
    let count = |event: &str| log.iter().filter(|line| line["event"] == event).count();
    // The create that was not sent has no line of its own: not that of a
    // store that failed, and not that of a secret.
    assert_eq!(count("store_error"), 0);
    assert_eq!(count("store_unanswered"), 0);
    assert_eq!(count("rate_limited"), 0);
    let created: Vec<&&Value> = log
        .iter()
        .filter(|line| line["event"] == "secret_created")
        .collect();
    assert_eq!(created.len(), 1);
    assert_eq!(created[0]["delivered"], true);
}

/// A reveal whose take was sent, and never answered, is told that the store
/// is not available without the invitation to try again that this answer
/// carries otherwise: nothing says what became of the take, and its view
/// may be used. The line that says so is the record of that, and it names
/// the request and its client.
///
/// The server here is the test's own. It carries the take out and never
/// answers it.
///
/// This test takes the five seconds that the service gives its store for an
/// answer.
#[test]
fn a_reveal_whose_take_is_never_answered_is_not_invited_to_try_again() {
    let server = OwnServer::start();
    let url = server.url();
    // With the smallest secrets that the settings take, an operation of
    // the store has five seconds and no more.
    let settings = [
        ("ST_REDIS_URL", url.as_str()),
        ("ST_MAX_SECRET_BYTES", "65536"),
    ];
    let mut service = Service::start(&[], &settings);
    let id = create(&service, "?reads=1", &blob(1053));
    let item = service.wait_for("secret_created")["item"].clone();

    let takes_before = server.sent("EVAL");
    server.fall_silent_at_the_next_take();
    // The client is told when the time of its take is over. Nothing says
    // what became of the take, so nothing invites a second one.
    let unanswered = reveal(&service, &id);
    assert_eq!(unanswered.status, 503);
    assert_eq!(unanswered.body, br#"{"error":"unavailable"}"#);
    assert_eq!(unanswered.header("retry-after"), None);
    let lost = service.wait_for("store_unanswered");
    assert_eq!(
        (&lost["op"], &lost["kind"]),
        (&"take".into(), &"timeout".into())
    );
    assert_eq!(lost["item"], item);
    // The view may be used, and the line says who asked for it: the
    // request that was just answered, and its client.
    assert_eq!(
        lost["request_id"],
        unanswered.header("x-request-id").unwrap()
    );
    assert_eq!(lost["client"], "127.0.0.1");

    // The take was carried out, and its secret is gone.
    assert_eq!(reveal(&service, &id).status, 404);
    // Each of the two takes reached the server once.
    assert_eq!(server.sent("EVAL"), takes_before + 2);

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    let log = without_the_monitor(&log);
    let count = |event: &str| log.iter().filter(|line| line["event"] == event).count();
    assert_eq!(count("store_error"), 0);
    assert_eq!(count("store_unanswered"), 1);
    assert_eq!(count("reveal_miss"), 1);
    assert_eq!(count("secret_revealed"), 0);
}

/// A take that the server was sent, and has not answered when the process
/// ends, is cut with the process. The line that it leaves says that nothing
/// is known of it, and it says who asked for it: the request, by the id of
/// that request's own line, and its client. That request is long gone by
/// then, and the line may be all that is ever known of a view that was used.
///
/// The server here is the test's own. It carries a take out and never
/// answers it, the client of the reveal goes away, and the service is told
/// to stop. The settings give a store operation thirty seconds for its
/// answer, so that it is the end of the process which cuts the take, after
/// the five seconds that it waits, and not the time of the take itself.
///
/// This test takes those five seconds.
#[test]
fn a_take_that_the_end_of_the_process_cuts_is_on_record_with_who_asked_for_it() {
    let server = OwnServer::start();
    let url = server.url();
    let settings = [
        ("ST_REDIS_URL", url.as_str()),
        ("ST_MAX_SECRET_BYTES", "104857600"),
        ("ST_MAX_INFLIGHT_BYTES", "209715200"),
    ];
    let mut service = Service::start(&[], &settings);
    let id = create(&service, "?reads=1", &blob(1053));
    let item = service.wait_for("secret_created")["item"].clone();

    let takes_before = server.sent("EVAL");
    server.fall_silent_at_the_next_take();
    let mut client = connect(service.address);
    let request = post_request(REVEAL, "application/json", id_body(&id).as_bytes());
    client.write_all(&request).unwrap();
    server.wait_until_sent("EVAL", takes_before + 1);
    // The client goes away, and the service gives its request up.
    drop(client);
    let given_up = service.wait_until("the line of the reveal that was given up", |line| {
        line["route"] == REVEAL && line["error"] == "cancelled"
    });

    let told_to_stop = Instant::now();
    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    let took = service.exited.unwrap().duration_since(told_to_stop);
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    // The take was waited for, for the time that the end of a process has
    // for it, and not until it would have been given up by itself.
    assert!(took >= WAIT_FOR_STORE_OPERATIONS, "{took:?}");
    assert!(took < Duration::from_secs(20), "{took:?}");
    let log = without_the_monitor(&log);
    let logged: Vec<&str> = log
        .iter()
        .map(|line| line["event"].as_str().unwrap())
        .collect();
    let end = logged.len() - 3;
    assert_eq!(
        logged[end..],
        ["shutdown_started", "store_unanswered", "shutdown_complete"]
    );
    let cut = log[end + 1];
    assert_eq!(cut["level"], "ERROR");
    assert_eq!(cut["op"], "take");
    assert_eq!(cut["kind"], "timeout");
    assert_eq!(cut["item"], item);
    assert_eq!(cut["request_id"], given_up["request_id"]);
    assert_eq!(cut["client"], "127.0.0.1");
    // The time, the level, the target and the event, and those five.
    assert_eq!(cut.as_object().unwrap().len(), 9);
    // The server was sent that one take, and nothing after it.
    assert_eq!(server.sent("EVAL"), takes_before + 1);
}

/// A reveal that still waits for its turn at the store when the service is
/// told to stop is not sent any more. Sent during the last seconds of the
/// process, its take would be carried out and cut before its answer came:
/// a read used up, and the secret handed to nobody. It ends at once as one
/// that was not carried out, with the line that says so, and its secret is
/// there for whoever asks the next process.
///
/// The server here is the test's own. It carries the take of a first reveal
/// out and keeps the answer back, a second reveal waits behind that one for
/// its turn, and the clients of both have gone away. The answer is kept
/// back until the line of the second take is there, and the settings give a
/// store operation thirty seconds for its turn: so nothing but the end of
/// the process has ended that take. Its turn has not come, and its time has
/// not run out.
///
/// This test takes the second that it gives the second reveal to get to
/// its place.
#[test]
fn a_reveal_that_still_waits_for_its_turn_at_the_store_is_not_sent_when_the_process_ends() {
    let server = OwnServer::start();
    let url = server.url();
    // Room in flight for two reveals at a time: each holds room for the
    // largest secret until its take has said how large its own is.
    let settings = [
        ("ST_REDIS_URL", url.as_str()),
        ("ST_MAX_SECRET_BYTES", "104857600"),
        ("ST_MAX_INFLIGHT_BYTES", "419430400"),
    ];
    let mut service = Service::start(&[], &settings);
    let (sent, kept) = (blob(1053), blob(2077));
    let on_its_way = create(&service, "?reads=1", &sent);
    let waiting = create(&service, "?reads=1", &kept);
    let created: Vec<Value> = (0..2)
        .map(|_| service.wait_for("secret_created")["item"].clone())
        .collect();

    let takes_before = server.sent("EVAL");
    server.hold_the_answer_to_the_next_take();
    let ask_for = |id: &str| {
        let mut client = connect(service.address);
        let request = post_request(REVEAL, "application/json", id_body(id).as_bytes());
        client.write_all(&request).unwrap();
        client
    };
    let first = ask_for(&on_its_way);
    server.wait_until_sent("EVAL", takes_before + 1);
    // The second one waits for the turn that the first one has. Nothing
    // shows from outside that it does, so it is given a moment to get
    // there.
    let second = ask_for(&waiting);
    thread::sleep(Duration::from_secs(1));
    // Both clients go away, and the service gives their requests up.
    drop((first, second));
    for _ in 0..2 {
        service.wait_until("the line of a reveal that was given up", |line| {
            line["route"] == REVEAL && line["error"] == "cancelled"
        });
    }

    service.signal("TERM");
    service.wait_for("shutdown_started");
    // At once, while the answer to the first take is still kept back.
    let never_sent = service.wait_until("the line of the take that was never sent", |line| {
        line["event"] == "store_error" && line["op"] == "take"
    });
    assert_eq!(never_sent["level"], "ERROR");
    assert_eq!(never_sent["kind"], "timeout");
    assert_eq!(never_sent["item"], created[1]);
    assert_eq!(server.sent("EVAL"), takes_before + 1);

    server.let_go();
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    assert_eq!(server.sent("EVAL"), takes_before + 1);
    // The one take that the server carried out is on record, as a read
    // that nobody received, and there is no other.
    let revealed: Vec<&Value> = log
        .iter()
        .filter(|line| line["event"] == "secret_revealed")
        .collect();
    assert_eq!(revealed.len(), 1);
    assert_eq!(revealed[0]["item"], created[0]);
    assert_eq!(revealed[0]["delivered"], false);
    assert_eq!(log[log.len() - 1]["event"], "shutdown_complete");

    // The secret of the reveal that waited has its read still.
    let mut service = Service::start(&[], &[("ST_REDIS_URL", url.as_str())]);
    assert_eq!(reveal(&service, &on_its_way).status, 404);
    let revealed = reveal(&service, &waiting);
    assert_eq!(revealed.status, 200);
    assert!(revealed.body == kept);
    service.signal("TERM");
    let (code, _, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
}

// ---------------------------------------------------------------------------
// The Redis backend: the server of the tests, and the ways to it
// ---------------------------------------------------------------------------

/// The variable that names the server of the Redis tests, as the user that
/// the service logs in as.
const SERVER: &str = "TEST_REDIS_URL";

/// The variable that names the same server for a user who may do anything.
const ADMINISTRATOR: &str = "TEST_REDIS_ADMIN_URL";

/// The URL that `variable` holds, or `None` where it is not set: then the
/// tests that asked for it have nothing to run against, and pass. That is
/// said once on stderr for each variable, and where `CI` is set it is a
/// failure, because a run that skipped these tests must not pass for a run
/// of them.
///
/// The URL holds a password. No message of a test repeats it.
fn url_of(variable: &'static str) -> Option<String> {
    static SAID: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

    if let Some(url) = std::env::var(variable).ok().filter(|url| !url.is_empty()) {
        return Some(url);
    }
    assert!(
        std::env::var_os("CI").is_none(),
        "{variable} is not set, and in CI the tests that need it must not be skipped"
    );
    let mut said = SAID.lock().unwrap_or_else(PoisonError::into_inner);
    if !said.contains(&variable) {
        said.push(variable);
        // Not through the macros that print: the test harness keeps their
        // output to itself for a test that passes, and this line is for
        // whoever reads the run.
        let _ = writeln!(
            io::stderr().lock(),
            "cli: {variable} is not set, so the tests that need it were skipped"
        );
    }
    None
}

/// The settings of the tests' server belong to every test that uses it. A
/// test that changes them, to see what the service makes of another limit
/// or of a server that persists, has the server to itself meanwhile: it
/// writes here, and every other test of the server reads.
static SETTINGS: RwLock<()> = RwLock::new(());

/// The turn of a test that takes the server as it is set up.
fn as_it_is() -> RwLockReadGuard<'static, ()> {
    // A test that failed while it had its turn is no reason for the others
    // to fail.
    SETTINGS.read().unwrap_or_else(PoisonError::into_inner)
}

/// `bytes` random bytes in hex: a name or a password that no other test,
/// and no other run, has.
fn random_hex(bytes: usize) -> String {
    let mut random = vec![0_u8; bytes];
    aws_lc_rs::rand::fill(&mut random).unwrap();
    hidden::hex(&random)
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

/// The parts of the URL of the tests' server, so that a test can name the
/// same server in another way: through a proxy of its own, with another
/// password, or as another user.
#[derive(Clone)]
struct Login {
    user: String,
    password: String,
    host: String,
    port: u16,
}

impl Login {
    /// The parts of `redis://[user[:password]@]host[:port]`. Nothing here
    /// shows the URL when it does not have that form.
    fn of(url: &str) -> Self {
        let rest = url.strip_prefix("redis://").expect(
            "these tests put a proxy of their own before the server and read what passes \
             through it, so TEST_REDIS_URL has to begin with redis://",
        );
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

    /// `user:password@`, or nothing for a server that asks for neither.
    fn credentials(&self) -> String {
        if self.user.is_empty() && self.password.is_empty() {
            String::new()
        } else {
            format!("{}:{}@", self.user, self.password)
        }
    }

    /// The setting `ST_REDIS_URL` of a service that is this user.
    fn url(&self) -> String {
        format!("redis://{}{}:{}", self.credentials(), self.host, self.port)
    }

    /// The same for a service that is to reach the server through what
    /// listens on `front`.
    fn through(&self, front: SocketAddr) -> String {
        format!("redis://{}{front}", self.credentials())
    }

    /// What a service that connects to this server has to warn of for
    /// where the server is: nothing if that is this host, and that its
    /// connection is not encrypted if it is another. This is the rule of
    /// the service, said a second time.
    fn warnings(&self) -> Vec<&'static str> {
        let host = self.host.trim_matches(['[', ']']);
        let here = match host.parse::<IpAddr>() {
            Ok(address) => address.to_canonical().is_loopback(),
            Err(_) => host.eq_ignore_ascii_case("localhost"),
        };
        if here { Vec::new() } else { vec!["plaintext"] }
    }
}

/// The server of the tests, or `None` where none is named.
fn server() -> Option<Login> {
    url_of(SERVER).map(|url| Login::of(&url))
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

/// Fails if `output` gives away the user name or the password of one of
/// `logins`, as it stands in a URL or as the server is told it.
///
/// What is long enough is looked for in every form that the shared search
/// knows, piece by piece. A name of a few characters is looked for as a
/// word of its own: a piece of it would be found in any text.
#[track_caller]
fn assert_names_no_login(output: &str, logins: &[&Login]) {
    let mut long = Vec::new();
    for login in logins {
        let parts = [
            ("the user name of a URL", &login.user),
            ("the password of a URL", &login.password),
        ];
        for (what, part) in parts {
            for form in [part.clone(), percent_decoded(part)] {
                if hidden::squeezed(&form).len() >= hidden::PIECE {
                    long.push(hidden::hidden(what, form.as_bytes()));
                } else if !form.is_empty() {
                    assert!(!holds_the_word(output, &form), "it holds {what}");
                }
            }
        }
    }
    assert_holds_none(output, &long);
}

/// A connection of the tests' own to their server, as the user who may do
/// anything. It arranges what a test needs, and does nothing else.
struct Administrator(redis::Connection);

impl Administrator {
    fn log_in() -> Option<Self> {
        let url = url_of(ADMINISTRATOR)?;
        // None of the library's errors is shown. Their texts can repeat
        // what they are about.
        let client = redis::Client::open(url.as_str())
            .unwrap_or_else(|_| panic!("{ADMINISTRATOR} should hold a URL"));
        let connection = client
            .get_connection_with_timeout(PATIENCE)
            .unwrap_or_else(|_| panic!("the tests' server should take the administrator's login"));
        connection.set_read_timeout(Some(PATIENCE)).unwrap();
        Some(Self(connection))
    }

    /// One command, of which only the first two words are ever shown, and
    /// its reply, which has to be a `T`.
    fn tell<T: redis::FromRedisValue>(&mut self, words: &[&str]) -> T {
        let mut command = redis::cmd(words[0]);
        command.arg(&words[1..]);
        command.query(&mut self.0).unwrap_or_else(|_| {
            panic!(
                "the tests' server refused its administrator: {} {}",
                words[0], words[1]
            )
        })
    }
}

/// The tests' server with settings of a test's own, for that test alone.
/// The settings are as they were when this is dropped, also when the test
/// has failed.
struct Rearranged {
    administrator: Administrator,
    /// What was changed, and what it was before.
    before: Vec<(String, String)>,
    _alone: RwLockWriteGuard<'static, ()>,
}

impl Rearranged {
    /// Takes the server for this test alone, and sets each of `settings`
    /// with `CONFIG SET`, in their order. `None` where the tests have no
    /// administrator.
    fn with(settings: &[(&str, &str)]) -> Option<Self> {
        // The turn first, and the login within it: the test that has the
        // server to itself just now may have left it no place for another
        // client.
        let alone = SETTINGS.write().unwrap_or_else(PoisonError::into_inner);
        let administrator = Administrator::log_in()?;
        let mut rearranged = Self {
            administrator,
            before: Vec::new(),
            _alone: alone,
        };
        for (name, value) in settings {
            rearranged.set(name, value);
        }
        Some(rearranged)
    }

    fn set(&mut self, name: &str, value: &str) {
        let was: Vec<String> = self.administrator.tell(&["CONFIG", "GET", name]);
        self.before.push((name.to_owned(), was[1].clone()));
        self.administrator
            .tell::<()>(&["CONFIG", "SET", name, value]);
    }
}

impl Drop for Rearranged {
    fn drop(&mut self) {
        // In the opposite order: what was set last depends on what was set
        // before it.
        for (name, value) in self.before.iter().rev() {
            let mut back = redis::cmd("CONFIG");
            back.arg("SET").arg(name).arg(value);
            // Not `tell`, which panics: this may run while a test fails.
            let _ = back.query::<()>(&mut self.administrator.0);
        }
    }
}

/// What the application's user may do in the reference stack
/// (`deploy/compose/init.sh`).
const APPLICATION: &str =
    "~st1:* resetchannels -@all +set +get +pttl +setrange +del +eval +ping +info +config|get";

/// The ACL file of the reference stack, as `deploy/compose/init.sh` writes
/// it, is two rules. The first switches the default user off and gives it
/// nothing: no password, no key and no command. Whoever reaches the store
/// without the application's login is that user, and can then do nothing.
/// The second makes the application's user, with the rules that the tests
/// of this file give their own users.
///
/// This is a rule about the text of the script. It starts no server: what
/// a server does with a stranger once it has loaded the file is not shown
/// here.
#[test]
fn the_acl_of_the_reference_stack_switches_the_default_user_off() {
    let script = include_str!("../deploy/compose/init.sh");
    // What the script sets a variable of that name to, wherever it does.
    let assigned = |name: &str| -> Vec<&str> {
        let assignment = format!("{name}=");
        let lines = script.lines();
        lines
            .filter_map(|line| line.strip_prefix(assignment.as_str()))
            .collect()
    };
    // Every line of the script, outside its comments, that names the
    // variable of the ACL file: where the variable is set, where the three
    // files are looked for, where a file that exists gets its mode back,
    // where the file is written, and where it is given its mode. So the
    // file is written in one place, by one `printf`, and no other line
    // that names the variable adds to it. A line that reached the file
    // under another name would not be seen here.
    let naming: Vec<&str> = script
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .filter(|line| line.starts_with("acl=") || line.contains("$acl") || line.contains("${acl"))
        .collect();
    let [set, looked_for, mode_kept, written, mode_given] = naming[..] else {
        panic!("the lines that name the ACL file: {naming:?}");
    };
    assert_eq!(set, "acl=$dir/users.acl");
    assert_eq!(
        looked_for,
        r#"for file in "$app_env" "$valkey_env" "$acl"; do"#
    );
    assert_eq!(mode_kept, r#"keep_mode 644 rw-r--r-- "$acl""#);
    assert_eq!(mode_given, r#"chmod 644 "$acl""#);
    let (format, values) = written
        .strip_prefix("printf '")
        .and_then(|rest| rest.split_once("' "))
        .expect("the ACL file is written by a printf with its format in single quotes");
    let rules: Vec<&str> = format.split("\\n").collect();
    assert_eq!(rules, ["user default off", "user %s on #%s %s", ""]);
    // The second rule is about another user than the first, and gives that
    // one the hash of a password and the rules of the application.
    assert_eq!(values, r#""$user" "$hash" "$rules" >"$acl""#);
    assert_eq!(assigned("user"), ["st-app"]);
    assert_eq!(assigned("rules"), [format!("'{APPLICATION}'")]);
}

/// The lines of the section `[name]` of a file that is written in sections,
/// as a unit of systemd and the manifest of this crate are: those under a
/// line that names the section, up to the next line that begins one. The
/// file is read with more tolerance than it is written with. Where it names
/// the section more than once, the lines of every such part are given, and
/// each line is given without the blanks at its ends.
fn section<'a>(text: &'a str, name: &str) -> Vec<&'a str> {
    let heading = format!("[{name}]");
    let mut within = false;
    let mut lines = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            within = line == heading;
        } else if within {
            lines.push(line);
        }
    }
    lines
}

/// The unit of the reference deployment lets the service write no core dump
/// and use no swap: either would put what the process holds on a disk. Each
/// of the two is set in the section of the service, once, so that no second
/// line of that name sets something else.
///
/// A second line is looked for in more forms than the file is written in:
/// under a further heading of that section, behind blanks, and with blanks
/// around its sign. Of the last, systemd.syntax(7) says that such blanks
/// are ignored (read, and not run); what systemd makes of the other two is
/// not asked.
///
/// Like the three tests after it, this is a rule about the text of a file.
/// It starts nothing: what systemd, Docker or Cargo makes of the lines is
/// not shown here.
#[test]
fn the_unit_of_the_reference_deployment_allows_no_core_dump_and_no_swap() {
    let unit = include_str!("../deploy/systemd/secrets-transfer.service");
    let service = section(unit, "Service");
    for (name, value) in [("LimitCORE", "0"), ("MemorySwapMax", "0")] {
        // What each line that sets `name` sets it to.
        let set = service.iter().filter_map(|line| {
            let (key, to) = line.split_once('=')?;
            (key.trim_end() == name).then_some(to.trim_start())
        });
        assert_eq!(set.collect::<Vec<_>>(), [value], "{name}");
    }
}

/// The Compose file of the reference stack, without its comments and its
/// empty lines.
fn compose_file() -> Vec<&'static str> {
    let file = include_str!("../deploy/compose/compose.yaml");
    let lines = file.lines().filter(|line| {
        let line = line.trim_start();
        !line.is_empty() && !line.starts_with('#')
    });
    lines.collect()
}

/// What stands under `key` in `lines` of the Compose file: the lines that
/// follow the line `key:` and are indented by two spaces more, without
/// those two spaces. So what is under a key can be asked for a key of its
/// own in the same way.
fn under<'a>(lines: &[&'a str], key: &str) -> Vec<&'a str> {
    let heading = format!("{key}:");
    let below = lines.iter().skip_while(|line| **line != heading).skip(1);
    below.map_while(|line| line.strip_prefix("  ")).collect()
}

/// Every service of the reference stack has a limit for its memory and the
/// same limit for memory and swap together, which leaves it no swap, and
/// may write no core dump: neither a shortage of memory nor a crash puts
/// what the stack holds on the host's disk.
#[test]
fn every_service_of_the_reference_stack_has_no_swap_and_no_core_dump() {
    let services = under(&compose_file(), "services");
    for name in ["caddy", "app", "valkey"] {
        let service = under(&services, name);
        // What the service sets `key` to, wherever it does.
        let set = |key: &str| -> Vec<&str> {
            let lines = service.iter();
            let values = lines.filter_map(|line| line.strip_prefix(key)?.strip_prefix(": "));
            values.collect()
        };
        let memory = set("mem_limit");
        assert_eq!(memory.len(), 1, "{name}");
        assert_eq!(set("memswap_limit"), memory, "{name}");
        let limits = under(&service, "ulimits");
        assert!(limits.contains(&"core: 0"), "{name}: {limits:?}");
    }
}

/// In the reference stack nothing but the application reaches the store.
/// The stack has three services: the proxy, the application and the store's
/// server. The last two publish no port. The store's server is on the
/// network of the store and on no other, and the proxy is on the two
/// others. And neither of the two networks behind the proxy has a route to
/// or from the outside, or lets the host have an address on it.
#[test]
fn nothing_but_the_application_reaches_the_store_of_the_reference_stack() {
    let file = compose_file();
    let services = under(&file, "services");
    // What stands at the first level under a key: the names of the
    // services, and of the networks that a service is on.
    let names = |lines: &[&'static str]| -> Vec<&'static str> {
        let first_level = lines.iter().filter(|line| !line.starts_with(' '));
        first_level
            .map(|line| line.split(':').next().unwrap_or_default())
            .collect()
    };
    assert_eq!(names(&services), ["caddy", "app", "valkey"]);
    for name in ["app", "valkey"] {
        let service = under(&services, name);
        let publishes = service.iter().any(|line| line.starts_with("ports:"));
        assert!(!publishes, "{name} publishes a port");
    }
    let of_the_store = under(&under(&services, "valkey"), "networks");
    assert_eq!(of_the_store, ["- store"]);
    let of_the_proxy = under(&under(&services, "caddy"), "networks");
    assert_eq!(names(&of_the_proxy), ["public", "edge"]);

    let networks = under(&file, "networks");
    for name in ["edge", "store"] {
        let network = under(&networks, name);
        assert!(network.contains(&"internal: true"), "{name}: {network:?}");
        let options = under(&network, "driver_opts");
        let host_kept_off = r#"com.docker.network.bridge.inhibit_ipv4: "true""#;
        assert!(options.contains(&host_kept_off), "{name}: {options:?}");
    }
}

/// A build for release keeps the checks for overflow. The memory store
/// rests on that: a counter of its chunks that has drifted is then a panic
/// in the released binary too, and not a number that wraps round
/// (`src/store/memory.rs`). The tests are built in another profile, which
/// has those checks whatever this one says, so nothing but this reading of
/// the manifest would notice the line gone: it stands in the profile of a
/// release, and no further section sets a part of that profile again.
#[test]
fn a_build_for_release_keeps_the_checks_for_overflow() {
    let manifest = include_str!("../Cargo.toml");
    let release = section(manifest, "profile.release");
    assert!(release.contains(&"overflow-checks = true"), "{release:?}");
    let set_again = manifest
        .lines()
        .any(|line| line.trim_start().starts_with("[profile.release."));
    assert!(!set_again, "a second section for the profile of a release");
}

/// A user of one test's own on the tests' server, which is removed again
/// when the test is over.
struct User {
    login: Login,
    administrator: Administrator,
}

impl User {
    /// A user with the rules of the application's user and then `change`,
    /// which is more rules. `None` where the tests have no administrator.
    fn like_the_applications(server: &Login, change: &str) -> Option<Self> {
        let mut administrator = Administrator::log_in()?;
        let login = Login {
            user: format!("st-test-{}", random_hex(8)),
            password: random_hex(32),
            ..server.clone()
        };
        let password = format!(">{}", login.password);
        let mut words = vec!["ACL", "SETUSER", login.user.as_str(), "on", &password];
        words.extend(APPLICATION.split(' '));
        words.extend(change.split(' ').filter(|rule| !rule.is_empty()));
        administrator.tell::<()>(&words);
        Some(Self {
            login,
            administrator,
        })
    }
}

impl Drop for User {
    fn drop(&mut self) {
        let mut remove = redis::cmd("ACL");
        remove.arg("DELUSER").arg(&self.login.user);
        // Not `tell`, which panics: this may run while a test fails.
        let _ = remove.query::<i64>(&mut self.administrator.0);
    }
}

/// What a proxy has been told to do with what passes through it, and what
/// it has seen pass.
struct Passage {
    /// Whether the server can be reached through the proxy. While it
    /// cannot, whoever connects is hung up on, as by a server that is not
    /// up yet behind a port that is.
    up: AtomicBool,
    /// While this holds true, nothing that the server says is passed on.
    held: watch::Sender<bool>,
    /// Whether the next take begins that, its own answer included.
    hold_from_the_next_take: AtomicBool,
    /// The takes that were passed on to the server.
    takes: AtomicUsize,
}

/// Stands between a service and the tests' server, and does to the
/// connection what a network and a slow server do: it is not there yet, or
/// it holds up what the server says. Otherwise it passes on every byte.
///
/// It tells a take by the name of its command in what the service sends,
/// which is good enough here: no test stores a blob that spells it.
struct Proxy {
    address: SocketAddr,
    passage: Arc<Passage>,
    /// What the proxy runs on. It ends with the proxy.
    _runtime: tokio::runtime::Runtime,
}

impl Proxy {
    /// A proxy that passes everything on.
    fn before(server: &Login) -> Self {
        Self::start(server, true)
    }

    /// A proxy through which the server is not to be reached yet.
    fn not_yet_before(server: &Login) -> Self {
        Self::start(server, false)
    }

    fn start(server: &Login, up: bool) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let passage = Arc::new(Passage {
            up: AtomicBool::new(up),
            held: watch::Sender::new(false),
            hold_from_the_next_take: AtomicBool::new(false),
            takes: AtomicUsize::new(0),
        });
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let address = listener.local_addr().unwrap();
        let (host, port) = (server.host.trim_matches(['[', ']']).to_owned(), server.port);
        runtime.spawn({
            let passage = Arc::clone(&passage);
            async move {
                while let Ok((service, _)) = listener.accept().await {
                    if !passage.up.load(Ordering::SeqCst) {
                        // Dropped, which hangs up.
                        continue;
                    }
                    let server = tokio::net::TcpStream::connect((host.as_str(), port))
                        .await
                        .expect("the tests' server should be there");
                    tokio::spawn(Self::pass_on(service, server, Arc::clone(&passage)));
                }
            }
        });
        Self {
            address,
            passage,
            _runtime: runtime,
        }
    }

    /// One connection of the service, for as long as both of its ends are
    /// there. To return is to close both.
    async fn pass_on(
        mut service: tokio::net::TcpStream,
        mut server: tokio::net::TcpStream,
        passage: Arc<Passage>,
    ) {
        const TAKE: &[u8] = b"$4\r\nEVAL\r\n";
        let mut held = passage.held.subscribe();
        let (mut asked, mut answered) = (vec![0; 64 * 1024], vec![0; 64 * 1024]);
        // What the server has said and the service has not been told.
        let mut waiting = Vec::new();
        loop {
            tokio::select! {
                read = service.read(&mut asked) => {
                    let Ok(len @ 1..) = read else { return };
                    let said = &asked[..len];
                    if said.windows(TAKE.len()).any(|window| window == TAKE) {
                        // Held before the take is passed on, so that its
                        // answer cannot slip through, and counted after:
                        // whoever sees the count knows that the hold is on.
                        if passage.hold_from_the_next_take.swap(false, Ordering::SeqCst) {
                            passage.held.send_replace(true);
                        }
                        passage.takes.fetch_add(1, Ordering::SeqCst);
                    }
                    if server.write_all(said).await.is_err() {
                        return;
                    }
                }
                read = server.read(&mut answered) => {
                    let Ok(len @ 1..) = read else { return };
                    waiting.extend_from_slice(&answered[..len]);
                }
                // Whatever is held up waits here, in its order, while the
                // service's next commands go on to the server.
                free = async { held.wait_for(|held| !*held).await.is_ok() },
                    if !waiting.is_empty() =>
                {
                    if !free || service.write_all(&waiting).await.is_err() {
                        return;
                    }
                    waiting.clear();
                }
            }
        }
    }

    /// From now on the server can be reached.
    fn come_up(&self) {
        self.passage.up.store(true, Ordering::SeqCst);
    }

    /// The next take is passed on to the server, which carries it out, and
    /// neither its answer nor anything that the server says after it is
    /// passed back, until [`Proxy::let_go`].
    fn hold_from_the_next_take(&self) {
        self.passage
            .hold_from_the_next_take
            .store(true, Ordering::SeqCst);
    }

    fn let_go(&self) {
        self.passage.held.send_replace(false);
    }

    fn takes(&self) -> usize {
        self.passage.takes.load(Ordering::SeqCst)
    }

    /// Waits until `takes` takes have been passed on to the server.
    fn wait_for_takes(&self, takes: usize) {
        let deadline = Instant::now() + PATIENCE;
        while self.takes() < takes {
            assert!(
                Instant::now() < deadline,
                "the take never reached the proxy"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }
}

// ---------------------------------------------------------------------------
// The Redis backend: the service on a server
// ---------------------------------------------------------------------------

const REVEAL: &str = "/api/v1/secrets/reveal";

/// The body of a reveal or a delete of `id`.
fn id_body(id: &str) -> String {
    format!(r#"{{"id":"{id}"}}"#)
}

/// Stores `secret` on `service` for `query`, and returns its id.
#[track_caller]
fn create(service: &Service, query: &str, secret: &[u8]) -> String {
    let created = service.post(
        &format!("/api/v1/secrets{query}"),
        "application/octet-stream",
        secret,
    );
    assert_eq!(created.status, 201);
    created.json()["id"].as_str().unwrap().to_owned()
}

fn reveal(service: &Service, id: &str) -> Reply {
    service.post(REVEAL, "application/json", id_body(id).as_bytes())
}

/// From start to exit on the server of the settings, as the user that the
/// reference stack gives the service: it passes the checks without a word
/// of warning, stores and hands out secrets, and ends with exit code 0. A
/// secret that is still waiting then is still there for the next process.
#[test]
fn the_service_keeps_its_secrets_on_the_server_of_its_settings() {
    let Some(server) = server() else { return };
    let _as_it_is = as_it_is();
    let url = server.url();
    let settings = [
        ("ST_REDIS_URL", url.as_str()),
        ("ST_MAX_SECRET_BYTES", "65536"),
    ];
    let mut service = Service::start(&[], &settings);
    let startup = service.log[0].clone();
    assert_eq!(startup["store"], "redis");
    assert_eq!(startup["store_tls"], false);
    // The store is elsewhere: seven times the largest secret for the one
    // connection to it, which is 448 KiB here. Then 2 copies and 1 of the
    // two halves of the 128 MiB in flight, and 384 KiB for each of the 512
    // connections.
    assert_eq!(startup["memory_ceiling_bytes"], 403_111_936_u64);
    assert_eq!(service.store_warnings(), server.warnings());
    assert_eq!(service.get("/readyz").status, 200);

    // One secret, from its upload to its only read.
    let secret = blob(1053);
    let id = create(&service, "?ttl=300", &secret);
    let revealed = reveal(&service, &id);
    assert_eq!(revealed.status, 200);
    assert!(revealed.body == secret);
    assert_eq!(revealed.header("x-reads-remaining"), Some("0"));
    assert_eq!(revealed.header("x-expires-in"), Some("0"));
    assert_eq!(reveal(&service, &id).status, 404);

    // One with three reads: read once, then destroyed.
    let larger = blob(65_536);
    let read_once = create(&service, "?ttl=600&reads=3", &larger);
    let revealed = reveal(&service, &read_once);
    assert_eq!(revealed.status, 200);
    assert!(revealed.body == larger);
    assert_eq!(revealed.header("x-reads-remaining"), Some("2"));
    let expires_in: u64 = revealed.header("x-expires-in").unwrap().parse().unwrap();
    assert!((1..=600).contains(&expires_in), "{expires_in}");
    let destroyed = service.post(
        "/api/v1/secrets/delete",
        "application/json",
        id_body(&read_once).as_bytes(),
    );
    assert_eq!(destroyed.status, 204);
    assert_eq!(reveal(&service, &read_once).status, 404);

    // And one that is still waiting when the service is stopped.
    let waiting = blob(2048);
    let kept = create(&service, "?reads=unlimited", &waiting);

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    let mut logged = events(&log);
    assert_eq!(logged.first(), Some(&"startup"));
    assert_eq!(logged.last(), Some(&"shutdown_complete"));
    logged.retain(|event| *event != "store_warning");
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
            "request",
            "request",
            "request",
            "reveal_miss",
            "reveal_miss",
            "secret_created",
            "secret_created",
            "secret_created",
            "secret_deleted",
            "secret_revealed",
            "secret_revealed",
            "shutdown_complete",
            "shutdown_started",
            "startup",
        ]
    );
    // A store that outlives the process loses nothing with it, and the
    // last line has no number of what was lost.
    assert_eq!(log[log.len() - 1].get("items_dropped"), None);
    let text: String = log.iter().map(Value::to_string).collect();
    assert_names_no_login(&text, &[&server]);
    for id in [&id, &read_once, &kept] {
        assert!(!text.contains(id.as_str()));
    }

    // The next process finds the secret where this one left it.
    let mut service = Service::start(&[], &settings);
    let revealed = reveal(&service, &kept);
    assert_eq!(revealed.status, 200);
    assert!(revealed.body == waiting);
    assert_eq!(revealed.header("x-reads-remaining"), Some("unlimited"));
    let destroyed = service.post(
        "/api/v1/secrets/delete",
        "application/json",
        id_body(&kept).as_bytes(),
    );
    assert_eq!(destroyed.status, 204);
    service.signal("TERM");
    let (code, _, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
}

/// The reasons for which a service does not start with a server, said here
/// a second time: each begins with the check that found it.
const REFUSED_AT_CONNECT: &str = "check at start-up (connect): the server refuses this service. \
    Check the user name, the password and +ping. A server without a password takes none in the \
    URL, and in protected mode nobody from another host. A database other than 0 needs a server \
    that has it and +select, which the reference ACL lacks";
const NO_INFO: &str = "check at start-up (INFO memory): the server's ACL refuses the command. \
    Add +info: maxmemory and maxmemory-policy cannot be checked without it";
const NO_LIMIT: &str = "check at start-up (INFO memory): the server has no maxmemory. A store \
    without a limit can be filled until its host is out of memory: set maxmemory on the server";
const EVICTS: &str = "check at start-up (INFO memory): the server's maxmemory-policy is not \
    noeviction. At its limit it would delete secrets that nobody has read yet: set \
    maxmemory-policy noeviction on the server";
const NO_PUT: &str = "check at start-up (probe put): the server's ACL refuses to store a \
    secret. The user needs +set on the keys ~st1:*";
const NO_TAKE: &str = "check at start-up (probe take): the server's ACL refuses to hand a \
    secret out. The user needs +eval, and +get +pttl +setrange +del for the script, on the keys \
    ~st1:*";

/// Runs the service with `url` as its store, which it has to refuse: with
/// exit code 2, at once, and in one line of the log that names the setting
/// and gives a reason. That reason is returned. Nothing of `logins` is in
/// what the service wrote.
#[track_caller]
fn refused_at_start(url: &str, logins: &[&Login]) -> String {
    // Were the service to start after all, it would take a port that the
    // system picks, and be ended by this test when its patience is over.
    let ended = run(&[], &[("ST_LISTEN", "127.0.0.1:0"), ("ST_REDIS_URL", url)]);
    // Refused, and not waited for as a server is that is not there.
    assert!(ended.took < START_UP_WAIT / 2, "{:?}", ended.took);
    assert_eq!(ended.code, Some(2));
    assert_eq!(ended.stderr, "");
    let log = ended.log();
    assert_eq!(events(&log), ["config_error"]);
    assert_eq!(log[0]["level"], "ERROR");
    assert_eq!(log[0]["key"], "ST_REDIS_URL");
    assert_eq!(log[0].get("line"), None);
    assert_names_no_login(&ended.stdout, logins);
    log[0]["reason"].as_str().unwrap().to_owned()
}

/// A server that refuses the service its connection: the password is not
/// the user's, there is no such user, or the URL asks for a database that
/// the ACL of the reference stack lets nobody select. The service does not
/// start, and says so as a mistake in the settings, which it is.
#[test]
fn a_login_that_the_server_refuses_stops_the_service_with_exit_code_2() {
    let Some(server) = server() else { return };
    let _as_it_is = as_it_is();
    let wrong_password = Login {
        password: format!("wrong-{CANARY}"),
        ..server.clone()
    };
    let nobody = Login {
        user: format!("nobody-{CANARY}"),
        ..server.clone()
    };
    let logins = [&server, &wrong_password, &nobody];
    let cases = [
        ("a password that is not the user's", wrong_password.url()),
        ("a user that there is none of", nobody.url()),
        ("another database than 0", format!("{}/1", server.url())),
    ];
    for (what, url) in cases {
        let reason = refused_at_start(&url, &logins);
        assert_eq!(reason, REFUSED_AT_CONNECT, "{what}");
    }
}

/// A URL that asks for a database which the server does not have is
/// refused in the same way, and at once. The server answers the choice of
/// such a database with an error that has no code of its own, as it answers
/// a client that it has no place for. A service that took the one for the
/// other would wait thirty seconds for a place, end as one that failed, and
/// be started again for ever. So the service asks the server one thing more
/// on that connection, and the server answers: it is there, and it is the
/// database that it refuses.
///
/// The user is made for this test and removed by it: the application's
/// user, with the one command more that lets a user choose a database at
/// all.
#[test]
fn a_database_that_the_server_does_not_have_stops_the_service_with_exit_code_2() {
    let Some(server) = server() else { return };
    let _as_it_is = as_it_is();
    let Some(user) = User::like_the_applications(&server, "+select") else {
        return;
    };
    // More than any server is set up to have: sixteen is what they come
    // with.
    let url = format!("{}/1000000", user.login.url());
    let reason = refused_at_start(&url, &[&server, &user.login]);
    assert_eq!(reason, REFUSED_AT_CONNECT);
}

/// A server that could lose secrets is one that the service does not start
/// with: one that evicts would delete what nobody has read yet, and one
/// without a limit can be filled until its host has no memory left.
///
/// The test changes what the server is set to, so it has the server to
/// itself, and puts the settings back.
#[test]
fn a_server_without_a_limit_or_with_eviction_stops_the_service_with_exit_code_2() {
    let Some(server) = server() else { return };
    let cases = [
        ("maxmemory", "0", NO_LIMIT),
        ("maxmemory-policy", "allkeys-lru", EVICTS),
        ("maxmemory-policy", "volatile-ttl", EVICTS),
    ];
    for (setting, value, reason) in cases {
        let Some(_rearranged) = Rearranged::with(&[(setting, value)]) else {
            return;
        };
        let refused = refused_at_start(&server.url(), &[&server]);
        assert_eq!(refused, reason, "{setting} {value}");
    }

    // With its settings back, the server is one to start with again.
    let _as_it_is = as_it_is();
    let mut service = Service::start(&[], &[("ST_REDIS_URL", &server.url())]);
    assert_eq!(service.store_warnings(), server.warnings());
    service.signal("TERM");
    let (code, _, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
}

/// A user whose ACL lacks a command of the service, or the keys of the
/// service, is found by the probe when the service starts and not by the
/// first client. Each is refused with the step that needs what is missing:
/// the commands of the take script by the take, whichever of them it is,
/// because the script asks for all of them before it reads.
///
/// The users are made for this test and removed by it.
#[test]
fn a_user_whose_acl_lacks_what_the_service_needs_stops_it_with_exit_code_2() {
    let Some(server) = server() else { return };
    let _as_it_is = as_it_is();
    let cases = [
        ("-ping", REFUSED_AT_CONNECT),
        ("-info", NO_INFO),
        ("-set", NO_PUT),
        ("resetkeys ~st2:*", NO_PUT),
        ("resetkeys %R~st1:*", NO_PUT),
        ("-eval", NO_TAKE),
        ("-setrange", NO_TAKE),
        ("-del", NO_TAKE),
        ("-get", NO_TAKE),
        ("-pttl", NO_TAKE),
    ];
    for (change, reason) in cases {
        let Some(user) = User::like_the_applications(&server, change) else {
            return;
        };
        let refused = refused_at_start(&user.login.url(), &[&server, &user.login]);
        assert_eq!(refused, reason, "{change}");
    }
}

/// A server that comes up after the service was started is waited for:
/// a service that is started along with its server does not have to be
/// started a second time. Here the server is not to be reached for five
/// seconds, and the service serves as soon as it is.
#[test]
fn a_server_that_comes_up_after_the_service_was_started_is_waited_for() {
    const LATE: Duration = Duration::from_secs(5);
    let Some(server) = server() else { return };
    let _as_it_is = as_it_is();
    let proxy = Proxy::not_yet_before(&server);
    let url = server.through(proxy.address);
    let environment = [("ST_LISTEN", "127.0.0.1:0"), ("ST_REDIS_URL", url.as_str())];
    let started = Instant::now();
    let mut service = Service::spawned(command(&[], &environment));
    thread::sleep(LATE);
    // It waits: it has neither given up nor said a word.
    assert!(service.is_running());
    assert!(service.lines.try_recv().is_err());

    proxy.come_up();
    service.await_startup();
    assert!(started.elapsed() >= LATE);
    assert!(started.elapsed() < START_UP_WAIT);
    // The proxy is on this host, so there is nothing to warn of.
    assert_eq!(service.store_warnings(), [] as [&str; 0]);
    let secret = blob(512);
    let id = create(&service, "", &secret);
    assert!(reveal(&service, &id).body == secret);

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    let text: String = log.iter().map(Value::to_string).collect();
    assert_names_no_login(&text, &[&server]);
}

/// Speaks TLS to whoever connects, with the certificate of an identity,
/// and passes on to the tests' server, in the clear, what it is told: the
/// server of the tests as it would be behind TLS.
struct TlsFront {
    port: u16,
    /// What the front runs on. It ends with the front.
    _runtime: tokio::runtime::Runtime,
}

impl TlsFront {
    fn before(server: &Login, identity: &Identity) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let key = PrivateKeyDer::try_from(identity.key.serialize_der()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![identity.der().clone()], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let host = server.host.trim_matches(['[', ']']).to_owned();
        let server_port = server.port;
        runtime.spawn(async move {
            while let Ok((service, _)) = listener.accept().await {
                let (acceptor, host) = (acceptor.clone(), host.clone());
                tokio::spawn(async move {
                    // A client that does not trust the certificate ends the
                    // handshake, and that is the end of this.
                    let Ok(mut service) = acceptor.accept(service).await else {
                        return;
                    };
                    let mut server = tokio::net::TcpStream::connect((host.as_str(), server_port))
                        .await
                        .expect("the tests' server should be there");
                    let _ = tokio::io::copy_bidirectional(&mut service, &mut server).await;
                });
            }
        });
        Self {
            port,
            _runtime: runtime,
        }
    }
}

/// With `rediss://` the service speaks TLS to its server, and takes the
/// server for what it says it is on the word of the authority that
/// `ST_REDIS_CA_FILE` names. Every check of the start and every operation
/// then goes through that connection. There is nothing to warn of: what
/// is encrypted may leave this host.
#[test]
fn the_service_reaches_its_server_over_tls_on_the_word_of_the_authority_of_its_settings() {
    let Some(server) = server() else { return };
    let _as_it_is = as_it_is();
    let scratch = Scratch::new();
    let identity = Identity::new();
    let authority = scratch.write("ca.pem", &identity.cert_pem());
    let front = TlsFront::before(&server, &identity);
    // The certificate is for this name, and for no address.
    let url = format!("rediss://{}localhost:{}", server.credentials(), front.port);
    let settings = [
        ("ST_REDIS_URL", url.as_str()),
        ("ST_REDIS_CA_FILE", authority.as_str()),
    ];
    let mut service = Service::start(&[], &settings);
    assert_eq!(service.log[0]["store"], "redis");
    assert_eq!(service.log[0]["store_tls"], true);
    assert_eq!(service.store_warnings(), [] as [&str; 0]);

    let secret = blob(70_000);
    let id = create(&service, "?reads=2", &secret);
    for remaining in ["1", "0"] {
        let revealed = reveal(&service, &id);
        assert_eq!(revealed.status, 200);
        assert!(revealed.body == secret);
        assert_eq!(revealed.header("x-reads-remaining"), Some(remaining));
    }
    assert_eq!(reveal(&service, &id).status, 404);

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    // Nothing of the URL or of the authority's file is in the log, and not
    // where that file is.
    let text: String = log.iter().map(Value::to_string).collect();
    assert_names_no_login(&text, &[&server]);
    let mut kept_out = vec![scratch.tag()];
    kept_out.extend(identity.hidden("the authority's"));
    assert_holds_none(&text, &kept_out);
}

/// A server that writes what it holds to disk can bring back a secret that
/// was read already, when it is started again: from a snapshot, or from a
/// log that is synced later than the server answers. The service starts
/// with such a server, and says so. A log that is synced with every
/// command brings nothing back, and there is nothing to say, unless the
/// server is set not to sync it while it is rewritten. A snapshot can also
/// be what a server is set to take when it is told to stop, though it has
/// no rule for taking one.
///
/// The test changes what the server is set to, so it has the server to
/// itself, and puts the settings back.
#[test]
fn a_server_whose_persistence_could_bring_a_secret_back_is_warned_of() {
    type Settings = &'static [(&'static str, &'static str)];
    // Rules for a snapshot that will not be taken while this test runs.
    const SNAPSHOTS: (&str, &str) = ("save", "86400 1000000000");

    let Some(server) = server() else { return };
    let warned: &[&str] = &["persistence_can_restore"];
    let cases: [(Settings, &[&str]); 8] = [
        (&[SNAPSHOTS], warned),
        (
            &[("appendfsync", "everysec"), ("appendonly", "yes")],
            warned,
        ),
        (&[("appendfsync", "always"), ("appendonly", "yes")], &[]),
        (
            &[SNAPSHOTS, ("appendfsync", "always"), ("appendonly", "yes")],
            warned,
        ),
        (
            &[
                ("no-appendfsync-on-rewrite", "yes"),
                ("appendfsync", "always"),
                ("appendonly", "yes"),
            ],
            warned,
        ),
        // Without a log, that setting says nothing.
        (&[("no-appendfsync-on-rewrite", "yes")], &[]),
        (&[("shutdown-on-sigterm", "save")], warned),
        (&[("shutdown-on-sigint", "nosave now")], &[]),
    ];
    for (settings, warnings) in cases {
        let Some(_rearranged) = Rearranged::with(settings) else {
            return;
        };
        let mut service = Service::start(&[], &[("ST_REDIS_URL", &server.url())]);
        let mut expected = warnings.to_vec();
        expected.extend(server.warnings());
        assert_eq!(service.store_warnings(), expected, "{settings:?}");
        // Warned of or not, it serves.
        let secret = blob(512);
        let id = create(&service, "", &secret);
        assert!(reveal(&service, &id).body == secret);
        service.signal("TERM");
        let (code, _, stderr) = service.ended();
        assert_eq!((code, stderr.as_str()), (Some(0), ""));
    }
}

/// A server can be given a rule for snapshots while the service runs, and
/// nothing on the connection says so. The service asks the server for its
/// settings again behind every new connection, and once a minute, and says
/// what they have come to be since it last asked: here, once, that a secret
/// which was read could come back. It is the same server as before, so
/// nothing is said of a restart.
///
/// The test changes what the server is set to, so it has the server to
/// itself, and puts the setting back.
#[test]
fn a_server_that_is_set_to_take_snapshots_while_the_service_runs_is_warned_of() {
    let Some(server) = server() else { return };
    let Some(mut rearranged) = Rearranged::with(&[]) else {
        return;
    };
    let url = server.url();
    let mut service = Service::start(&[], &[("ST_REDIS_URL", &url)]);
    assert_eq!(service.store_warnings(), server.warnings());
    // The service asks behind its first ping as well, which is under way
    // about now. A moment later that is done, and what follows shows the
    // question behind a connection that is made anew. (Asked a moment too
    // early, the service finds the server changed at once, and the test
    // passes all the same.)
    thread::sleep(Duration::from_secs(1));

    // A rule for a snapshot that will not be taken while this test runs.
    rearranged.set("save", "86400 1000000000");
    // The connection that the service has kept since its last operation.
    let closed: i64 =
        rearranged
            .administrator
            .tell(&["CLIENT", "KILL", "USER", &server.user, "SKIPME", "yes"]);
    assert_eq!(closed, 1);
    // Nobody tells the service. Its next ping finds the connection gone,
    // the one after that has a new one, and behind that the server is
    // asked.
    let said = service.wait_for("store_warning");
    assert_eq!(said["reason"], "persistence_can_restore");
    assert_eq!(said["level"], "WARN");
    assert_eq!(service.get("/readyz").status, 200);

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    let said: Vec<&str> = log
        .iter()
        .filter(|line| line["event"] == "store_warning")
        .map(|line| line["reason"].as_str().unwrap())
        .collect();
    let mut expected = server.warnings();
    expected.push("persistence_can_restore");
    assert_eq!(said, expected);
    let text: String = log.iter().map(Value::to_string).collect();
    assert_names_no_login(&text, &[&server]);
}

/// The one question of the checks that the ACL need not allow: how the
/// server persists. A user who may not ask starts the service all the
/// same, with a warning that the answer is not known, and the refusal does
/// not count against the server later either.
///
/// The user is made for this test and removed by it.
#[test]
fn a_user_who_may_not_ask_for_the_persistence_starts_the_service_with_a_warning() {
    let Some(server) = server() else { return };
    let _as_it_is = as_it_is();
    let Some(user) = User::like_the_applications(&server, "-config") else {
        return;
    };
    let mut service = Service::start(&[], &[("ST_REDIS_URL", &user.login.url())]);
    let mut expected = vec!["persistence_unknown"];
    expected.extend(server.warnings());
    assert_eq!(service.store_warnings(), expected);
    assert_eq!(service.get("/readyz").status, 200);
    let secret = blob(512);
    let id = create(&service, "", &secret);
    assert!(reveal(&service, &id).body == secret);

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    assert!(!events(&log).contains(&"store_error"));
    let text: String = log.iter().map(Value::to_string).collect();
    assert_names_no_login(&text, &[&server, &user.login]);
}

/// A server that has no room when the service starts is one to start with
/// all the same: the service says that it is full, serves every read of
/// what is stored, whatever the read does to the item, and refuses what is
/// to be stored. Reads are what make room again.
///
/// The test sets the server's limit below what the server uses, so it has
/// the server to itself, and puts the limit back.
#[test]
fn a_server_without_room_is_started_with_and_serves_every_read() {
    let Some(server) = server() else { return };
    let Some(mut rearranged) = Rearranged::with(&[]) else {
        return;
    };
    let url = server.url();
    let settings = [("ST_REDIS_URL", url.as_str())];

    // A secret that is stored while there is room, by a service that is
    // then stopped.
    let mut service = Service::start(&[], &settings);
    let secret = blob(1053);
    let id = create(&service, "?reads=3", &secret);
    service.signal("TERM");
    let (code, _, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));

    // One byte: whatever the server holds, it is at its limit.
    rearranged.set("maxmemory", "1");
    let mut service = Service::start(&[], &settings);
    let mut expected = vec!["full"];
    expected.extend(server.warnings());
    assert_eq!(service.store_warnings(), expected);
    assert_eq!(service.get("/readyz").status, 200);
    // The read that lowers the counter, twice, and the read that deletes
    // the item: each is a write on the server, which a full server takes.
    for remaining in ["2", "1", "0"] {
        let revealed = reveal(&service, &id);
        assert_eq!(revealed.status, 200, "{remaining}");
        assert!(revealed.body == secret);
        assert_eq!(revealed.header("x-reads-remaining"), Some(remaining));
    }
    assert_eq!(reveal(&service, &id).status, 404);
    let refused = service.post("/api/v1/secrets", "application/octet-stream", &blob(64));
    assert_eq!(refused.status, 507);
    assert_eq!(refused.body, br#"{"error":"storage_full"}"#);

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    let logged = events(&log);
    assert_eq!(
        logged
            .iter()
            .filter(|event| **event == "store_full")
            .count(),
        1
    );
    assert!(!logged.contains(&"store_error") && !logged.contains(&"store_down"));
}

// ---------------------------------------------------------------------------
// The Redis backend: the end of a service
// ---------------------------------------------------------------------------

/// How long the end of a process waits for the store operations of its
/// requests.
const WAIT_FOR_STORE_OPERATIONS: Duration = Duration::from_secs(5);

/// The lines of a log without those of the monitor, which pings the server
/// every five seconds whatever a test does, asks it for its limit behind a
/// ping, and says so when either got no answer: whether one falls into the
/// moment of a test is not the test's to decide. Behind a take that a test
/// leaves without an answer, the question for the limit can have its turn
/// when the time of that take is over, with none left to make the new
/// connection that it then needs.
fn without_the_monitor(log: &[Value]) -> Vec<&Value> {
    let of_the_monitor = |line: &Value| {
        (line["event"] == "store_error" && (line["op"] == "ping" || line["op"] == "check"))
            || line["event"] == "store_down"
            || line["event"] == "store_up"
    };
    log.iter().filter(|line| !of_the_monitor(line)).collect()
}

/// A service on the tests' server, behind a proxy, at the moment after a
/// SIGTERM at which a reveal of a one-read item is still in progress: the
/// server has carried the take out, the proxy holds its answer back, and
/// the client that asked has gone away.
///
/// The settings give a store operation thirty seconds for its answer, so
/// that the five which the end of the process waits are not mistaken for
/// the time of the operation itself. The moment that is returned is one
/// just before the service was told to stop.
fn stopping_with_a_reveal_in_progress(server: &Login) -> (Service, Proxy, Instant) {
    let proxy = Proxy::before(server);
    let url = server.through(proxy.address);
    let settings = [
        ("ST_REDIS_URL", url.as_str()),
        ("ST_MAX_SECRET_BYTES", "104857600"),
        ("ST_MAX_INFLIGHT_BYTES", "209715200"),
    ];
    let mut service = Service::start(&[], &settings);
    let id = create(&service, "?reads=1", &blob(1053));

    let taken_before = proxy.takes();
    proxy.hold_from_the_next_take();
    let mut client = connect(service.address);
    let request = post_request(REVEAL, "application/json", id_body(&id).as_bytes());
    client.write_all(&request).unwrap();
    proxy.wait_for_takes(taken_before + 1);
    // The client goes away, and the service gives its request up.
    drop(client);
    service.wait_until("the line of the reveal that was given up", |line| {
        line["route"] == REVEAL && line["error"] == "cancelled"
    });

    let told_to_stop = Instant::now();
    service.signal("TERM");
    service.wait_for("shutdown_started");
    (service, proxy, told_to_stop)
}

/// The store operation of a request runs to its end when the request is
/// gone, and writes the line that says what became of the secret. The end
/// of the process waits for that: here the server's answer to a take
/// arrives two seconds after the service was told to stop, and the read
/// that nobody received is on record before the process is done.
#[test]
fn the_end_of_the_process_waits_for_a_store_operation_and_its_line() {
    let Some(server) = server() else { return };
    let _as_it_is = as_it_is();
    let (mut service, proxy, _) = stopping_with_a_reveal_in_progress(&server);

    thread::sleep(Duration::from_secs(2));
    // Nothing is left but the operation, and the process is still there.
    assert!(service.is_running());
    proxy.let_go();

    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    let log = without_the_monitor(&log);
    let mut logged: Vec<&str> = log
        .iter()
        .map(|line| line["event"].as_str().unwrap())
        .collect();
    // The read that nobody received is on record, after the service has
    // begun to stop and before it says that it is done.
    assert_eq!(
        logged[4..],
        ["shutdown_started", "secret_revealed", "shutdown_complete"]
    );
    let (created, revealed) = (
        log.iter().find(|line| line["event"] == "secret_created"),
        log[5],
    );
    assert_eq!(revealed["item"], created.unwrap()["item"]);
    assert_eq!(revealed["size"], 1053);
    assert_eq!(revealed["remaining"], 0);
    assert_eq!(revealed["delivered"], false);
    // It says who used the read up: the request that was given up, by the
    // id of that request's own line, and its client.
    let given_up = log.iter().find(|line| line["error"] == "cancelled");
    assert_eq!(revealed["request_id"], given_up.unwrap()["request_id"]);
    assert_eq!(revealed["client"], "127.0.0.1");
    // Before that: the create and the reveal that was given up. A
    // request's own line and the line of what it did to a secret come
    // from two tasks, so their order is left open.
    assert_eq!(logged[0], "startup");
    logged[1..4].sort_unstable();
    assert_eq!(logged[1..4], ["request", "request", "secret_created"]);
}

/// The end of the process waits five seconds for a store operation, and no
/// longer, whatever the settings give the operation itself: a process has
/// thirty seconds to stop in. Here the answer to a take never comes. The
/// process ends as one that was asked to, with exit code 0 and with the
/// line that says it is done as its last. The operation is cut then, and
/// what it leaves behind is the line that says so: the server was sent the
/// take, nothing is known of what became of it, and the read may be used.
///
/// This test takes the five seconds that it is about.
#[test]
fn the_end_of_the_process_waits_five_seconds_for_a_store_operation_and_no_longer() {
    let Some(server) = server() else { return };
    let _as_it_is = as_it_is();
    let (mut service, _proxy, told_to_stop) = stopping_with_a_reveal_in_progress(&server);

    let (code, log, stderr) = service.ended();
    let took = service.exited.unwrap().duration_since(told_to_stop);
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    // The operation was waited for, for all of the time that it has: the
    // wait began no earlier than the service was told to stop. And it was
    // not waited for until it was given up by itself.
    assert!(took >= WAIT_FOR_STORE_OPERATIONS, "{took:?}");
    assert!(took < Duration::from_secs(20), "{took:?}");
    assert_eq!(log[log.len() - 1]["event"], "shutdown_complete");
    let log = without_the_monitor(&log);
    let mut logged: Vec<&str> = log
        .iter()
        .map(|line| line["event"].as_str().unwrap())
        .collect();
    assert_eq!(
        logged[4..],
        ["shutdown_started", "store_unanswered", "shutdown_complete"]
    );
    let (created, cut) = (
        log.iter().find(|line| line["event"] == "secret_created"),
        log[5],
    );
    assert_eq!(cut["level"], "ERROR");
    assert_eq!(cut["op"], "take");
    assert_eq!(cut["kind"], "timeout");
    assert_eq!(cut["item"], created.unwrap()["item"]);
    // And it says who asked for the take: the request that was given up,
    // by the id of that request's own line, and its client.
    let given_up = log.iter().find(|line| line["error"] == "cancelled");
    assert_eq!(cut["request_id"], given_up.unwrap()["request_id"]);
    assert_eq!(cut["client"], "127.0.0.1");
    assert_eq!(logged[0], "startup");
    logged[1..4].sort_unstable();
    assert_eq!(logged[1..4], ["request", "request", "secret_created"]);
}

/// A reveal that still waits for its turn at the store when the service is
/// told to stop is not sent any more. Sent during the last seconds of the
/// process, its take would be carried out and cut before its answer came:
/// a read used up, and the secret handed to nobody. It ends at once as one
/// that was not carried out, with the line that says so, and its secret is
/// there for whoever asks the next process.
///
/// Here the server's answer to a first reveal is held back, a second
/// reveal waits behind it, and the clients of both have gone away.
#[test]
fn the_end_of_the_process_sends_nothing_for_a_reveal_that_waited_for_its_turn() {
    let Some(server) = server() else { return };
    let _as_it_is = as_it_is();
    let proxy = Proxy::before(&server);
    let url = server.through(proxy.address);
    let mut service = Service::start(&[], &[("ST_REDIS_URL", url.as_str())]);
    let (sent, kept) = (blob(1053), blob(2077));
    let on_its_way = create(&service, "?reads=1", &sent);
    let waiting = create(&service, "?reads=1", &kept);
    let created: Vec<Value> = (0..2)
        .map(|_| service.wait_for("secret_created")["item"].clone())
        .collect();

    let taken_before = proxy.takes();
    proxy.hold_from_the_next_take();
    let ask_for = |id: &str| {
        let mut client = connect(service.address);
        let request = post_request(REVEAL, "application/json", id_body(id).as_bytes());
        client.write_all(&request).unwrap();
        client
    };
    let first = ask_for(&on_its_way);
    proxy.wait_for_takes(taken_before + 1);
    // The second one waits for the turn that the first one has. Nothing
    // shows from outside that it does, so it is given a moment to get
    // there.
    let second = ask_for(&waiting);
    thread::sleep(Duration::from_secs(1));
    // Both clients go away, and the service gives their requests up.
    drop((first, second));
    for _ in 0..2 {
        service.wait_until("the line of a reveal that was given up", |line| {
            line["route"] == REVEAL && line["error"] == "cancelled"
        });
    }

    service.signal("TERM");
    service.wait_for("shutdown_started");
    // At once, while the answer to the first take is still held back.
    let never_sent = service.wait_until("the line of the take that was never sent", |line| {
        line["event"] == "store_error" && line["op"] == "take"
    });
    assert_eq!(never_sent["kind"], "timeout");
    assert_eq!(never_sent["item"], created[1]);
    assert_eq!(proxy.takes(), taken_before + 1);

    proxy.let_go();
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    assert_eq!(proxy.takes(), taken_before + 1);
    // The one take that the server carried out is on record, as a read
    // that nobody received, and there is no other.
    let revealed: Vec<&Value> = log
        .iter()
        .filter(|line| line["event"] == "secret_revealed")
        .collect();
    assert_eq!(revealed.len(), 1);
    assert_eq!(revealed[0]["item"], created[0]);
    assert_eq!(revealed[0]["delivered"], false);
    assert_eq!(log[log.len() - 1]["event"], "shutdown_complete");

    // The secret of the reveal that waited has its read still.
    let mut service = Service::start(&[], &[("ST_REDIS_URL", &server.url())]);
    assert_eq!(reveal(&service, &on_its_way).status, 404);
    let revealed = reveal(&service, &waiting);
    assert_eq!(revealed.status, 200);
    assert!(revealed.body == kept);
    service.signal("TERM");
    let (code, _, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
}

/// A reveal whose client has left while it waited for its turn at the store
/// is not sent when its turn comes: its take would use the view up for
/// nobody. Nothing has failed and nothing was used, so it leaves no line
/// but that of the request that was given up, and its secret is there for
/// whoever asks next.
///
/// Here the server's answer to a first reveal is held back, a second
/// reveal waits behind it, and the client of the second has gone away when
/// the answer is let go.
#[test]
fn a_reveal_whose_client_has_left_is_not_sent_to_the_server_when_its_turn_comes() {
    let Some(server) = server() else { return };
    let _as_it_is = as_it_is();
    let proxy = Proxy::before(&server);
    let url = server.through(proxy.address);
    let mut service = Service::start(&[], &[("ST_REDIS_URL", url.as_str())]);
    let (sent, kept) = (blob(1053), blob(2077));
    let on_its_way = create(&service, "?reads=1", &sent);
    let waiting = create(&service, "?reads=1", &kept);

    let taken_before = proxy.takes();
    proxy.hold_from_the_next_take();
    let ask_for = |id: &str| {
        let mut client = connect(service.address);
        let request = post_request(REVEAL, "application/json", id_body(id).as_bytes());
        client.write_all(&request).unwrap();
        client
    };
    let mut first = ask_for(&on_its_way);
    proxy.wait_for_takes(taken_before + 1);
    // The second one waits for the turn that the first one has. Nothing
    // shows from outside that it does, so it is given a moment to get
    // there. Then its client leaves, and the service gives its request up.
    let second = ask_for(&waiting);
    thread::sleep(Duration::from_secs(1));
    drop(second);
    service.wait_until("the line of the reveal that was given up", |line| {
        line["route"] == REVEAL && line["error"] == "cancelled"
    });

    // The first client has its secret, and the turn of the second take
    // comes.
    proxy.let_go();
    let revealed = read_reply(&mut first);
    assert_eq!(revealed.status, 200);
    assert!(revealed.body == sent);
    // It was not sent: whoever asks for its secret next, and waits, is
    // handed it.
    let revealed = reveal(&service, &waiting);
    assert_eq!(revealed.status, 200);
    assert!(revealed.body == kept);
    assert_eq!(proxy.takes(), taken_before + 2);

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    let log = without_the_monitor(&log);
    let count = |event: &str| log.iter().filter(|line| line["event"] == event).count();
    assert_eq!(count("store_error"), 0);
    assert_eq!(count("store_unanswered"), 0);
    assert_eq!(count("reveal_miss"), 0);
    // The two reads that the server carried out, each for a client that
    // was there.
    let read: Vec<&&Value> = log
        .iter()
        .filter(|line| line["event"] == "secret_revealed")
        .collect();
    assert_eq!(read.len(), 2);
    for line in read {
        assert_eq!(line["delivered"], true);
    }
}

/// A read leaves its blob behind in the script memory of the server, which
/// the server frees when it sees fit: left to that, the blobs of two reads
/// lie there at once. Some servers count that memory against the limit of
/// the store, and such a server refuses to store anything though it holds
/// nothing. So the take script frees what the reads before it have left,
/// and no more than the blob of the last read is ever there.
///
/// The test reads what the server says of its script memory, which every
/// script of every client changes, so it has the server to itself.
#[test]
fn the_reads_of_the_service_leave_one_blob_in_the_script_memory_of_the_server() {
    const BLOB: usize = 1024 * 1024;
    let Some(server) = server() else { return };
    let Some(mut alone) = Rearranged::with(&[]) else {
        return;
    };
    let mut service = Service::start(&[], &[("ST_REDIS_URL", &server.url())]);
    let secret = blob(BLOB);
    let id = create(&service, "?reads=9", &secret);
    for read in 1..=6 {
        let revealed = reveal(&service, &id);
        assert_eq!(revealed.status, 200);
        assert!(revealed.body == secret);
        let memory: String = alone.administrator.tell(&["INFO", "memory"]);
        let held: usize = memory
            .lines()
            .find_map(|line| line.strip_prefix("used_memory_vm_eval:"))
            .expect("the server says what its scripts hold")
            .trim()
            .parse()
            .unwrap();
        // The blob of this read, and what the engine takes for itself,
        // which is a small part of a blob: not the blob of the read before
        // as well.
        assert!(held < BLOB + BLOB / 2, "{held} bytes after read {read}");
    }
    let destroyed = service.post(
        "/api/v1/secrets/delete",
        "application/json",
        id_body(&id).as_bytes(),
    );
    assert_eq!(destroyed.status, 204);
    service.signal("TERM");
    let (code, _, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
}

/// What a service says on stderr that ended because its store's
/// maintenance did, said here a second time.
const MAINTENANCE_ENDED: &str = "stopped: the store's maintenance task has ended: the server of \
    ST_REDIS_URL refuses this service, is no such server or no longer keeps every secret (a new \
    start says which), or the task itself has failed\n";

/// Closes every connection that `user` has to the tests' server, and
/// returns once the server has none of them left: it may close one a moment
/// after it has said so. This is for a user who cannot have a new
/// connection meanwhile: a new one would be waited for like the old one.
fn hang_up_on(administrator: &mut Administrator, user: &str) {
    let _: i64 = administrator.tell(&["CLIENT", "KILL", "USER", user, "SKIPME", "yes"]);
    let deadline = Instant::now() + PATIENCE;
    loop {
        let clients: String = administrator.tell(&["CLIENT", "LIST"]);
        if !clients.contains(&format!("user={user} ")) {
            return;
        }
        assert!(Instant::now() < deadline, "the connection is still there");
        thread::sleep(Duration::from_millis(5));
    }
}

/// A server that has no place left for another client answers the login
/// with an error, and that is no refusal of the user: it passes. A service
/// that starts then waits for the server, as it waits for one that is not
/// there yet, and does not end as one whose settings are at fault, which a
/// supervisor would never start again. And a service that is running when
/// its server has no place for it goes on running: its requests are told
/// that the store is not available, and it has its store back by itself
/// when there is a place again.
///
/// The test sets the server to take one client and no more, which its own
/// connection is, so it has the server to itself, and puts the number back.
#[test]
fn a_server_without_a_place_for_another_client_is_waited_for_and_is_no_reason_to_end() {
    let Some(server) = server() else { return };
    let Some(mut rearranged) = Rearranged::with(&[]) else {
        return;
    };
    let places: Vec<String> = rearranged
        .administrator
        .tell(&["CONFIG", "GET", "maxclients"]);
    let places = places[1].clone();
    let url = server.url();
    let environment = [("ST_LISTEN", "127.0.0.1:0"), ("ST_REDIS_URL", url.as_str())];

    rearranged.set("maxclients", "1");
    let mut service = Service::spawned(command(&[], &environment));
    thread::sleep(Duration::from_secs(3));
    // It waits: it has neither given up nor said a word.
    assert!(service.is_running());
    assert!(service.lines.try_recv().is_err());
    rearranged.set("maxclients", &places);
    service.await_startup();
    assert_eq!(service.store_warnings(), server.warnings());
    let secret = blob(512);
    let id = create(&service, "?reads=2", &secret);
    assert!(reveal(&service, &id).body == secret);

    // No place again, and the service's connection is closed: it cannot
    // have another one for now.
    rearranged.set("maxclients", "1");
    hang_up_on(&mut rearranged.administrator, &server.user);
    let refused = reveal(&service, &id);
    assert_eq!(refused.status, 503);
    assert_eq!(refused.body, br#"{"error":"unavailable"}"#);
    thread::sleep(Duration::from_secs(1));
    assert!(service.is_running());

    // A place again: the next request has its connection, and its secret,
    // which the request that failed has not touched.
    rearranged.set("maxclients", &places);
    let revealed = reveal(&service, &id);
    assert_eq!(revealed.status, 200);
    assert!(revealed.body == secret);
    assert_eq!(revealed.header("x-reads-remaining"), Some("0"));

    service.signal("TERM");
    let (code, log, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    // The server was never taken for one that refuses this user.
    let refusals = log
        .iter()
        .filter(|line| line["event"] == "config_error" || line["kind"] == "auth");
    assert_eq!(refusals.count(), 0);
    let text: String = log.iter().map(Value::to_string).collect();
    assert_names_no_login(&text, &[&server]);
}

/// A server that is set to evict while the service runs, or that comes
/// back from a restart without its limit, would delete secrets that nobody
/// has read, and say nothing. The service asks the server behind every new
/// connection what the checks at the start asked, and once a minute. Here
/// the server is set to evict, and the service's connection is closed: the
/// service says what it found and ends with exit code 1, and the process
/// that a supervisor starts in its place names the reason, as a mistake in
/// how the server is set up.
///
/// The test changes what the server is set to, so it has the server to
/// itself, and puts the setting back.
#[test]
fn a_server_that_no_longer_keeps_every_secret_ends_the_service_with_exit_code_1() {
    let Some(server) = server() else { return };
    let Some(mut rearranged) = Rearranged::with(&[]) else {
        return;
    };
    let url = server.url();
    let mut service = Service::start(&[], &[("ST_REDIS_URL", &url)]);
    let secret = blob(512);
    let id = create(&service, "", &secret);
    // The service asks behind its first ping as well, which is under way
    // about now. A moment later that is done, and what follows shows the
    // question behind a connection that is made anew. (Asked a moment too
    // early, the service finds the server changed at once, and the test
    // passes all the same.)
    thread::sleep(Duration::from_secs(1));

    rearranged.set("maxmemory-policy", "allkeys-lru");
    // The connection that the service has kept since its last operation.
    let closed: i64 =
        rearranged
            .administrator
            .tell(&["CLIENT", "KILL", "USER", &server.user, "SKIPME", "yes"]);
    assert_eq!(closed, 1);
    // Nobody tells the service to stop. Its next ping finds the connection
    // gone, the one after that has a new one, and behind that the server
    // is asked.
    let (code, log, stderr) = service.ended();
    assert_eq!(code, Some(1));
    assert_eq!(stderr, MAINTENANCE_ENDED);
    // Said once. (A question that was on its way when the connection was
    // closed has a line of its own, of another kind.)
    let found: Vec<&Value> = log
        .iter()
        .filter(|line| line["op"] == "check" && line["kind"] == "unfit")
        .collect();
    assert_eq!(found.len(), 1, "{:?}", events(&log));
    assert_eq!(found[0]["event"], "store_error");
    assert_eq!(found[0]["level"], "ERROR");
    assert_eq!(events(&log).last(), Some(&"shutdown_complete"));
    let text: String = log.iter().map(Value::to_string).collect();
    assert_names_no_login(&text, &[&server]);

    // A new start says why, with exit code 2.
    assert_eq!(refused_at_start(&url, &[&server]), EVICTS);

    // With its setting back, the server is one to start with again, and
    // the secret is where it was.
    drop(rearranged);
    let _as_it_is = as_it_is();
    let mut service = Service::start(&[], &[("ST_REDIS_URL", &url)]);
    assert!(reveal(&service, &id).body == secret);
    service.signal("TERM");
    let (code, _, stderr) = service.ended();
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
}

/// A server that refuses the service while it runs: here the password of
/// its user is changed, and its connection is closed, so that it has to
/// log in again and cannot. The service cannot mend that by itself. So the
/// next request is told that the store is not available, the log says why,
/// and the process ends by itself with exit code 1. The process that a
/// supervisor starts in its place then says what is wrong, as a mistake in
/// the settings.
///
/// The user is made for this test and removed by it.
#[test]
fn a_server_that_refuses_the_service_while_it_runs_ends_it_with_exit_code_1() {
    let Some(server) = server() else { return };
    let _as_it_is = as_it_is();
    let Some(mut user) = User::like_the_applications(&server, "") else {
        return;
    };
    let url = user.login.url();
    let mut service = Service::start(&[], &[("ST_REDIS_URL", &url)]);
    let secret = blob(512);
    let id = create(&service, "", &secret);
    assert!(reveal(&service, &id).body == secret);

    // Another password for the user, and the end of its connection. The
    // server may close that a moment after it has said so.
    let name = user.login.user.clone();
    let another = format!(">{}", random_hex(32));
    user.administrator
        .tell::<()>(&["ACL", "SETUSER", &name, "resetpass", &another]);
    hang_up_on(&mut user.administrator, &name);

    // The next request finds no connection, or a login that is refused.
    let unknown = "00112233445566778899aabbccddeeff";
    let refused = reveal(&service, unknown);
    assert_eq!(refused.status, 503);
    assert_eq!(refused.body, br#"{"error":"unavailable"}"#);

    // Nobody tells the service to stop.
    let (code, log, stderr) = service.ended();
    assert_eq!(code, Some(1));
    assert_eq!(stderr, MAINTENANCE_ENDED);
    let logged = events(&log);
    assert_eq!(logged.last(), Some(&"shutdown_complete"));
    assert_eq!(
        logged
            .iter()
            .filter(|event| **event == "shutdown_started")
            .count(),
        1
    );
    let refusals: Vec<&Value> = log
        .iter()
        .filter(|line| line["event"] == "store_error" && line["kind"] == "auth")
        .collect();
    assert!(!refusals.is_empty(), "{logged:?}");
    for refusal in refusals {
        assert_eq!(refusal["level"], "ERROR");
    }
    let text: String = log.iter().map(Value::to_string).collect();
    assert_names_no_login(&text, &[&server, &user.login]);

    // A new start says why, with exit code 2.
    let reason = refused_at_start(&url, &[&server, &user.login]);
    assert_eq!(reason, REFUSED_AT_CONNECT);
}
