//! Binary entry point: the command line, and the wiring of the service.
//!
//! Exit codes: 0 after a clean shutdown, 2 when the settings or the
//! arguments are refused, 1 after a failure at run time. systemd is told not
//! to restart after a 2 (`RestartPreventExitStatus=2`), because the same
//! settings would only be refused again.

use std::{
    ffi::OsString,
    fmt::Write as _,
    future::Future,
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};

use secrets_transfer::{
    VERSION,
    app::{self, AppState},
    assets,
    config::{Config, ConfigError, process_environment},
    server::{self, Limits},
    store::{MemoryStore, Store},
    telemetry,
};
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
    task::JoinHandle,
};

/// The exit code for settings or arguments that are refused.
const REFUSED: u8 = 2;

const USAGE: &str = "usage: secrets-transfer [--config FILE] | secrets-transfer check [--config FILE] | --help | --version";

const HELP: &str = "\
secrets-transfer: end-to-end encrypted, expiring secret and file sharing

Usage:
  secrets-transfer [--config FILE]          run the service
  secrets-transfer check [--config FILE]    check the settings, print them and exit
  secrets-transfer --help | -h              print this text
  secrets-transfer --version | -V           print the version and the hash of the embedded pages

Settings have names that start with ST_. They are read from FILE, one
NAME=value on a line, and from the environment, which wins over the file.
Without any setting the service listens on http://127.0.0.1:8080 and keeps
the secrets in memory.

deploy/systemd/config.env.example lists every setting with its default.
\"secrets-transfer check\" prints the settings as the service would use them,
with credentials removed, or says what is wrong with them.

Exit codes: 0 after a clean shutdown, 2 when the settings or the arguments
are refused, 1 after a failure at run time.";

// ---------------------------------------------------------------------------
// Command line
// ---------------------------------------------------------------------------

/// What the arguments ask for. A `PathBuf` is the config file, if one is named.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Run(Option<PathBuf>),
    Check(Option<PathBuf>),
    Help,
    Version,
}

impl Command {
    /// The command that `arguments` spell, which are the arguments after the
    /// program's name. `None` for anything but the forms in [`USAGE`].
    fn parse(arguments: &[OsString]) -> Option<Self> {
        let (check, rest) = match arguments.split_first() {
            Some((first, rest)) if first == "check" => (true, rest),
            _ => (false, arguments),
        };
        let file = match rest {
            [] => None,
            [option, file] if option == "--config" => Some(PathBuf::from(file)),
            [option] if !check && (option == "--help" || option == "-h") => {
                return Some(Self::Help);
            }
            [option] if !check && (option == "--version" || option == "-V") => {
                return Some(Self::Version);
            }
            _ => return None,
        };
        Some(if check {
            Self::Check(file)
        } else {
            Self::Run(file)
        })
    }
}

/// One line of command-line output on stdout: the help, the version and
/// what `check` reports. The service itself never calls this, because its
/// stdout is the log stream and carries JSON lines and nothing else.
fn print(line: &str) {
    // Nothing can be done about a stdout that is closed.
    let _ = writeln!(io::stdout().lock(), "{line}");
}

/// One line on stderr: what is wrong with the arguments or the settings of
/// a command, and why the service cannot run. Every such line is fixed text
/// or a [`ConfigError`], which holds no value.
fn complain(line: &str) {
    let _ = writeln!(io::stderr().lock(), "{line}");
}

/// A failure at run time: the line that says what failed, and exit code 1.
fn failed(line: &str) -> ExitCode {
    complain(line);
    ExitCode::FAILURE
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a `String` cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn main() -> ExitCode {
    // Not `std::env::args`, which panics on an argument that is not Unicode.
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    match Command::parse(&arguments) {
        Some(Command::Run(file)) => run(file.as_deref()),
        Some(Command::Check(file)) => check(file.as_deref()),
        Some(Command::Help) => {
            print(HELP);
            ExitCode::SUCCESS
        }
        Some(Command::Version) => {
            print(&format!("secrets-transfer {VERSION}"));
            // Anyone can work this hash out again from a checkout, and so
            // tell which pages a binary carries: see `manifest_sha256`.
            print(&format!(
                "assets sha256:{}",
                hex(&assets::manifest_sha256())
            ));
            ExitCode::SUCCESS
        }
        // The arguments are not repeated: one of them may be a secret that
        // was pasted into the wrong place.
        None => {
            complain(USAGE);
            ExitCode::from(REFUSED)
        }
    }
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

/// The settings from the config file, if one is named, and the environment.
/// The service and `check` both get them here, so that `check` passes
/// exactly what the service would start with.
fn load(file: Option<&Path>) -> Result<Config, Vec<ConfigError>> {
    let config = Config::from_file(file, process_environment())?;
    // TEMPORARY: phases 4 and 5 delete this line with the function it calls.
    config.refuse_unbuilt()?;
    Ok(config)
}

/// `secrets-transfer check`: prints the settings in effect, or what is
/// wrong with them.
///
/// Every value comes from [`Config::redacted`] and every error is a
/// [`ConfigError`], which has no field for a value. So nothing that is
/// printed here can be a credential, whatever the file or the environment
/// holds.
fn check(file: Option<&Path>) -> ExitCode {
    let config = match load(file) {
        Ok(config) => config,
        Err(errors) => {
            for error in errors {
                complain(&error.to_string());
            }
            return ExitCode::from(REFUSED);
        }
    };
    for setting in config.redacted() {
        print(&setting.to_string());
    }
    print(&format!("storage backend: {}", config.backend().label()));
    print(&format!(
        "memory ceiling: {} bytes",
        config.worst_case_memory_bytes()
    ));
    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

/// Why the service stops serving.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    /// A signal asked for it.
    Requested,
    /// The store's maintenance task is gone, and it never ends while it works.
    MaintenanceEnded,
}

impl Stop {
    /// The exit code of a service that stopped for this reason: 0 when it
    /// was asked to, and 1, a failure at run time, when it was not.
    const fn exit_code(self) -> u8 {
        match self {
            Stop::Requested => 0,
            Stop::MaintenanceEnded => 1,
        }
    }
}

/// What the service does before anything else: it makes this process one
/// that can do TLS, that logs, and that says nothing of a panic but where
/// it happened. `Err` is the line that says why it could not.
fn start_up() -> Result<(), &'static str> {
    // The one TLS provider of this process, installed before anything can
    // ask for one: the Redis client's TLS panics without it. The call fails
    // only if a provider is installed already, and then there is one.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // From here on stdout is the log stream.
    if telemetry::init().is_err() {
        return Err("cannot start: another logger is already installed");
    }
    // Without this a panic is reported by the standard hook, which prints
    // the panic's message to stderr, whatever that message quotes.
    telemetry::install_panic_hook();
    Ok(())
}

/// Runs the service until it is told to stop.
fn run(file: Option<&Path>) -> ExitCode {
    if let Err(reason) = start_up() {
        return failed(reason);
    }

    let config = match load(file) {
        Ok(config) => config,
        Err(errors) => {
            errors.iter().for_each(ConfigError::log);
            return ExitCode::from(REFUSED);
        }
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => return failed("cannot start: the runtime could not be created"),
    };
    let store = Store::Memory(MemoryStore::new(config.memory_max_bytes));
    let state = AppState::new(config.clone(), store);
    let served = runtime.block_on(async {
        // Before the listener exists: see `stop_signal`.
        let asked = stop_signal()?;
        listen_and_serve(&config, &state, asked, maintenance(&state)).await
    });
    let stop = match served {
        Ok(stop) => stop,
        Err(reason) => return failed(reason),
    };

    // A request that outlasted the drain is cut here, with the runtime, and
    // says so in its own log line. After that nothing is left that could
    // store another item, so the count in the last line is final.
    drop(runtime);
    telemetry::shutdown_complete(state.store().items_lost_at_shutdown());
    if stop == Stop::MaintenanceEnded {
        complain("stopped: the store's maintenance task has ended");
    }
    ExitCode::from(stop.exit_code())
}

/// The future that ends when the service is asked to stop. SIGTERM is what
/// systemd and a container runtime send, SIGINT a Ctrl-C.
///
/// The handlers are installed by this call, and the service makes it before
/// it listens. A signal that arrives while the service starts is then kept
/// until the future is polled, instead of being answered with the default
/// action, which is to die on the spot.
fn stop_signal() -> Result<impl Future<Output = ()>, &'static str> {
    let (Ok(mut terminate), Ok(mut interrupt)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        return Err("cannot start: the signal handlers could not be installed");
    };
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    })
}

/// The housekeeping of the instance's store, which never ends while it
/// works.
fn maintenance(state: &Arc<AppState>) -> impl Future<Output = ()> + Send + 'static {
    let state = Arc::clone(state);
    async move { state.store().run_maintenance().await }
}

/// Listens, serves until the service has to stop, and waits for the requests
/// in progress. `Err` is the line that says why it could not start.
///
/// `asked` ends when the service is asked to stop. `maintenance` is run as a
/// task of its own and supervised: when it ends, the service stops as well.
async fn listen_and_serve(
    config: &Config,
    state: &Arc<AppState>,
    asked: impl Future<Output = ()>,
    maintenance: impl Future<Output = ()> + Send + 'static,
) -> Result<Stop, &'static str> {
    let router = app::router(Arc::clone(state));
    // Only the kind of the error is looked at: its text is the system's.
    let listener = TcpListener::bind(config.listen)
        .await
        .map_err(|error| match error.kind() {
            io::ErrorKind::AddrInUse => "cannot start: the address of ST_LISTEN is already in use",
            io::ErrorKind::AddrNotAvailable => {
                "cannot start: the address of ST_LISTEN is not an address of this host"
            }
            io::ErrorKind::PermissionDenied => {
                "cannot start: not permitted to listen on the address of ST_LISTEN \
                 (a port below 1024 takes CAP_NET_BIND_SERVICE)"
            }
            _ => "cannot start: cannot listen on the address of ST_LISTEN",
        })?;
    let mut startup = config.startup(assets::manifest_sha256());
    // The address that is listened on. It is the setting, unless the setting
    // leaves the port to the system (port 0): then only this says where the
    // service is to be found.
    if let Ok(bound) = listener.local_addr() {
        startup.listen = bound;
    }
    telemetry::startup(&startup);

    let maintenance = tokio::spawn(maintenance);
    let mut stop = Stop::Requested;
    let shutdown = async {
        stop = supervise(asked, maintenance).await;
        // Readiness fails before the line is written, so whoever reads the
        // line can rely on it.
        state.start_draining();
        telemetry::shutdown_started();
    };
    let limits = Limits::from_config(config);
    server::serve(listener, router, None, limits, shutdown).await;
    Ok(stop)
}

/// Waits for the reason to stop: the service is asked to, or the store's
/// maintenance task ends. That task never returns, so its end is a fault,
/// whether it returned or panicked, and the service does not go on without
/// it: nothing would drop expired items any more.
async fn supervise(asked: impl Future<Output = ()>, maintenance: JoinHandle<()>) -> Stop {
    tokio::select! {
        () = asked => Stop::Requested,
        _ = maintenance => Stop::MaintenanceEnded,
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::{pending, ready},
        net::SocketAddr,
        time::Duration,
    };

    use axum::{
        body::Body,
        extract::ConnectInfo,
        http::{Request, StatusCode},
    };
    use bytes::Bytes;
    use secrets_transfer::types::{ReadCount, Reads, SecretId};
    use tokio::sync::oneshot;
    use tower::ServiceExt as _;

    use super::*;

    fn parsed(arguments: &[&str]) -> Option<Command> {
        let arguments: Vec<OsString> = arguments.iter().map(OsString::from).collect();
        Command::parse(&arguments)
    }

    #[test]
    fn the_command_line_has_six_forms_and_no_other() {
        let file = || Some(PathBuf::from("/etc/secrets-transfer/config.env"));
        assert_eq!(parsed(&[]), Some(Command::Run(None)));
        assert_eq!(
            parsed(&["--config", "/etc/secrets-transfer/config.env"]),
            Some(Command::Run(file()))
        );
        assert_eq!(parsed(&["check"]), Some(Command::Check(None)));
        assert_eq!(
            parsed(&["check", "--config", "/etc/secrets-transfer/config.env"]),
            Some(Command::Check(file()))
        );
        assert_eq!(parsed(&["--help"]), Some(Command::Help));
        assert_eq!(parsed(&["-h"]), Some(Command::Help));
        assert_eq!(parsed(&["--version"]), Some(Command::Version));
        assert_eq!(parsed(&["-V"]), Some(Command::Version));
        // What follows `--config` is a file, whatever it looks like.
        assert_eq!(
            parsed(&["--config", "--help"]),
            Some(Command::Run(Some(PathBuf::from("--help"))))
        );
        assert_eq!(
            parsed(&["check", "--config", "check"]),
            Some(Command::Check(Some(PathBuf::from("check"))))
        );

        for refused in [
            &["--config"][..],
            &["check", "--config"],
            &["--config", "a", "b"],
            &["check", "--config", "a", "b"],
            &["--config=a"],
            &["-c", "a"],
            &["a"],
            &["serve"],
            &["Check"],
            &["check", "check"],
            &["check", "--help"],
            &["check", "--version"],
            &["--help", "--version"],
            &["--config", "a", "check"],
            &["-v"],
            &["-H"],
            &["--verbose"],
            &[""],
        ] {
            assert_eq!(parsed(refused), None, "{refused:?}");
        }
    }

    /// An argument that is not Unicode is a file name like any other after
    /// `--config`, and is refused like any other elsewhere.
    #[test]
    fn arguments_need_not_be_unicode() {
        use std::os::unix::ffi::OsStringExt as _;
        let odd = OsString::from_vec(vec![b'c', 0xff, b'f']);
        assert_eq!(
            Command::parse(&[OsString::from("--config"), odd.clone()]),
            Some(Command::Run(Some(PathBuf::from(odd.clone()))))
        );
        assert_eq!(Command::parse(&[odd]), None);
    }

    #[test]
    fn a_digest_is_printed_as_lowercase_hex() {
        assert_eq!(hex(&[]), "");
        assert_eq!(hex(&[0x00, 0x0f, 0xa0, 0xff]), "000fa0ff");
    }
    #[tokio::test]
    async fn the_service_stops_when_asked_and_when_maintenance_ends() {
        // Asked, with the maintenance at work as it always is.
        let working = tokio::spawn(pending::<()>());
        assert_eq!(supervise(ready(()), working).await, Stop::Requested);
        assert_eq!(Stop::Requested.exit_code(), 0);
        assert_eq!(Stop::MaintenanceEnded.exit_code(), 1);

        // Not asked, and the maintenance returns, which it must not.
        let returned = tokio::spawn(async {});
        assert_eq!(supervise(pending(), returned).await, Stop::MaintenanceEnded);

        // Not asked, and the maintenance panics.
        let panicked = tokio::spawn(async { panic!("the maintenance of a test") });
        assert_eq!(supervise(pending(), panicked).await, Stop::MaintenanceEnded);
    }

    // ----- the service, from its listener to its exit code -----

    /// On the paused clock of these tests nothing below takes any time. This
    /// ends the wait for a service that does not stop when it should.
    const PATIENCE: Duration = Duration::from_secs(60);

    /// The settings and the state of an instance that listens on a loopback
    /// port which the system picks.
    fn instance() -> (Config, Arc<AppState>) {
        let config = Config::load(None, [("ST_LISTEN", "127.0.0.1:0")]).unwrap();
        let store = Store::Memory(MemoryStore::new(config.memory_max_bytes));
        let state = AppState::new(config.clone(), store);
        (config, state)
    }

    /// Whether the instance says that it wants requests: `GET /readyz`.
    async fn is_ready(state: &Arc<AppState>) -> bool {
        let peer: SocketAddr = "203.0.113.7:40000".parse().unwrap();
        let request = Request::builder()
            .uri("/readyz")
            .extension(ConnectInfo(peer))
            .body(Body::empty())
            .unwrap();
        let router = app::router(Arc::clone(state));
        match router.oneshot(request).await.unwrap().status() {
            StatusCode::OK => true,
            StatusCode::SERVICE_UNAVAILABLE => false,
            other => panic!("the readiness check answered {other}"),
        }
    }

    /// A service whose maintenance is gone does not go on without it, and
    /// its exit code says that it did not stop by choice: systemd restarts a
    /// service that ends with 1, and leaves one alone that ends with 0.
    #[tokio::test(start_paused = true)]
    async fn a_service_whose_maintenance_ends_stops_with_exit_code_1() {
        // Nobody asks these to stop. One maintenance returns, the other
        // panics, and neither may ever do so.
        let returns = async {};
        let panics = async { panic!("the maintenance of a test") };
        let ends: [std::pin::Pin<Box<dyn Future<Output = ()> + Send>>; 2] =
            [Box::pin(returns), Box::pin(panics)];
        for maintenance in ends {
            let (config, state) = instance();
            assert!(is_ready(&state).await);
            let serving = listen_and_serve(&config, &state, pending(), maintenance);
            let stop = tokio::time::timeout(PATIENCE, serving)
                .await
                .expect("the service stops when its maintenance has ended");
            assert_eq!(stop, Ok(Stop::MaintenanceEnded));
            assert_eq!(Stop::MaintenanceEnded.exit_code(), 1);
            // It stopped the way it always does: readiness failed first.
            assert!(!is_ready(&state).await);
        }
    }

    /// The store's own maintenance is what the service runs: an item that
    /// has expired and that nobody asks for again is dropped by the sweeper,
    /// which comes round every thirty seconds. And a service that is asked
    /// to stop does so with exit code 0.
    #[tokio::test(start_paused = true)]
    async fn the_service_runs_the_stores_maintenance_until_it_is_asked_to_stop() {
        let (config, state) = instance();
        let blob = Bytes::from(vec![0x01; 64]);
        let key = SecretId::generate().unwrap().store_key();
        let once = Reads::Limited(ReadCount::ONE);
        let ten_seconds = Duration::from_secs(10);
        state
            .store()
            .put(&key, blob.clone(), once, ten_seconds)
            .await
            .unwrap();

        let (ask, asked) = oneshot::channel::<()>();
        let asked = async {
            let _ = asked.await;
        };
        let serving = listen_and_serve(&config, &state, asked, maintenance(&state));
        let watching = async {
            // The store holds the buffer of an expired item until something
            // drops the item. Nothing does here but the sweeper.
            tokio::time::sleep(Duration::from_secs(29)).await;
            assert!(!blob.is_unique());
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert!(blob.is_unique());
            assert!(is_ready(&state).await);
            ask.send(()).unwrap();
        };
        let (stop, ()) = tokio::time::timeout(PATIENCE, async { tokio::join!(serving, watching) })
            .await
            .expect("the service stops when it is asked to");
        assert_eq!(stop, Ok(Stop::Requested));
        assert_eq!(Stop::Requested.exit_code(), 0);
        assert!(!is_ready(&state).await);
    }

    /// An address that is taken is told apart from every other failure.
    #[tokio::test]
    async fn a_listener_that_cannot_be_bound_is_no_service() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen = taken.local_addr().unwrap().to_string();
        let config = Config::load(None, [("ST_LISTEN", listen.as_str())]).unwrap();
        let store = Store::Memory(MemoryStore::new(config.memory_max_bytes));
        let state = AppState::new(config.clone(), store);
        let stop = listen_and_serve(&config, &state, pending(), pending()).await;
        assert_eq!(
            stop,
            Err("cannot start: the address of ST_LISTEN is already in use")
        );
        // It never served, so it never began to shut down either.
        assert!(is_ready(&state).await);
    }

    // ----- the first steps of the service -----

    /// Set in the process that the next test starts.
    const STARTED_ALONE: &str = "SECRETS_TRANSFER_TEST_START_UP";

    /// Never passed to anything but a panic: it must not come back out.
    const PANIC_CANARY: &str = "CANARY-panic-payload";

    fn panics_counted() -> u64 {
        let text = telemetry::metrics().render();
        let line = text
            .lines()
            .find(|line| line.starts_with("secrets_transfer_panics_total "))
            .unwrap();
        line.rsplit_once(' ').unwrap().1.parse().unwrap()
    }

    /// The logger and the panic hook belong to the whole process, so the
    /// service's first steps are taken in a process of their own: this test
    /// binary again, running this one test, with its output not captured.
    /// There the test is the service as far as `start_up` goes, and then
    /// panics. Here it reads what that process wrote.
    #[test]
    fn the_service_starts_with_a_tls_provider_its_logger_and_its_panic_hook() {
        if std::env::var_os(STARTED_ALONE).is_some() {
            assert_eq!(start_up(), Ok(()));
            assert!(rustls::crypto::CryptoProvider::get_default().is_some());
            let before = panics_counted();
            let panicked = std::panic::catch_unwind(|| panic!("{PANIC_CANARY}"));
            assert!(panicked.is_err());
            assert_eq!(panics_counted(), before + 1);
            // A process has one logger. A second start says so, in a line
            // of its own, and does not go on as if it had one.
            assert_eq!(
                start_up(),
                Err("cannot start: another logger is already installed")
            );
            return;
        }
        let name = "the_service_starts_with_a_tls_provider_its_logger_and_its_panic_hook";
        let module = module_path!().split_once("::").unwrap().1;
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("{module}::{name}"), "--nocapture"])
            .env(STARTED_ALONE, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        // "1 passed" shows that the process ran the test: a name that
        // matches nothing runs nothing and still succeeds.
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}{stderr}"
        );

        // The test harness writes to the same stream. The service's lines
        // are the JSON: one, which says where the panic happened.
        let lines: Vec<serde_json::Value> = stdout
            .lines()
            .filter_map(|line| serde_json::from_str(&line[line.find('{')?..]).ok())
            .collect();
        assert_eq!(lines.len(), 1, "{stdout}");
        assert_eq!(lines[0]["event"], "panic");
        assert_eq!(lines[0]["file"], file!());
        assert!(lines[0]["line"].as_u64().is_some_and(|line| line > 0));
        // What the panic said is in neither stream. The standard hook, which
        // the service replaces, would have printed it to stderr.
        assert!(!stdout.contains("CANARY"), "{stdout}");
        assert!(!stderr.contains("CANARY"), "{stderr}");
    }
}
