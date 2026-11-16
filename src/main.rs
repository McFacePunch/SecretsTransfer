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
    net::SocketAddr,
    path::{Path, PathBuf},
    pin::Pin,
    process::ExitCode,
    sync::Arc,
    task::Poll,
    time::Duration,
};

use secrets_transfer::{
    VERSION,
    app::{self, AppState},
    assets,
    config::{Config, ConfigError, Key, process_environment},
    listeners,
    server::{self, ClientCap, Limits, TlsConfig},
    store::{MemoryStore, Store},
    telemetry,
    tls::{self, Reloader},
};
use tokio::{
    net::TcpListener,
    signal::unix::{Signal, SignalKind, signal},
    sync::{Notify, watch},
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

/// Built-in TLS as it is when the settings are loaded: what reloads the
/// certificate, and where an accept loop finds the one to serve.
type Tls = (Reloader, TlsConfig);

/// The settings from the config file, if one is named, and the environment,
/// and with them the certificate and key that they name, if they name any.
/// The service and `check` both get them here, so that `check` passes
/// exactly what the service would start with.
///
/// A certificate or key that does not load is an error of the settings like
/// every other. Whether TLS is served is decided here and nowhere else:
/// there is TLS exactly if the settings name a certificate, and then it is
/// the one that was loaded here.
fn load(file: Option<&Path>) -> Result<(Config, Option<Tls>), Vec<ConfigError>> {
    let config = Config::from_file(file, process_environment())?;
    // TEMPORARY: phase 5 deletes this line with the function it calls.
    config.refuse_unbuilt()?;
    let tls = match &config.tls {
        Some(files) => {
            let loaded = tls::load(files).map_err(|failure| vec![ConfigError::tls(failure)])?;
            Some(Reloader::new(files.clone(), loaded))
        }
        None => None,
    };
    Ok((config, tls))
}

/// What `check` says of a panic, and all that it says of one.
const PANICKED: &str = "check failed: this program panicked, which is a fault of its own; what the panic said is not printed";

/// Replaces the panic hook with one that says that there was a panic, and
/// nothing of it. The standard hook prints the message of a panic, and a
/// message can quote whatever the code that panicked was reading: here
/// that is the config file and the key file. The service replaces the hook
/// for the same reason, with one that writes to its log
/// (`telemetry::install_panic_hook`).
fn say_nothing_of_a_panic() {
    std::panic::set_hook(Box::new(|_| complain(PANICKED)));
}

/// `secrets-transfer check`: prints the settings in effect, or what is
/// wrong with them. It loads the certificate and its key as the service
/// does, and listens on nothing.
fn check(file: Option<&Path>) -> ExitCode {
    check_with(|| load(file))
}

/// What `check` does, with `load` to get it the settings: in the process
/// that is [`load`], and a test puts one in its place that panics.
///
/// Every value comes from [`Config::redacted`] and every error is a
/// [`ConfigError`], which has no field for a value, and a panic is
/// reported in one fixed line. So nothing that is printed here can be a
/// credential, or a part of the key file, whatever the files or the
/// environment hold.
fn check_with(load: impl FnOnce() -> Result<(Config, Option<Tls>), Vec<ConfigError>>) -> ExitCode {
    // Before a byte is read: a parser that panics has to find this hook in
    // the place of the standard one.
    say_nothing_of_a_panic();
    let config = match load() {
        Ok((config, _tls)) => config,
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

const NO_SIGNAL_HANDLERS: &str = "cannot start: the signal handlers could not be installed";

/// How long the end of the process waits for work that the runtime cannot
/// drop: a thread that is still reading the certificate files. A file
/// system that hangs must not keep a service from ending. With this time
/// on top of the twenty seconds for its requests, a service is still
/// inside the thirty seconds that systemd and the Compose file give it to
/// stop.
const RUNTIME_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// A task that runs for as long as the service serves. None of them ends
/// while it works, so the end of one is a fault, whether it returned or
/// panicked, and the service does not go on without it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Task {
    /// The accept loop of `ST_LISTEN`.
    Listener,
    /// The accept loop of `ST_HTTP_REDIRECT_LISTEN`.
    RedirectListener,
    /// The accept loop of `ST_METRICS_LISTEN`.
    MetricsListener,
    /// The housekeeping of the store: without it nothing drops expired
    /// items any more.
    Maintenance,
    /// What keeps the certificate in step with its files.
    Reloader,
    /// What takes SIGHUP.
    Hangup,
}

impl Task {
    /// Whether the task is an accept loop. Those end by themselves once
    /// shutdown has begun and their connections are done, and are waited
    /// for. The others have no end, and go with the runtime.
    const fn is_accept_loop(self) -> bool {
        matches!(
            self,
            Task::Listener | Task::RedirectListener | Task::MetricsListener
        )
    }

    /// What a service says on stderr that stopped because this task ended.
    const fn obituary(self) -> &'static str {
        match self {
            Task::Listener => "stopped: the listener of ST_LISTEN has ended",
            Task::RedirectListener => "stopped: the listener of ST_HTTP_REDIRECT_LISTEN has ended",
            Task::MetricsListener => "stopped: the listener of ST_METRICS_LISTEN has ended",
            Task::Maintenance => "stopped: the store's maintenance task has ended",
            Task::Reloader => "stopped: the task that reloads the certificate has ended",
            Task::Hangup => "stopped: the task that takes SIGHUP has ended",
        }
    }
}

/// Why the service stops serving.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    /// A signal asked for it.
    Requested,
    /// One of its tasks is gone.
    Ended(Task),
}

impl Stop {
    /// How a service ends that stopped for this reason: what it says on
    /// stderr, if anything, and its exit code. That is 0 when it was asked
    /// to stop. When it lost a task it says which, and the code is 1, a
    /// failure at run time: systemd starts such a service again, and
    /// leaves one alone that ended with 0.
    const fn ending(self) -> (Option<&'static str>, u8) {
        match self {
            Stop::Requested => (None, 0),
            Stop::Ended(task) => (Some(task.obituary()), 1),
        }
    }
}

/// The tasks of a running service, each under its name.
#[derive(Default)]
struct Tasks(Vec<(Task, JoinHandle<()>)>);

impl Tasks {
    /// Starts `work` as a task of the service. Whatever runs for as long
    /// as the service does is started here and nowhere else, so that none
    /// of it runs unwatched.
    fn start(&mut self, task: Task, work: impl Future<Output = ()> + Send + 'static) {
        self.0.push((task, tokio::spawn(work)));
    }

    /// Waits until one of the tasks has ended, whether it returned or
    /// panicked, and says which. That task is no longer among the others
    /// afterwards.
    async fn first_ended(&mut self) -> Task {
        std::future::poll_fn(|cx| {
            let ended = self
                .0
                .iter_mut()
                .position(|(_, handle)| Pin::new(handle).poll(cx).is_ready());
            match ended {
                // Taken out: a handle that has answered must not be asked
                // again.
                Some(index) => Poll::Ready(self.0.swap_remove(index).0),
                None => Poll::Pending,
            }
        })
        .await
    }

    /// Waits for the accept loops, which end when their connections are
    /// done or have had the time that shutdown gives them.
    async fn drained(self) {
        for (task, handle) in self.0 {
            if task.is_accept_loop() {
                // An error is a loop that panicked, and that has no
                // connections to wait for either.
                let _ = handle.await;
            }
        }
    }
}

/// Something that runs until the runtime ends it.
type Work = Pin<Box<dyn Future<Output = ()> + Send>>;

/// What the service runs besides its accept loops. In the process these are
/// built by [`background`]; a test puts its own in their place.
struct Background {
    /// The housekeeping of the store.
    maintenance: Work,
    /// What takes SIGHUP.
    hangups: Work,
    /// With built-in TLS: where the accept loop finds the certificate to
    /// serve, and what keeps that in step with the files.
    tls: Option<(TlsConfig, Work)>,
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
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => return failed("cannot start: the runtime could not be created"),
    };
    // SIGHUP is taken over here, before the settings are read: what a
    // process does with a SIGHUP that it has not asked for is to die, and
    // `systemctl reload` must never end a service, whether it has a
    // certificate to reload or not. A signal that arrives from here on is
    // kept until the service is there to act on it.
    let hangup = {
        // A signal stream belongs to a runtime and is made within one.
        let _within = runtime.enter();
        match signal(SignalKind::hangup()) {
            Ok(hangup) => hangup,
            Err(_) => return failed(NO_SIGNAL_HANDLERS),
        }
    };

    let (config, tls) = match load(file) {
        Ok(loaded) => loaded,
        Err(errors) => {
            errors.iter().for_each(ConfigError::log);
            return ExitCode::from(REFUSED);
        }
    };
    let store = Store::Memory(MemoryStore::new(config.memory_max_bytes));
    let state = AppState::new(config.clone(), store);
    let served = runtime.block_on(async {
        // Before any listener exists: see `stop_signal`.
        let asked = stop_signal()?;
        let listening = Listeners::bind(&config).await?;
        let background = background(&state, tls, hangup);
        let stop = serve_until_stopped(&config, &state, listening, asked, background).await;
        Ok::<Stop, String>(stop)
    });
    match served {
        Ok(stop) => conclude(runtime, &state, stop),
        Err(reason) => failed(&reason),
    }
}

/// The end of a service that has stopped serving for the reason `stop`:
/// the end of its runtime, the last line of its log, what it says on
/// stderr if it lost a task, and its exit code.
fn conclude(runtime: tokio::runtime::Runtime, state: &AppState, stop: Stop) -> ExitCode {
    // A request that outlasted the drain is cut here, with the runtime, and
    // says so in its own log line. After that nothing is left that could
    // store another item, so the count in the last line is final.
    //
    // The runtime is not dropped, which would end every task on it as well
    // and would then wait without end for a thread that is stuck in reading
    // the certificate files: here such a thread is given
    // `RUNTIME_SHUTDOWN_GRACE` and is then left behind.
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_GRACE);
    telemetry::shutdown_complete(state.store().items_lost_at_shutdown());
    let (said, code) = stop.ending();
    if let Some(line) = said {
        complain(line);
    }
    ExitCode::from(code)
}

/// The future that ends when the service is asked to stop. SIGTERM is what
/// systemd and a container runtime send, SIGINT a Ctrl-C.
///
/// The handlers are installed by this call, and the service makes it before
/// it listens. A signal that arrives while the service starts is then kept
/// until the future is polled, instead of being answered with the default
/// action, which is to die on the spot. They are not installed earlier
/// than that: while the settings and the certificate are still being read,
/// dying on the spot is the right answer.
fn stop_signal() -> Result<impl Future<Output = ()>, String> {
    let (Ok(mut terminate), Ok(mut interrupt)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        return Err(NO_SIGNAL_HANDLERS.to_owned());
    };
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    })
}

/// What a SIGHUP does: `reload` is told, which is what the certificate
/// reloader waits for. A service without built-in TLS has no reloader, and
/// then nobody hears it: the signal is taken all the same, and does
/// nothing.
async fn hangups(mut hangup: Signal, reload: Arc<Notify>) {
    // The stream of a signal has no end, so neither has this.
    while hangup.recv().await.is_some() {
        // `notify_one` and not `notify_waiters`: it is kept for a reloader
        // that is busy with a load.
        reload.notify_one();
    }
}

/// The housekeeping of the instance's store, which never ends while it
/// works.
fn maintenance(state: &Arc<AppState>) -> impl Future<Output = ()> + Send + 'static {
    let state = Arc::clone(state);
    async move { state.store().run_maintenance().await }
}

/// What the service runs besides its accept loops: the store's
/// housekeeping, what takes SIGHUP, and with built-in TLS the reloader of
/// the certificate, which a SIGHUP tells to load at once.
fn background(state: &Arc<AppState>, tls: Option<Tls>, hangup: Signal) -> Background {
    let reload = Arc::new(Notify::new());
    let tls = tls.map(|(reloader, served)| {
        let reloading: Work = Box::pin(reloader.run(Arc::clone(&reload)));
        (served, reloading)
    });
    Background {
        maintenance: Box::pin(maintenance(state)),
        hangups: Box::pin(hangups(hangup, reload)),
        tls,
    }
}

/// The sockets that the service listens on.
struct Listeners {
    main: TcpListener,
    redirect: Option<TcpListener>,
    metrics: Option<TcpListener>,
}

impl Listeners {
    /// Listens on every address that the settings name: `ST_LISTEN`, then
    /// the redirect listener, then the metrics listener. All of them are
    /// bound before anything is served, so that a service which cannot
    /// have one of its ports has served nobody. `Err` is the line that
    /// says which setting it could not listen on.
    async fn bind(config: &Config) -> Result<Self, String> {
        let main = listen(Key::Listen, config.listen).await?;
        let redirect = match &config.redirect {
            Some(redirect) => Some(listen(Key::HttpRedirectListen, redirect.listen).await?),
            None => None,
        };
        let metrics = match config.metrics_listen {
            Some(address) => Some(listen(Key::MetricsListen, address).await?),
            None => None,
        };
        Ok(Self {
            main,
            redirect,
            metrics,
        })
    }

    /// The start-up event of a service that listens on these sockets: the
    /// settings, with the addresses that are listened on in the place of
    /// those that the settings name. The two differ where a setting leaves
    /// the port to the system (port 0), and then only this event says where
    /// a listener is to be found.
    fn startup(&self, config: &Config) -> telemetry::Startup {
        let bound = |listener: Option<&TcpListener>| listener?.local_addr().ok();
        let mut startup = config.startup(assets::manifest_sha256());
        startup.listen = bound(Some(&self.main)).unwrap_or(startup.listen);
        startup.redirect_listen = bound(self.redirect.as_ref()).or(startup.redirect_listen);
        startup.metrics_listen = bound(self.metrics.as_ref()).or(startup.metrics_listen);
        startup
    }
}

/// Listens on `address`, which is the address of `setting`. `Err` is the
/// line that says why not.
async fn listen(setting: Key, address: SocketAddr) -> Result<TcpListener, String> {
    TcpListener::bind(address)
        .await
        .map_err(|error| cannot_listen(setting, error.kind()))
}

/// The line that says why the address of `setting` cannot be listened on.
/// It names the setting and never the address, and only the kind of the
/// error is looked at: its text is the system's.
fn cannot_listen(setting: Key, kind: io::ErrorKind) -> String {
    let name = setting.name();
    match kind {
        io::ErrorKind::AddrInUse => {
            format!("cannot start: the address of {name} is already in use")
        }
        io::ErrorKind::AddrNotAvailable => {
            format!("cannot start: the address of {name} is not an address of this host")
        }
        io::ErrorKind::PermissionDenied => format!(
            "cannot start: not permitted to listen on the address of {name} \
             (a port below 1024 takes CAP_NET_BIND_SERVICE)"
        ),
        _ => format!("cannot start: cannot listen on the address of {name}"),
    }
}

/// Serves on `listening` until the service has to stop, and waits for the
/// requests in progress.
///
/// `asked` ends when the service is asked to stop. Every accept loop and
/// everything in `background` runs as a task of its own and is watched:
/// when one of them ends, the service stops as well.
async fn serve_until_stopped(
    config: &Config,
    state: &Arc<AppState>,
    listening: Listeners,
    asked: impl Future<Output = ()>,
    background: Background,
) -> Stop {
    telemetry::startup(&listening.startup(config));
    let (tls, reloading) = background.tls.unzip();
    if tls.is_some() {
        telemetry::tls_loaded();
    }

    // Turns true when shutdown begins. Every accept loop watches it, so
    // every listener closes at the same moment, and the twenty seconds
    // that each gives its requests in progress run at the same time.
    let (closing, _) = watch::channel(false);
    let closed = || {
        let mut closing = closing.subscribe();
        async move {
            // An error is a sender that is gone, and with it the service.
            let _ = closing.wait_for(|closing| *closing).await;
        }
    };

    let mut tasks = Tasks::default();
    let clients = ClientCap {
        proxies: config.trusted_proxies.clone(),
        connections: state.connections(),
    };
    tasks.start(
        Task::Listener,
        server::serve_with_client_cap(
            listening.main,
            app::router(Arc::clone(state)),
            tls,
            clients,
            Limits::from_config(config),
            closed(),
        ),
    );
    // Plain HTTP on both, whatever the listener of the application speaks:
    // one is there for the clients that did not ask for HTTPS, and the
    // other is no client's to reach.
    if let (Some(listener), Some(redirect)) = (listening.redirect, &config.redirect) {
        let router = listeners::redirect(&redirect.origin);
        let limits = Limits::redirect();
        tasks.start(
            Task::RedirectListener,
            server::serve(listener, router, None, limits, closed()),
        );
    }
    if let Some(listener) = listening.metrics {
        let router = listeners::metrics();
        let limits = Limits::metrics();
        tasks.start(
            Task::MetricsListener,
            server::serve(listener, router, None, limits, closed()),
        );
    }
    tasks.start(Task::Maintenance, background.maintenance);
    tasks.start(Task::Hangup, background.hangups);
    if let Some(reloading) = reloading {
        tasks.start(Task::Reloader, reloading);
    }

    let stop = supervise(asked, &mut tasks).await;
    // Readiness fails before the line is written, so whoever reads the
    // line can rely on it.
    state.start_draining();
    telemetry::shutdown_started();
    closing.send_replace(true);
    tasks.drained().await;
    stop
}

/// Waits for the reason to stop: the service is asked to, or one of its
/// tasks ends.
async fn supervise(asked: impl Future<Output = ()>, tasks: &mut Tasks) -> Stop {
    tokio::select! {
        () = asked => Stop::Requested,
        task = tasks.first_ended() => Stop::Ended(task),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::{pending, ready},
        sync::mpsc,
        task::{Context, Waker},
    };

    use axum::{
        body::Body,
        extract::ConnectInfo,
        http::{Request, StatusCode},
    };
    use bytes::Bytes;
    use rustls::pki_types::PrivateKeyDer;
    use secrets_transfer::{
        limits::CONNECTIONS_PER_CLIENT,
        types::{ReadCount, Reads, SecretId},
    };
    use tokio::{io::AsyncReadExt as _, net::TcpStream, sync::oneshot};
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
    // ----- the tasks of the service -----

    /// On the paused clock of these tests nothing below takes any time. This
    /// ends the wait for a service that does not stop when it should.
    const PATIENCE: Duration = Duration::from_secs(60);

    const EVERY_TASK: [Task; 6] = [
        Task::Listener,
        Task::RedirectListener,
        Task::MetricsListener,
        Task::Maintenance,
        Task::Reloader,
        Task::Hangup,
    ];

    /// How a task ends that must not end.
    #[derive(Clone, Copy, Debug)]
    enum Ending {
        Returns,
        Panics,
    }

    fn ending(how: Ending) -> Work {
        match how {
            Ending::Returns => Box::pin(async {}),
            Ending::Panics => Box::pin(async { panic!("the task of a test") }),
        }
    }

    #[tokio::test]
    async fn the_service_stops_when_asked_and_when_any_of_its_tasks_ends() {
        // Asked, with every task at work as it always is.
        let mut tasks = Tasks::default();
        for task in EVERY_TASK {
            tasks.start(task, pending());
        }
        assert_eq!(supervise(ready(()), &mut tasks).await, Stop::Requested);
        assert_eq!(tasks.0.len(), 6);

        // Not asked, and one task ends, which none of them may: whichever
        // it is, and whether it returns or panics.
        for ended in EVERY_TASK {
            for how in [Ending::Returns, Ending::Panics] {
                let mut tasks = Tasks::default();
                for task in EVERY_TASK {
                    if task == ended {
                        tasks.start(task, ending(how));
                    } else {
                        tasks.start(task, pending());
                    }
                }
                let stop = tokio::time::timeout(PATIENCE, supervise(pending(), &mut tasks))
                    .await
                    .expect("the end of a task is noticed");
                assert_eq!(stop, Stop::Ended(ended), "{how:?}");
                // The others are still there, to be waited for or dropped.
                let left: Vec<Task> = tasks.0.iter().map(|(task, _)| *task).collect();
                assert_eq!(left.len(), 5);
                assert!(!left.contains(&ended));
            }
        }
    }

    /// Shutdown waits for the accept loops and for nothing else: what runs
    /// besides them has no end to wait for.
    #[tokio::test]
    async fn shutdown_waits_for_the_accept_loops_and_for_nothing_else() {
        let accept_loops: Vec<Task> = EVERY_TASK
            .into_iter()
            .filter(|task| task.is_accept_loop())
            .collect();
        assert_eq!(
            accept_loops,
            [
                Task::Listener,
                Task::RedirectListener,
                Task::MetricsListener
            ]
        );

        let (finish, finished) = watch::channel(false);
        let mut tasks = Tasks::default();
        for task in EVERY_TASK {
            let mut finished = finished.clone();
            if task.is_accept_loop() {
                tasks.start(task, async move {
                    let _ = finished.wait_for(|finished| *finished).await;
                });
            } else {
                tasks.start(task, pending());
            }
        }
        let mut drained = Box::pin(tasks.drained());
        // Not while an accept loop is still at work.
        let waiting = tokio::time::timeout(Duration::from_millis(50), &mut drained);
        assert!(waiting.await.is_err());
        finish.send(true).unwrap();
        tokio::time::timeout(PATIENCE, drained)
            .await
            .expect("the accept loops have ended, and the other tasks never do");
    }

    /// What the process does with the reason for which it stopped: the
    /// line that it writes to stderr and the code that it exits with. A
    /// service that was asked to stop says nothing and exits with 0. One
    /// that lost a task says which, and exits with 1: systemd restarts a
    /// service that ends with 1, and leaves one alone that ends with 0.
    #[test]
    fn a_service_that_lost_a_task_says_which_and_exits_with_1() {
        assert_eq!(Stop::Requested.ending(), (None, 0));
        let endings: Vec<(Option<&str>, u8)> = EVERY_TASK
            .into_iter()
            .map(|task| Stop::Ended(task).ending())
            .collect();
        assert_eq!(
            endings,
            [
                (Some("stopped: the listener of ST_LISTEN has ended"), 1),
                (
                    Some("stopped: the listener of ST_HTTP_REDIRECT_LISTEN has ended"),
                    1
                ),
                (
                    Some("stopped: the listener of ST_METRICS_LISTEN has ended"),
                    1
                ),
                (Some("stopped: the store's maintenance task has ended"), 1),
                (
                    Some("stopped: the task that reloads the certificate has ended"),
                    1
                ),
                (Some("stopped: the task that takes SIGHUP has ended"), 1),
            ]
        );
    }

    // ----- the service, from its listeners to its exit code -----

    /// The settings and the state of an instance that listens on loopback
    /// ports which the system picks.
    fn instance(settings: &[(&str, &str)]) -> (Config, Arc<AppState>) {
        let mut settings = settings.to_vec();
        settings.push(("ST_LISTEN", "127.0.0.1:0"));
        let config = Config::load(None, settings).unwrap();
        let store = Store::Memory(MemoryStore::new(config.memory_max_bytes));
        let state = AppState::new(config.clone(), store);
        (config, state)
    }

    /// Every listener that there can be, and built-in TLS.
    const EVERYTHING: [(&str, &str); 5] = [
        ("ST_TLS_CERT", "/tls/fullchain.pem"),
        ("ST_TLS_KEY", "/tls/privkey.pem"),
        ("ST_HTTP_REDIRECT_LISTEN", "127.0.0.1:0"),
        ("ST_PUBLIC_ORIGIN", "https://secrets.example.com"),
        ("ST_METRICS_LISTEN", "127.0.0.1:0"),
    ];

    /// What an accept loop serves with built-in TLS: a certificate of this
    /// test's own making, which no file ever held.
    fn certificate() -> TlsConfig {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let key = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], key)
            .unwrap();
        watch::channel(Arc::new(config)).1
    }

    /// What runs besides the accept loops of a service with built-in TLS,
    /// with nothing in it that ever ends: as it is while everything works.
    fn at_work() -> Background {
        Background {
            maintenance: Box::pin(pending()),
            hangups: Box::pin(pending()),
            tls: Some((certificate(), Box::pin(pending()))),
        }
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

    /// A service that has lost one of its tasks does not go on without it,
    /// and its exit code says that it did not stop by choice: systemd
    /// restarts a service that ends with 1, and leaves one alone that ends
    /// with 0. Here it is each of the tasks that the service is handed,
    /// with every listener that there can be at work beside it.
    #[tokio::test(start_paused = true)]
    async fn a_service_that_loses_a_task_stops_with_exit_code_1() {
        for lost in [Task::Maintenance, Task::Hangup, Task::Reloader] {
            for how in [Ending::Returns, Ending::Panics] {
                let (config, state) = instance(&EVERYTHING);
                assert!(is_ready(&state).await);
                let listening = Listeners::bind(&config).await.unwrap();
                // Nobody asks this service to stop.
                let mut background = at_work();
                match lost {
                    Task::Maintenance => background.maintenance = ending(how),
                    Task::Hangup => background.hangups = ending(how),
                    _ => background.tls = Some((certificate(), ending(how))),
                }
                let serving =
                    serve_until_stopped(&config, &state, listening, pending(), background);
                let stop = tokio::time::timeout(PATIENCE, serving)
                    .await
                    .expect("the service stops when one of its tasks has ended");
                assert_eq!(stop, Stop::Ended(lost), "{how:?}");
                assert_eq!(stop.ending().1, 1);
                // It stopped the way it always does: readiness failed first.
                assert!(!is_ready(&state).await);
            }
        }
    }

    /// The store's own maintenance is what the service runs: an item that
    /// has expired and that nobody asks for again is dropped by the sweeper,
    /// which comes round every thirty seconds. And a service that is asked
    /// to stop does so with exit code 0.
    #[tokio::test(start_paused = true)]
    async fn the_service_runs_the_stores_maintenance_until_it_is_asked_to_stop() {
        let (config, state) = instance(&[]);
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
        let listening = Listeners::bind(&config).await.unwrap();
        let background = Background {
            maintenance: Box::pin(maintenance(&state)),
            hangups: Box::pin(pending()),
            tls: None,
        };
        let serving = serve_until_stopped(&config, &state, listening, asked, background);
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
        assert_eq!(stop, Stop::Requested);
        assert_eq!(stop.ending().1, 0);
        assert!(!is_ready(&state).await);
    }

    /// Every listener is bound before anything is served, in the order of
    /// the settings, and the one that cannot be is named by its setting.
    /// An address that is taken is told apart from every other failure.
    #[tokio::test]
    async fn a_listener_that_cannot_be_bound_is_named_by_its_setting() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let taken = taken.local_addr().unwrap().to_string();
        // A second one, for the settings in which two listeners find their
        // address taken: no two of them may be given the same.
        let also_taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let also_taken = also_taken.local_addr().unwrap().to_string();
        let origin = ("ST_PUBLIC_ORIGIN", "https://secrets.example.com");
        let free = "127.0.0.1:0";
        let refused = async |settings: &[(&str, &str)]| {
            let config = Config::load(None, settings.iter().copied()).unwrap();
            Listeners::bind(&config).await.err()
        };

        for (settings, setting) in [
            (&[("ST_LISTEN", taken.as_str())][..], "ST_LISTEN"),
            (
                &[
                    ("ST_LISTEN", free),
                    ("ST_HTTP_REDIRECT_LISTEN", taken.as_str()),
                    origin,
                    ("ST_METRICS_LISTEN", free),
                ],
                "ST_HTTP_REDIRECT_LISTEN",
            ),
            (
                &[
                    ("ST_LISTEN", free),
                    ("ST_HTTP_REDIRECT_LISTEN", free),
                    origin,
                    ("ST_METRICS_LISTEN", taken.as_str()),
                ],
                "ST_METRICS_LISTEN",
            ),
            // The first that fails is the one that is named.
            (
                &[
                    ("ST_LISTEN", taken.as_str()),
                    ("ST_METRICS_LISTEN", also_taken.as_str()),
                ],
                "ST_LISTEN",
            ),
            (
                &[
                    ("ST_LISTEN", free),
                    ("ST_HTTP_REDIRECT_LISTEN", taken.as_str()),
                    origin,
                    ("ST_METRICS_LISTEN", also_taken.as_str()),
                ],
                "ST_HTTP_REDIRECT_LISTEN",
            ),
        ] {
            let line = format!("cannot start: the address of {setting} is already in use");
            assert_eq!(refused(settings).await, Some(line), "{settings:?}");
        }
        // Neither the address nor what the system said of it is in a line.
        let line = refused(&[("ST_LISTEN", taken.as_str())]).await.unwrap();
        assert!(!line.contains("127.0.0.1") && !line.contains(&taken));

        // An address that no interface of this host has: this one is
        // reserved for documentation (RFC 5737).
        let elsewhere = [("ST_LISTEN", free), ("ST_METRICS_LISTEN", "192.0.2.1:0")];
        assert_eq!(
            refused(&elsewhere).await.as_deref(),
            Some("cannot start: the address of ST_METRICS_LISTEN is not an address of this host")
        );
    }

    /// Why an address cannot be listened on is told by the kind of the
    /// error, in one of four lines. A port that this user may not have
    /// cannot be asked for in a test, so the lines are written out here.
    #[test]
    fn a_listener_that_cannot_be_bound_says_why_in_one_of_four_lines() {
        use io::ErrorKind::{
            AddrInUse, AddrNotAvailable, InvalidInput, Other, OutOfMemory, PermissionDenied,
        };
        for (setting, name) in [
            (Key::Listen, "ST_LISTEN"),
            (Key::HttpRedirectListen, "ST_HTTP_REDIRECT_LISTEN"),
            (Key::MetricsListen, "ST_METRICS_LISTEN"),
        ] {
            assert_eq!(
                cannot_listen(setting, AddrInUse),
                format!("cannot start: the address of {name} is already in use")
            );
            assert_eq!(
                cannot_listen(setting, AddrNotAvailable),
                format!("cannot start: the address of {name} is not an address of this host")
            );
            assert_eq!(
                cannot_listen(setting, PermissionDenied),
                format!(
                    "cannot start: not permitted to listen on the address of {name} \
                     (a port below 1024 takes CAP_NET_BIND_SERVICE)"
                )
            );
            for kind in [Other, InvalidInput, OutOfMemory] {
                assert_eq!(
                    cannot_listen(setting, kind),
                    format!("cannot start: cannot listen on the address of {name}")
                );
            }
        }
    }

    /// The start-up event says where each listener is to be found: the
    /// ports that the system picked, where the settings left them to it.
    #[tokio::test]
    async fn the_start_up_event_names_the_addresses_that_are_listened_on() {
        let (config, _) = instance(&EVERYTHING);
        let listening = Listeners::bind(&config).await.unwrap();
        let startup = listening.startup(&config);
        let bound = [
            startup.listen,
            startup.redirect_listen.unwrap(),
            startup.metrics_listen.unwrap(),
        ];
        assert_eq!(bound[0], listening.main.local_addr().unwrap());
        assert_eq!(
            bound[1],
            listening.redirect.as_ref().unwrap().local_addr().unwrap()
        );
        assert_eq!(
            bound[2],
            listening.metrics.as_ref().unwrap().local_addr().unwrap()
        );
        for address in bound {
            assert!(address.ip().is_loopback());
            assert_ne!(address.port(), 0);
        }
        assert!(bound[0] != bound[1] && bound[1] != bound[2] && bound[0] != bound[2]);
        assert!(startup.tls);

        // A service without the two listeners has neither socket, and its
        // event names neither.
        let (config, _) = instance(&[]);
        let listening = Listeners::bind(&config).await.unwrap();
        assert!(listening.redirect.is_none() && listening.metrics.is_none());
        let startup = listening.startup(&config);
        assert_ne!(startup.listen.port(), 0);
        assert_eq!(startup.redirect_listen, None);
        assert_eq!(startup.metrics_listen, None);
        assert!(!startup.tls);
    }

    /// A client is held to one number of connections, whether it connects
    /// itself or a trusted proxy names it. So the accept loop and the
    /// application have to count with the same counters, and the service is
    /// where the two are given them. Here a client has its 64 connections
    /// open, which the accept loop counted, and the application is then
    /// handed a request that a proxy passes on for that client.
    #[tokio::test]
    async fn the_accept_loop_and_the_application_count_a_clients_connections_together() {
        // The proxy is elsewhere. This host, which connects below, is a
        // client like any other.
        let (config, state) = instance(&[("ST_TRUSTED_PROXIES", "10.0.0.0/8")]);
        let listening = Listeners::bind(&config).await.unwrap();
        let address = listening.main.local_addr().unwrap();
        let (ask, asked) = oneshot::channel::<()>();
        let asked = async {
            let _ = asked.await;
        };
        let background = Background {
            maintenance: Box::pin(pending()),
            hangups: Box::pin(pending()),
            tls: None,
        };
        let serving = serve_until_stopped(&config, &state, listening, asked, background);

        // What the application answers to a health check that the proxy
        // passes on for `client`.
        let through_the_proxy = async |client: &'static str| {
            let proxy: SocketAddr = "10.0.0.1:40000".parse().unwrap();
            let request = Request::builder()
                .uri("/healthz")
                .extension(ConnectInfo(proxy))
                .header("x-forwarded-for", client)
                .body(Body::empty())
                .unwrap();
            let router = app::router(Arc::clone(&state));
            router.oneshot(request).await.unwrap().status()
        };
        let clients = async {
            // As many connections as one client may have, which say nothing
            // and stay open.
            let mut held = Vec::new();
            for _ in 0..CONNECTIONS_PER_CLIENT {
                held.push(TcpStream::connect(address).await.unwrap());
            }
            // One more is closed as soon as it is taken. Connections are
            // taken in the order they arrive, so the 64 before it have been
            // taken and counted by then.
            let mut one_more = TcpStream::connect(address).await.unwrap();
            let mut sent = Vec::new();
            tokio::time::timeout(PATIENCE, one_more.read_to_end(&mut sent))
                .await
                .expect("a client at its cap is turned away")
                .unwrap();
            assert_eq!(sent, b"");

            // The application finds the client at its cap as well, and
            // serves another client that the same proxy names.
            assert_eq!(
                through_the_proxy("127.0.0.1").await,
                StatusCode::SERVICE_UNAVAILABLE
            );
            assert_eq!(through_the_proxy("192.0.2.7").await, StatusCode::OK);
            // And the other way round: a request in progress that the proxy
            // names the client for takes the place that a connection of the
            // client has given up.
            drop(held.pop());
            let served_again = async {
                while through_the_proxy("127.0.0.1").await != StatusCode::OK {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            };
            tokio::time::timeout(PATIENCE, served_again)
                .await
                .expect("a connection that has gone gives its place back");

            drop(held);
            ask.send(()).unwrap();
        };
        let (stop, ()) = tokio::time::timeout(PATIENCE, async { tokio::join!(serving, clients) })
            .await
            .expect("the service stops when it is asked to");
        assert_eq!(stop, Stop::Requested);
    }

    /// A SIGHUP that arrives while the reloader is busy with a load is kept
    /// for it: when the load is done, the reloader finds that it was told,
    /// and loads once more. A renewal that is signalled in that moment
    /// would otherwise wait for the next load, five minutes later.
    ///
    /// The signal is a real one, sent to this process, which takes it the
    /// way the service does. The reloader is the test: it does not wait to
    /// be told while the signal arrives, and asks afterwards.
    #[tokio::test]
    async fn a_sighup_that_arrives_during_a_load_is_kept_for_the_reloader() {
        // From here on a SIGHUP does not end this process.
        let hangup = signal(SignalKind::hangup()).unwrap();
        let reload = Arc::new(Notify::new());
        let taking = tokio::spawn(hangups(hangup, Arc::clone(&reload)));
        // Whether the reloader was told, as it finds out when it comes back
        // from a load: it asks, and does not wait for an answer.
        let was_told = || {
            let mut asking = std::pin::pin!(reload.notified());
            let mut context = Context::from_waker(Waker::noop());
            asking.as_mut().poll(&mut context).is_ready()
        };
        assert!(!was_told());

        let sent = std::process::Command::new("kill")
            .args(["-HUP", &std::process::id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());
        // Nobody waits to be told while the signal is taken: between two
        // looks the reloader is not there at all.
        let told = async {
            while !was_told() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        };
        tokio::time::timeout(PATIENCE, told)
            .await
            .expect("a SIGHUP is kept for a reloader that is busy");
        // One signal is one more load, and no more than one.
        assert!(!was_told());
        assert!(!taking.is_finished());
    }

    /// The end of a service that has lost a task, as the process makes it,
    /// and with a thread that is stuck, as one is that reads a certificate
    /// file from a file system which does not answer.
    ///
    /// The thread does not keep the service from ending. It is given five
    /// seconds and is then left behind. Those five fit into what is left of
    /// the thirty seconds that systemd and the Compose file give a service
    /// to stop in, once its requests have had their twenty. And the service
    /// ends as one that did not stop by choice: with the line on stderr
    /// that says which task it lost, and with exit code 1.
    ///
    /// The end is made in a process of its own (see [`alone`]), and what
    /// that process wrote to stderr is read here. This test takes the five
    /// seconds that it is about.
    #[test]
    fn a_service_that_lost_a_task_ends_with_its_line_and_exit_code_1_despite_a_stuck_thread() {
        let name =
            "a_service_that_lost_a_task_ends_with_its_line_and_exit_code_1_despite_a_stuck_thread";
        let Some((_, stderr)) = alone(name) else {
            let (config, state) = instance(&[]);
            let for_the_requests = Limits::from_config(&config).drain;
            assert_eq!(for_the_requests, Duration::from_secs(20));
            assert!(for_the_requests + RUNTIME_SHUTDOWN_GRACE < Duration::from_secs(30));

            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            let (stuck, is_stuck) = mpsc::channel::<()>();
            let (let_go, let_go_of) = mpsc::channel::<()>();
            runtime.spawn_blocking(move || {
                stuck.send(()).unwrap();
                // Until the test is over.
                let _ = let_go_of.recv();
            });
            is_stuck
                .recv_timeout(PATIENCE)
                .expect("the thread is started");

            // The end is made on a thread of its own: one that waited for
            // the stuck thread would otherwise hang this test instead of
            // failing it.
            let (ended, has_ended) = mpsc::channel();
            std::thread::spawn(move || {
                let started = std::time::Instant::now();
                let code = conclude(runtime, &state, Stop::Ended(Task::Hangup));
                let _ = ended.send((code, started.elapsed()));
            });
            let (code, took) = has_ended
                .recv_timeout(PATIENCE)
                .expect("the end does not wait for a thread that is stuck");
            // And the thread was given the time that it has.
            assert!(took >= RUNTIME_SHUTDOWN_GRACE, "{took:?}");
            // An exit code can be compared with another only in what `Debug`
            // shows of it. That is the code itself: a 1 and a 0 differ.
            let shown = |code: ExitCode| format!("{code:?}");
            assert_ne!(shown(ExitCode::from(1)), shown(ExitCode::SUCCESS));
            assert_eq!(shown(code), shown(ExitCode::from(1)));
            drop(let_go);
            return;
        };
        // All that the process said: which task its service had lost.
        assert_eq!(stderr, "stopped: the task that takes SIGHUP has ended\n");
    }

    // ----- what belongs to the whole process -----

    /// Set in the process that [`alone`] starts.
    const ALONE: &str = "SECRETS_TRANSFER_TEST_ALONE";

    /// Never passed to anything but a panic: it must not come back out.
    const PANIC_CANARY: &str = "CANARY-panic-payload";

    /// The logger and the panic hook belong to the whole process, and so
    /// does its stderr. A test that sets one of the first two, or that has
    /// to read the last, does it in a process of its own: this test binary
    /// again, running the one test `name`, with its output not captured.
    ///
    /// In the test run this starts that process, checks that the test
    /// passed there, and returns what it wrote to stdout and to stderr. In
    /// that process it returns `None`, and the test goes on to do its work.
    fn alone(name: &str) -> Option<(String, String)> {
        if std::env::var_os(ALONE).is_some() {
            return None;
        }
        let module = module_path!().split_once("::").unwrap().1;
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("{module}::{name}"), "--nocapture"])
            .env(ALONE, "1")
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
        Some((stdout, stderr))
    }

    fn panics_counted() -> u64 {
        let text = telemetry::metrics().render();
        let line = text
            .lines()
            .find(|line| line.starts_with("secrets_transfer_panics_total "))
            .unwrap();
        line.rsplit_once(' ').unwrap().1.parse().unwrap()
    }

    /// The first steps of the service, taken in a process of their own.
    /// There the test is the service as far as `start_up` goes, and then
    /// panics. Here it reads what that process wrote.
    #[test]
    fn the_service_starts_with_a_tls_provider_its_logger_and_its_panic_hook() {
        let name = "the_service_starts_with_a_tls_provider_its_logger_and_its_panic_hook";
        let Some((stdout, stderr)) = alone(name) else {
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
        };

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

    /// `check` runs the parsers of the config file, of the certificates and
    /// of the key. Should one of them panic, the command says that there
    /// was a panic, in one fixed line, and nothing of what the panic said:
    /// that could be a part of the file that was being read.
    #[test]
    fn check_says_of_a_panic_that_there_was_one_and_nothing_else() {
        let name = "check_says_of_a_panic_that_there_was_one_and_nothing_else";
        let Some((stdout, stderr)) = alone(name) else {
            // The command, with a load in the place of its own that panics
            // as a parser would.
            let panicked = std::panic::catch_unwind(|| check_with(|| panic!("{PANIC_CANARY}")));
            assert!(panicked.is_err());
            return;
        };
        assert_eq!(stderr, format!("{PANICKED}\n"));
        assert_eq!(
            PANICKED,
            "check failed: this program panicked, which is a fault of its own; \
             what the panic said is not printed"
        );
        assert!(!stdout.contains("CANARY"), "{stdout}");
    }
}
