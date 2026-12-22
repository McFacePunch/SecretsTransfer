//! Binary entry point: the command line, and the wiring of the service.
//!
//! Exit codes: 0 after a clean shutdown, 2 when the settings or the
//! arguments are refused, 1 after a failure at run time. systemd is told not
//! to restart after a 2 (`RestartPreventExitStatus=2`), because the same
//! settings would only be refused again.
//!
//! Those are the codes that this file chooses. A fourth is the standard
//! library's: a panic that unwinds out of `main` ends the process with 101.
//! A panic that comes while the runtime is built does not unwind, and is
//! given the same code here (`end_on_a_panic_while_the_runtime_is_built`).

use std::{
    ffi::OsString,
    fmt::Write as _,
    future::Future,
    io::{self, IsTerminal as _, Write as _},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    pin::Pin,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    task::Poll,
    time::Duration,
};

use secrets_transfer::{
    VERSION,
    app::{self, AppState},
    assets,
    config::{Config, ConfigError, Key, process_environment},
    limits::ClientCounters,
    listeners,
    server::{self, ClientCap, Limits, TlsConfig},
    store::{
        RedisStore, Refusal, Store, Unfit,
        redis::{Failure, START_UP_WAIT},
    },
    telemetry::{self, StoreErrorKind, StoreWarning},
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
are refused, 1 after a failure at run time, 101 after a fault in the program
on its main thread or a start that the system refused a thread.";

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
/// exactly what the service would start with, as far as that can be told
/// without a word to the server of `ST_REDIS_URL`: nothing is connected to
/// here.
///
/// A certificate or key that does not load is an error of the settings like
/// every other. Whether TLS is served is decided here and nowhere else:
/// there is TLS exactly if the settings name a certificate, and then it is
/// the one that was loaded here.
///
/// So are a Redis URL that the client library does not take and a file of
/// authorities for it that holds none. The store itself is made later, by
/// the service alone, which then reads that file once more.
fn load(file: Option<&Path>) -> Result<(Config, Option<Tls>), Vec<ConfigError>> {
    let config = Config::from_file(file, process_environment())?;
    let mut errors = Vec::new();
    let tls = match config.tls.as_ref().map(|files| (files, tls::load(files))) {
        Some((files, Ok(loaded))) => Some(Reloader::new(files.clone(), loaded)),
        Some((_, Err(failure))) => {
            errors.push(ConfigError::tls(failure));
            None
        }
        None => None,
    };
    if let Some(Err(unusable)) = config.redis.as_ref().map(RedisStore::verify) {
        errors.push(ConfigError::store(Refusal::Settings(unusable)));
    }
    if errors.is_empty() {
        Ok((config, tls))
    } else {
        Err(errors)
    }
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

/// How long the end of the process waits for the store operations of
/// requests that are still in progress. Each of them runs in a task of its
/// own, which goes on when its request is gone, and which writes the line
/// that says what it did to a secret.
///
/// The time is fixed. It does not follow the timeout of a store operation,
/// which grows with `ST_MAX_SECRET_BYTES` to thirty seconds: however a
/// service is set up, its end has to fit into the thirty seconds that
/// systemd and the Compose file give it to stop.
///
/// Only operations that the store was sent before the wait are waited for.
/// From its first moment on no other is begun, and the store sends nothing
/// that it had not sent yet (`AppState::refuse_store_tasks`). A request
/// that outlasted the time its listener gave it is still running then, and
/// an operation that was begun in time may still be waiting for its turn at
/// the store: a take that was sent now would be cut with its command on its
/// way. Such an operation ends at once, as one that was not carried out,
/// and its line says so.
///
/// An operation that the store takes longer than this to answer is cut with
/// the runtime when the wait runs out. It may have been carried out all the
/// same. So what it leaves in the log is the line that says that nothing is
/// known of it (`store_unanswered`): for a take that is a read which may be
/// used up, and which nobody was handed.
const STORE_TASKS_GRACE: Duration = Duration::from_secs(5);

/// How long the end of the process then waits for work that the runtime
/// cannot drop: a thread that is still reading the certificate files, or
/// looking up the name of the store's server. A file system or a resolver
/// that hangs must not keep a service from ending. With this time and
/// [`STORE_TASKS_GRACE`] on top of the twenty seconds for its requests, a
/// service is still inside the thirty seconds that it has to stop in.
const RUNTIME_SHUTDOWN_GRACE: Duration = Duration::from_secs(3);

/// The stack of each thread of the runtime: 2 MiB. That is what the
/// standard library gives a thread that is started without a size, on Linux
/// and on macOS, when the environment says nothing: its
/// `DEFAULT_MIN_STACK_SIZE`, in `library/std/src/sys/thread/unix.rs` of the
/// toolchain's sources. [`run`] says why the number is written out.
const THREAD_STACK_BYTES: usize = 2 * 1024 * 1024;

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
    /// What the store does besides answering. For the memory backend that
    /// is its housekeeping: without it nothing drops expired items any
    /// more. The Redis backend watches over its server here, and ends the
    /// task itself when this process cannot go on with its store: the
    /// server has refused the login or a command that the service cannot
    /// do without, what answers at its address is no such server, or the
    /// server is no longer set up to keep every secret. The process that
    /// is started in the place of this one says which, when it checks the
    /// server.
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
            Task::Maintenance => {
                "stopped: the store's maintenance task has ended: the server of ST_REDIS_URL \
                 refuses this service, is no such server or no longer keeps every secret (a \
                 new start says which), or the task itself has failed"
            }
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

/// The exit code of a process whose main thread has panicked. It is the
/// standard library's: a panic that unwinds out of `main` ends the process
/// with it.
const PANIC_EXIT_CODE: i32 = 101;

/// Whether the runtime is being built at this moment: [`while_building`]
/// puts this up and takes it down again.
/// [`end_on_a_panic_while_the_runtime_is_built`] says what it is for.
static BUILDING_RUNTIME: AtomicBool = AtomicBool::new(false);

/// Runs `build`, which builds the runtime, and has [`BUILDING_RUNTIME`] up
/// for as long as that lasts and no longer. In the process `build` is the
/// call of the runtime's builder; a test puts its own in its place.
fn while_building<T>(build: impl FnOnce() -> T) -> T {
    BUILDING_RUNTIME.store(true, SeqCst);
    let built = build();
    BUILDING_RUNTIME.store(false, SeqCst);
    built
}

/// Puts a hook around the panic hook that is installed, which is the one
/// that logs where a panic happened. The new one has that line written as
/// before and then, if the runtime is being built at that moment, ends the
/// process with [`PANIC_EXIT_CODE`].
///
/// The runtime starts its worker threads while it is built, and panics
/// there where the system refuses it one. A limit on processes or threads
/// does that where it has no room for a thread for each core beside the one
/// that the process starts with. Such a panic must not unwind. The
/// unwinding drops the runtime's pool of threads (tokio's
/// `runtime/blocking/pool.rs`), and that waits for the threads which were
/// started before the one that was refused. Nobody has told them to stop,
/// so the process would stay for ever: with its line in the log, without a
/// listener, and with nothing that tells a supervisor that it serves
/// nobody. And nothing is lost by leaving the unwinding out: at that moment
/// no setting is read yet, nothing listens and nothing is stored.
///
/// The code is the one that a panic which unwinds out of `main` ends a
/// process with. A thread that the system refuses once the runtime is built
/// can end the start that way, so a supervisor sees the same end for both.
/// It is an exit and not an abort: an abort is a death by a signal, which
/// the system may keep a core dump of.
///
/// At every other moment the hook does what the one inside it does and
/// nothing more: the panic of a request is caught and answered, and the
/// panic of a task stops the service, as [`Task`] says.
///
/// The hook is made here and not in `telemetry`, whose own stays as it is:
/// of the files under `src/` this is the only one that may name
/// `std::process`, and a test of `telemetry` holds them to that.
fn end_on_a_panic_while_the_runtime_is_built() {
    let log = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        log(panic);
        if BUILDING_RUNTIME.load(SeqCst) {
            std::process::exit(PANIC_EXIT_CODE);
        }
    }));
}

/// What the service does before anything else: it makes this process one
/// that can do TLS, that logs, that says nothing of a panic but where it
/// happened, and that ends on a panic while its runtime is built. `Err` is
/// the line that says why it could not.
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
    end_on_a_panic_while_the_runtime_is_built();
    Ok(())
}

/// Runs the service until it is told to stop.
fn run(file: Option<&Path>) -> ExitCode {
    if let Err(reason) = start_up() {
        return failed(reason);
    }
    // One thread for each core that this process may use, each with a stack
    // of `THREAD_STACK_BYTES`: what the runtime and the standard library
    // take when nothing tells them otherwise. The two numbers are written
    // out because a runtime that is given none takes them from the
    // environment. The number of threads it reads from
    // `TOKIO_WORKER_THREADS`, and it panics at its start where the value
    // there is no positive number. The size of a stack is read by the
    // standard library, from `RUST_MIN_STACK`, for every thread that is
    // started without one, and a small number there ends the process at
    // its first request, by a stack that overflows. Neither name is a
    // setting of this service, and with the two numbers given neither is
    // ever read. The runtime starts all of its threads in one place, the
    // workers and those for work that blocks alike, and hands each the size
    // that it was given (tokio's `runtime/blocking/pool.rs`), and the
    // service starts no thread outside the runtime.
    let threads = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder
        .worker_threads(threads)
        .thread_stack_size(THREAD_STACK_BYTES)
        .enable_all();
    // The worker threads are started in `build`, which panics where the
    // system refuses it one. For as long as that call lasts, and no longer,
    // a panic ends the process where it stands
    // (`end_on_a_panic_while_the_runtime_is_built`).
    let runtime = match while_building(|| builder.build()) {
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
    let served = runtime.block_on(async {
        // The store first, with every check that a server has to pass. The
        // service listens on nothing while that lasts, and takes no signal
        // but SIGHUP yet: a SIGTERM during the wait for a server that is
        // not there ends the process on the spot, as it should.
        //
        // That is the kernel's doing, and the kernel does it for every
        // process but one: the first of a container. A signal that such a
        // process has no handler for is dropped, and a container that is
        // told to stop while its service waits for a server would be
        // killed half a minute later. So there, and only there, the
        // handlers are installed before the wait.
        let mut asked_early: Option<Work> = if is_init() {
            Some(Box::pin(stop_signal()?))
        } else {
            None
        };
        let opening = Store::open(&config);
        let Some(opened) = unless_asked_to_stop(asked_early.as_mut(), opening).await else {
            return Ok(None);
        };
        let (store, warnings) = opened?;
        let state = AppState::new(config.clone(), store);
        // Before any listener exists: see `stop_signal`.
        let asked: Work = match asked_early {
            Some(asked) => asked,
            None => Box::pin(stop_signal()?),
        };
        let listening = Listeners::bind(&config).await?;
        announce(&listening, &config);
        let background = background(&state, tls, hangup);
        let serving = serve_until_stopped(&config, &state, listening, asked, background, &warnings);
        let stop = serving.await;
        Ok::<_, NotStarted>(Some((state, stop)))
    });
    match served {
        Ok(Some((state, stop))) => conclude(runtime, &state, stop),
        // Asked to stop before it had started: it has served nobody and
        // written nothing, and it ends as one that was asked to.
        Ok(None) => {
            runtime.shutdown_background();
            ExitCode::SUCCESS
        }
        Err(not_started) => {
            // Nobody was served, so there is nothing to wait for: not for a
            // thread either that is still looking up the name of a server.
            runtime.shutdown_background();
            not_started.end()
        }
    }
}

/// Whether this process is the first of its container (or of its host). The
/// kernel treats that one process unlike every other: a signal that it has
/// installed no handler for is not delivered to it at all.
fn is_init() -> bool {
    std::process::id() == 1
}

/// Waits for `starting`, which is a service that starts. `None` if `asked`
/// ends first: the service was asked to stop before it had started, and
/// what it was starting is dropped where it stands. Without `asked` there
/// is nothing but the start to wait for.
async fn unless_asked_to_stop<T>(
    asked: Option<&mut Work>,
    starting: impl Future<Output = T>,
) -> Option<T> {
    let Some(asked) = asked else {
        return Some(starting.await);
    };
    tokio::select! {
        // Looked at first: a service that is asked to stop in the moment
        // in which it has started does not go on to serve.
        biased;
        () = asked => None,
        started = starting => Some(started),
    }
}

/// Why a service did not get as far as serving.
#[derive(Debug, PartialEq, Eq)]
enum NotStarted {
    /// The store that the settings name is refused, which is an error of
    /// the settings like those that [`load`] finds.
    Refused(ConfigError),
    /// Something failed at run time: the line that says what.
    Failed(String),
}

impl NotStarted {
    /// The exit code of such a service. A supervisor starts a service again
    /// that ended with 1, and leaves one alone that ended with 2: the same
    /// settings would only be refused again.
    const fn code(&self) -> u8 {
        match self {
            NotStarted::Refused(_) => REFUSED,
            NotStarted::Failed(_) => 1,
        }
    }

    /// How such a service ends: it says why, in the log if its settings
    /// are refused and on stderr otherwise, and exits with its code.
    fn end(self) -> ExitCode {
        let code = self.code();
        match self {
            NotStarted::Refused(error) => error.log(),
            NotStarted::Failed(line) => complain(&line),
        }
        ExitCode::from(code)
    }
}

/// A listener that cannot be bound, and the signal handlers that cannot be
/// installed: each comes as the line that says so.
impl From<String> for NotStarted {
    fn from(line: String) -> Self {
        NotStarted::Failed(line)
    }
}

impl From<Unfit> for NotStarted {
    fn from(unfit: Unfit) -> Self {
        match unfit {
            Unfit::Refused(refusal) => NotStarted::Refused(ConfigError::store(refusal)),
            Unfit::Failed(failure) => NotStarted::Failed(store_failed(failure)),
        }
    }
}

/// The line that says how the server of `ST_REDIS_URL` failed the service
/// when it started. It names the setting, the step and the kind of the
/// failure, each in fixed words, and nothing of the server.
fn store_failed(failure: Failure) -> String {
    match failure {
        // A server that is there, and that answers with an error which is
        // no refusal: none of what keeps a server from being reached is the
        // reason then.
        Failure::Absent(StoreErrorKind::Server) => format!(
            "cannot start: the server of ST_REDIS_URL was not ready for {} seconds: it is still \
             loading its data, it has no place left for another client (maxclients), or it \
             answers with another error that is no refusal (last failure: server)",
            START_UP_WAIT.as_secs()
        ),
        // Something is there and answers, and what it says is no reply of
        // such a server: none of what keeps a server from answering is the
        // reason then either.
        Failure::Absent(StoreErrorKind::Protocol) => format!(
            "cannot start: what answered at the address of ST_REDIS_URL for {} seconds is no \
             Redis or Valkey server: it is another service, or a proxy that has no such server \
             behind it (last failure: protocol)",
            START_UP_WAIT.as_secs()
        ),
        // A server that has no place left for another client is among
        // these as well: it says so as it takes a connection and closes it,
        // and where the service had not asked anything yet, a closed
        // connection is all that the service gets to see.
        Failure::Absent(kind) => format!(
            "cannot start: the server of ST_REDIS_URL did not answer for {} seconds: it is not \
             there or cannot be reached, its certificate is not accepted, it closes every new \
             connection, as a server does that has no place left for another client \
             (maxclients), or it is still loading its data (last failure: {})",
            START_UP_WAIT.as_secs(),
            kind.label()
        ),
        Failure::At(step, kind) => format!(
            "cannot start: the server of ST_REDIS_URL failed the check at start-up ({}): {}",
            step.name(),
            kind.label()
        ),
        Failure::Wrong(step) => format!(
            "cannot start: the server of ST_REDIS_URL did not answer the check at start-up \
             ({}) as a store does",
            step.name()
        ),
    }
}

/// The end of a service that has stopped serving for the reason `stop`:
/// the end of its store operations and of its runtime, the last line of its
/// log, what it says on stderr if it lost a task, and its exit code.
fn conclude(runtime: tokio::runtime::Runtime, state: &AppState, stop: Stop) -> ExitCode {
    // The listeners are closed, and their requests are done or have had
    // their time. What may still be in progress is a store operation that
    // one of them began: it is waited for here, so that its line is in the
    // log, for as long as `STORE_TASKS_GRACE` allows. No other is begun
    // from here on, by a request that is still running, and none that was
    // begun and not sent yet is sent: it could only be cut.
    state.refuse_store_tasks();
    runtime.block_on(async {
        // An error is the wait that has run out.
        let _ = tokio::time::timeout(STORE_TASKS_GRACE, state.store_tasks_done()).await;
    });
    // A request that outlasted the drain is cut here, with the runtime, and
    // says so in its own log line. So does a store operation that outlasted
    // the wait above. After that nothing is left that could store another
    // item, so the count in the last line is final.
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
/// and while the store is checked, dying on the spot is the right answer.
/// The one process that the kernel does not let die so is the first of a
/// container, and `run` says what is done for it.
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

/// Where a browser on this host finds a service that listens on `address`:
/// the URL of its front page. An address that stands for every address of
/// the host (`0.0.0.0`, `[::]`) is none that a browser can open, so the
/// loopback address of the same family is put in its place.
fn local_url(address: SocketAddr, tls: bool) -> String {
    let scheme = if tls { "https" } else { "http" };
    let host = match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    // A `SocketAddr` puts the brackets around an IPv6 address itself.
    format!("{scheme}://{}/", SocketAddr::new(host, address.port()))
}

/// Tells whoever started the service by hand where to open it: one line on
/// stderr with the URL of the front page, which a terminal makes a link of.
/// The address is the one that is listened on, so a port that the settings
/// left to the system (port 0) is the port that it chose.
///
/// Only a terminal gets the line. Under systemd or in a container stderr is
/// no terminal, and there it stays what `complain` makes of it: the place
/// of the one line that says why a service did not start or why it stopped.
/// Stdout is not written to in either case: it carries the log and nothing
/// else.
fn announce(listening: &Listeners, config: &Config) {
    if !io::stderr().is_terminal() {
        return;
    }
    let Ok(address) = listening.main.local_addr() else {
        return;
    };
    let url = local_url(address, config.tls.is_some());
    complain(&format!("secrets-transfer is serving at {url}"));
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
/// when one of them ends, the service stops as well. `warnings` is what
/// the store had to say when it was opened.
async fn serve_until_stopped(
    config: &Config,
    state: &Arc<AppState>,
    listening: Listeners,
    asked: impl Future<Output = ()>,
    background: Background,
    warnings: &[StoreWarning],
) -> Stop {
    telemetry::startup(&listening.startup(config));
    let (tls, reloading) = background.tls.unzip();
    if tls.is_some() {
        telemetry::tls_loaded();
    }
    // What the operator should know of the store that the service starts
    // with. It comes after the line that says what is running, which is
    // the first line of every log, and after the line that says that the
    // certificate is in use.
    warnings.iter().copied().for_each(telemetry::store_warning);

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
    // Every listener holds each client to a share of its places, and all
    // of them take the same peers for proxies, whose connections are not
    // counted: those of `ST_TRUSTED_PROXIES`.
    let clients = |connections: Arc<ClientCounters>| ClientCap {
        proxies: config.trusted_proxies.clone(),
        connections,
        logging: config.client_logging(),
    };
    // The count of a listener that shares it with nobody.
    let own_count = |limits: &Limits| Arc::new(ClientCounters::connections(limits.max_connections));
    tasks.start(
        Task::Listener,
        server::serve_with_client_cap(
            listening.main,
            app::router(Arc::clone(state)),
            tls,
            // The application counts the clients that a proxy names with
            // this instance as well.
            clients(state.connections()),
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
        let clients = clients(own_count(&limits));
        tasks.start(
            Task::RedirectListener,
            server::serve_with_client_cap(listener, router, None, clients, limits, closed()),
        );
    }
    if let Some(listener) = listening.metrics {
        let router = listeners::metrics();
        let limits = Limits::metrics();
        let clients = clients(own_count(&limits));
        tasks.start(
            Task::MetricsListener,
            server::serve_with_client_cap(listener, router, None, clients, limits, closed()),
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
        limits::connections_per_client,
        store::{
            MemoryStore,
            redis::{Step, Unusable},
        },
        types::{ReadCount, Reads, SecretId},
    };
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpStream,
        sync::oneshot,
    };
    use tower::ServiceExt as _;

    use super::*;

    #[test]
    fn the_local_url_is_one_that_a_browser_on_this_host_can_open() {
        for (address, tls, url) in [
            ("127.0.0.1:8080", false, "http://127.0.0.1:8080/"),
            ("127.0.0.1:8443", true, "https://127.0.0.1:8443/"),
            ("192.0.2.7:80", false, "http://192.0.2.7:80/"),
            ("[::1]:8080", false, "http://[::1]:8080/"),
            ("[2001:db8::7]:8443", true, "https://[2001:db8::7]:8443/"),
            // Every address of the host: the loopback address of the family.
            ("0.0.0.0:8080", false, "http://127.0.0.1:8080/"),
            ("[::]:8443", true, "https://[::1]:8443/"),
        ] {
            assert_eq!(local_url(address.parse().unwrap(), tls), url, "{address}");
        }
    }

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
                (
                    Some(
                        "stopped: the store's maintenance task has ended: the server of \
                         ST_REDIS_URL refuses this service, is no such server or no longer \
                         keeps every secret (a new start says which), or the task itself has \
                         failed"
                    ),
                    1
                ),
                (
                    Some("stopped: the task that reloads the certificate has ended"),
                    1
                ),
                (Some("stopped: the task that takes SIGHUP has ended"), 1),
            ]
        );
    }

    // ----- a store that the service does not start with -----

    /// Everything that can keep a service from starting with the server of
    /// its settings and that somebody has to change first.
    const EVERY_REFUSAL: [Refusal; 14] = [
        Refusal::Settings(Unusable::CaUnreadable),
        Refusal::Settings(Unusable::CaTooLarge),
        Refusal::Settings(Unusable::CaMalformed),
        Refusal::Settings(Unusable::NoCertificate),
        Refusal::Settings(Unusable::CaInvalid),
        Refusal::Settings(Unusable::Url),
        Refusal::Denied(Step::Connect),
        Refusal::Denied(Step::Limit),
        Refusal::Denied(Step::Put),
        Refusal::Denied(Step::Take),
        Refusal::Denied(Step::Delete),
        Refusal::NoLimit,
        Refusal::Evicts,
        Refusal::LimitUnknown,
    ];

    /// A server that is refused as it is set up ends the service with exit
    /// code 2, like every other error of the settings: a supervisor that
    /// started the service again would only see it end the same way. A
    /// server that failed ends it with 1, and the supervisor tries again.
    #[test]
    fn a_store_that_is_refused_ends_the_service_with_2_and_one_that_failed_with_1() {
        for refusal in EVERY_REFUSAL {
            let not_started = NotStarted::from(Unfit::Refused(refusal));
            assert_eq!(
                not_started,
                NotStarted::Refused(ConfigError::store(refusal))
            );
            assert_eq!(not_started.code(), 2, "{refusal:?}");
        }
        let failures = [
            Failure::Absent(StoreErrorKind::Connection),
            Failure::At(Step::Connect, StoreErrorKind::Internal),
            Failure::At(Step::Limit, StoreErrorKind::Timeout),
            Failure::At(Step::Take, StoreErrorKind::Server),
            Failure::Wrong(Step::Take),
        ];
        for failure in failures {
            let not_started = NotStarted::from(Unfit::Failed(failure));
            assert_eq!(not_started, NotStarted::Failed(store_failed(failure)));
            assert_eq!(not_started.code(), 1, "{failure:?}");
        }
        // And so does a listener that cannot be bound.
        let line = cannot_listen(Key::Listen, io::ErrorKind::AddrInUse);
        assert_eq!(NotStarted::from(line.clone()), NotStarted::Failed(line));
    }

    /// What a service says on stderr of a server that failed it at its
    /// start: the setting, the step and the kind of the failure. A server
    /// that was there all the while, and answered with an error that is no
    /// refusal, has a sentence of its own: nothing of what keeps a server
    /// from being reached is the reason then. So has whatever answered with
    /// what is no reply of a server at all. And a server without a place
    /// for another client is named in two of the sentences: it says so as
    /// it takes a connection and closes it, and whether the service gets to
    /// read that, or only finds the connection closed, is a matter of the
    /// moment.
    #[test]
    fn a_store_that_failed_the_start_is_named_by_its_setting_its_step_and_its_failure() {
        assert_eq!(START_UP_WAIT, Duration::from_secs(30));
        assert_eq!(
            store_failed(Failure::Absent(StoreErrorKind::Connection)),
            "cannot start: the server of ST_REDIS_URL did not answer for 30 seconds: it is not \
             there or cannot be reached, its certificate is not accepted, it closes every new \
             connection, as a server does that has no place left for another client \
             (maxclients), or it is still loading its data (last failure: connection)"
        );
        assert_eq!(
            store_failed(Failure::Absent(StoreErrorKind::Timeout)),
            "cannot start: the server of ST_REDIS_URL did not answer for 30 seconds: it is not \
             there or cannot be reached, its certificate is not accepted, it closes every new \
             connection, as a server does that has no place left for another client \
             (maxclients), or it is still loading its data (last failure: timeout)"
        );
        assert_eq!(
            store_failed(Failure::Absent(StoreErrorKind::Server)),
            "cannot start: the server of ST_REDIS_URL was not ready for 30 seconds: it is still \
             loading its data, it has no place left for another client (maxclients), or it \
             answers with another error that is no refusal (last failure: server)"
        );
        assert_eq!(
            store_failed(Failure::Absent(StoreErrorKind::Protocol)),
            "cannot start: what answered at the address of ST_REDIS_URL for 30 seconds is no \
             Redis or Valkey server: it is another service, or a proxy that has no such server \
             behind it (last failure: protocol)"
        );
        let steps = [
            (Step::Connect, "connect"),
            (Step::Limit, "INFO memory"),
            (Step::Put, "probe put"),
            (Step::Take, "probe take"),
            (Step::Delete, "probe delete"),
        ];
        for (step, name) in steps {
            assert_eq!(
                store_failed(Failure::At(step, StoreErrorKind::Timeout)),
                format!(
                    "cannot start: the server of ST_REDIS_URL failed the check at start-up \
                     ({name}): timeout"
                )
            );
            assert_eq!(
                store_failed(Failure::Wrong(step)),
                format!(
                    "cannot start: the server of ST_REDIS_URL did not answer the check at \
                     start-up ({name}) as a store does"
                )
            );
        }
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
                    serve_until_stopped(&config, &state, listening, pending(), background, &[]);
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
    ///
    /// Whether a store still holds an expired item shows in its metrics
    /// and nowhere else, and those are the metrics of the whole process. So
    /// this runs in a process of its own, where no other test has a store.
    #[tokio::test(start_paused = true)]
    async fn the_service_runs_the_stores_maintenance_until_it_is_asked_to_stop() {
        let name = "the_service_runs_the_stores_maintenance_until_it_is_asked_to_stop";
        if alone(name).is_some() {
            return;
        }
        let (config, state) = instance(&[]);
        let blob = Bytes::from(vec![0x01; 64]);
        let key = SecretId::generate().unwrap().store_key();
        let once = Reads::Limited(ReadCount::ONE);
        let ten_seconds = Duration::from_secs(10);
        state
            .store()
            .put(&key, blob, once, ten_seconds, || true)
            .await
            .unwrap();
        // The items that the store holds, and those that it has dropped
        // because they had expired.
        let held_and_dropped = || {
            (
                metric("memory_store_items"),
                metric("memory_store_expired_total"),
            )
        };
        assert_eq!(held_and_dropped(), (1, 0));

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
        let serving = serve_until_stopped(&config, &state, listening, asked, background, &[]);
        let watching = async {
            // The store holds an expired item until something drops it.
            // Nothing does here but the sweeper.
            tokio::time::sleep(Duration::from_secs(29)).await;
            assert_eq!(held_and_dropped(), (1, 0));
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert_eq!(held_and_dropped(), (0, 1));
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
    /// where the two are given them. Here a client has its connections
    /// open, which the accept loop counted, and the application is then
    /// handed a request that a proxy passes on for that client.
    ///
    /// The number is a share of the places that the settings give the
    /// listener: an eighth, which is 9 of 72 here, where it would be 64 of
    /// the 512 of the default settings. Both have to count to that number.
    #[tokio::test]
    async fn the_accept_loop_and_the_application_count_a_clients_connections_together() {
        // The proxy is elsewhere. This host, which connects below, is a
        // client like any other.
        let (config, state) = instance(&[
            ("ST_TRUSTED_PROXIES", "10.0.0.0/8"),
            ("ST_MAX_CONNECTIONS", "72"),
        ]);
        let cap = connections_per_client(config.max_connections);
        assert_eq!(cap, 9);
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
        let serving = serve_until_stopped(&config, &state, listening, asked, background, &[]);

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
            for _ in 0..cap {
                held.push(TcpStream::connect(address).await.unwrap());
            }
            // One more is closed as soon as it is taken. Connections are
            // taken in the order they arrive, so the nine before it have
            // been taken and counted by then.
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
    /// The thread does not keep the service from ending. It is given three
    /// seconds and is then left behind. Those three fit into what is left
    /// of the thirty seconds that systemd and the Compose file give a
    /// service to stop in, once its requests have had their twenty and the
    /// store operations that outlast them their five, whatever the settings
    /// are. And the service ends as one that did not stop by choice: with
    /// the line on stderr that says which task it lost, and with exit
    /// code 1.
    ///
    /// The end is made in a process of its own (see [`alone`]), and what
    /// that process wrote to stderr is read here. This test takes the three
    /// seconds that it is about.
    #[test]
    fn a_service_that_lost_a_task_ends_with_its_line_and_exit_code_1_despite_a_stuck_thread() {
        let name =
            "a_service_that_lost_a_task_ends_with_its_line_and_exit_code_1_despite_a_stuck_thread";
        let Some((_, stderr)) = alone(name) else {
            let (config, state) = instance(&[]);
            // The three waits of a shutdown, one after the other, with the
            // settings that make a store operation take longest as well.
            let largest = [
                ("ST_MAX_SECRET_BYTES", "104857600"),
                ("ST_MAX_INFLIGHT_BYTES", "209715200"),
            ];
            let (slowest, _) = instance(&largest);
            assert_eq!(slowest.store_timeout(), Duration::from_secs(30));
            for config in [&config, &slowest] {
                let for_the_requests = Limits::from_config(config).drain;
                assert_eq!(for_the_requests, Duration::from_secs(20));
                assert_eq!(STORE_TASKS_GRACE, Duration::from_secs(5));
                assert_eq!(RUNTIME_SHUTDOWN_GRACE, Duration::from_secs(3));
                let longest = for_the_requests + STORE_TASKS_GRACE + RUNTIME_SHUTDOWN_GRACE;
                assert_eq!(longest, Duration::from_secs(28));
                assert!(longest < Duration::from_secs(30));
            }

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

    // ----- the end of a service, and the store operations of its requests -----

    /// A service at the moment at which its listeners have closed, with a
    /// store operation of a request still in progress: a reveal whose
    /// client has gone away, on a store whose server has taken the command
    /// and has not answered it. The server is this function's own. It
    /// answers when it is told to, with what a take finds where no item is,
    /// and never if it is not told.
    ///
    /// The settings give a store operation thirty seconds, the most that
    /// any settings give it.
    fn with_a_store_operation_in_progress()
    -> (tokio::runtime::Runtime, Arc<AppState>, oneshot::Sender<()>) {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (state, answer) = runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("redis://{}", listener.local_addr().unwrap());
            let (taken, was_taken) = oneshot::channel::<()>();
            let (answer, answer_now) = oneshot::channel::<()>();
            tokio::spawn(async move {
                let (mut connection, _) = listener.accept().await.unwrap();
                // A connection without a login is greeted with a `PING`,
                // and nothing else is sent on it before that is answered.
                let mut greeting = [0_u8; 14];
                connection.read_exact(&mut greeting).await.unwrap();
                assert_eq!(&greeting, b"*1\r\n$4\r\nPING\r\n");
                connection.write_all(b"+PONG\r\n").await.unwrap();
                // The command is whole when its last word is: the key,
                // which is 68 characters and the end of a line.
                let mut received = Vec::new();
                let whole = |received: &[u8]| {
                    let key = received.windows(5).position(|word| word == b"$68\r\n");
                    key.is_some_and(|at| received.len() >= at + 5 + 68 + 2)
                };
                while !whole(&received) {
                    let mut chunk = [0_u8; 4096];
                    let len = connection.read(&mut chunk).await.unwrap();
                    assert_ne!(len, 0, "the store hung up");
                    received.extend_from_slice(&chunk[..len]);
                }
                assert!(received.starts_with(b"*4\r\n$4\r\nEVAL\r\n"));
                taken.send(()).unwrap();
                if answer_now.await.is_ok() {
                    connection.write_all(b"$-1\r\n").await.unwrap();
                }
                // The connection stays open for as long as the runtime is
                // there.
                pending::<()>().await;
            });

            let settings = [
                ("ST_LISTEN", "127.0.0.1:0"),
                ("ST_REDIS_URL", url.as_str()),
                ("ST_MAX_SECRET_BYTES", "104857600"),
                ("ST_MAX_INFLIGHT_BYTES", "209715200"),
            ];
            let config = Config::load(None, settings).unwrap();
            assert_eq!(config.store_timeout(), Duration::from_secs(30));
            let redis = config.redis.as_ref().unwrap();
            let store = RedisStore::new(redis, config.store_timeout()).unwrap();
            let state = AppState::new(config, Store::Redis(store));

            let peer: SocketAddr = "203.0.113.7:40000".parse().unwrap();
            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/secrets/reveal")
                .extension(ConnectInfo(peer))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"id":"000102030405060708090a0b0c0d0e0f"}"#))
                .unwrap();
            let revealing = tokio::spawn(app::router(Arc::clone(&state)).oneshot(request));
            tokio::time::timeout(PATIENCE, was_taken)
                .await
                .expect("the take reaches the server")
                .unwrap();
            // The client goes away, and its request with it. The store
            // operation is a task of its own, and goes on.
            revealing.abort();
            assert!(revealing.await.unwrap_err().is_cancelled());
            (state, answer)
        });
        (runtime, state, answer)
    }

    /// Makes the end of such a service on a thread of its own, and hands
    /// back where its exit code and the time it took will arrive.
    fn concluding(
        runtime: tokio::runtime::Runtime,
        state: Arc<AppState>,
    ) -> mpsc::Receiver<(String, Duration)> {
        let (ended, has_ended) = mpsc::channel();
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            let code = conclude(runtime, &state, Stop::Requested);
            // An exit code shows what it is only to `Debug`.
            let _ = ended.send((format!("{code:?}"), started.elapsed()));
        });
        has_ended
    }

    /// The end of a service waits for a store operation of a request that
    /// is still in progress. The task of such an operation writes the line
    /// that says what became of a secret, and a task that is cut with the
    /// runtime writes none: a read would then be used up without a trace.
    #[test]
    fn the_end_of_a_service_waits_for_a_store_operation_that_is_in_progress() {
        let (runtime, state, answer) = with_a_store_operation_in_progress();
        let has_ended = concluding(runtime, state);
        // Nothing can be waited for here but the end that must not come,
        // so the test looks after a moment.
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            has_ended.try_recv().is_err(),
            "the service ended with a store operation in progress"
        );
        answer.send(()).unwrap();
        let (code, took) = has_ended
            .recv_timeout(PATIENCE)
            .expect("the service ends when the operation has");
        // It ended because the operation had ended, and not because the
        // time for it was over.
        assert!(took < STORE_TASKS_GRACE, "{took:?}");
        assert_eq!(code, format!("{:?}", ExitCode::SUCCESS));
    }

    /// And it waits five seconds for that, whatever the settings are: here
    /// they give the operation itself thirty seconds for its answer, which
    /// is more than the whole process has to stop in.
    ///
    /// This test takes the five seconds that it is about.
    #[test]
    fn the_end_of_a_service_waits_five_seconds_for_a_store_operation_and_no_longer() {
        let (runtime, state, _never_answered) = with_a_store_operation_in_progress();
        let has_ended = concluding(runtime, state);
        let (code, took) = has_ended
            .recv_timeout(PATIENCE)
            .expect("the service ends although the operation has not");
        assert!(took >= STORE_TASKS_GRACE, "{took:?}");
        // Well before the operation would have been given up by itself.
        assert!(took < Duration::from_secs(15), "{took:?}");
        // The service was asked to stop, and has: that an operation was
        // left behind does not make its end a failure.
        assert_eq!(code, format!("{:?}", ExitCode::SUCCESS));
    }

    /// And from its first moment on, the end of a service lets no further
    /// store operation begin: a request that outlasted the time its
    /// listener gave it is still running then, and what it asks of the
    /// store now could only be cut. It is told that the store is not
    /// available.
    #[test]
    fn the_end_of_a_service_lets_no_further_store_operation_begin() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (_, state) = instance(&[]);
        let reveal = || {
            let peer: SocketAddr = "203.0.113.7:40000".parse().unwrap();
            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/secrets/reveal")
                .extension(ConnectInfo(peer))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"id":"000102030405060708090a0b0c0d0e0f"}"#))
                .unwrap();
            app::router(Arc::clone(&state)).oneshot(request)
        };
        // While the service runs, the store is asked: there is no such item.
        let asked = runtime.block_on(reveal()).unwrap();
        assert_eq!(asked.status(), StatusCode::NOT_FOUND);

        // A request that is still running when the service ends, on a
        // runtime of its own, as the service's is gone with its end.
        let has_ended = concluding(runtime, Arc::clone(&state));
        let (code, _) = has_ended
            .recv_timeout(PATIENCE)
            .expect("the service ends: nothing is in progress");
        assert_eq!(code, format!("{:?}", ExitCode::SUCCESS));
        let late = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let refused = late.block_on(reveal()).unwrap();
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// Nor is anything sent, once the end has begun, for an operation that
    /// was begun in time and still waits for its turn at the store. A take
    /// that was handed to the connection during the wait would be carried
    /// out with a moment left to live: cut with the runtime, and its
    /// secret handed to nobody. It ends as one that was not carried out,
    /// and the end waits for the one operation that is on its way.
    ///
    /// Here the server takes two seconds to answer a take. One reveal is
    /// with the server and a second one waits for its turn when the service
    /// ends. The client of the first is gone. The client of the second is
    /// still there, as the client of a request is that outlasted the time
    /// its listener gave it. That is what makes this a test of the end: a
    /// take whose client has gone is not sent when its turn comes, whatever
    /// the end of a service does (`StoreError::Abandoned`), so only a take
    /// that somebody still waits for shows that the end holds it back.
    ///
    /// This test takes those two seconds.
    #[test]
    fn the_end_of_a_service_sends_nothing_for_an_operation_that_waited_for_its_turn() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        // The takes that have reached the server.
        let takes = Arc::new(AtomicUsize::new(0));
        let (state, second) = runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("redis://{}", listener.local_addr().unwrap());
            tokio::spawn({
                let takes = Arc::clone(&takes);
                async move {
                    let (mut connection, _) = listener.accept().await.unwrap();
                    // A connection without a login is greeted with a `PING`.
                    let mut greeting = [0_u8; 14];
                    connection.read_exact(&mut greeting).await.unwrap();
                    assert_eq!(&greeting, b"*1\r\n$4\r\nPING\r\n");
                    connection.write_all(b"+PONG\r\n").await.unwrap();
                    let (mut received, mut answered) = (Vec::new(), 0);
                    loop {
                        let mut chunk = [0_u8; 4096];
                        let Ok(len @ 1..) = connection.read(&mut chunk).await else {
                            return;
                        };
                        received.extend_from_slice(&chunk[..len]);
                        // The last word of a take is its key, which is 68
                        // characters: one take for each that is announced.
                        let keys = received.windows(5).filter(|word| word == b"$68\r\n");
                        let arrived = keys.count();
                        while answered < arrived {
                            answered += 1;
                            takes.fetch_add(1, SeqCst);
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            if connection.write_all(b"$-1\r\n").await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
            let settings = [("ST_LISTEN", "127.0.0.1:0"), ("ST_REDIS_URL", url.as_str())];
            let config = Config::load(None, settings).unwrap();
            let redis = config.redis.as_ref().unwrap();
            let store = RedisStore::new(redis, config.store_timeout()).unwrap();
            let state = AppState::new(config, Store::Redis(store));
            let reveal = |id: &str| {
                let peer: SocketAddr = "203.0.113.7:40000".parse().unwrap();
                let request = Request::builder()
                    .method("POST")
                    .uri("/api/v1/secrets/reveal")
                    .extension(ConnectInfo(peer))
                    .header("content-type", "application/json")
                    .body(Body::from(format!(r#"{{"id":"{id}"}}"#)))
                    .unwrap();
                tokio::spawn(app::router(Arc::clone(&state)).oneshot(request))
            };
            let first = reveal("000102030405060708090a0b0c0d0e0f");
            let with_the_server = async {
                while takes.load(SeqCst) == 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(PATIENCE, with_the_server)
                .await
                .expect("the first take reaches the server");
            // The second one waits for its turn behind it. Nothing shows
            // from outside that it does, so it is given a moment to get
            // there.
            let second = reveal("101112131415161718191a1b1c1d1e1f");
            tokio::time::sleep(Duration::from_millis(300)).await;
            // The client of the first goes away, and its request with it.
            // The store operation is a task of its own, and goes on. The
            // client of the second stays.
            first.abort();
            assert!(first.await.unwrap_err().is_cancelled());
            (state, second)
        });
        assert_eq!(takes.load(SeqCst), 1);

        let has_ended = concluding(runtime, state);
        let (code, took) = has_ended
            .recv_timeout(PATIENCE)
            .expect("the service ends when the take that is on its way has its answer");
        assert_eq!(code, format!("{:?}", ExitCode::SUCCESS));
        assert!(took < STORE_TASKS_GRACE, "{took:?}");
        // Nothing was handed to the connection after the end had begun,
        // though somebody still waited for the second take.
        assert_eq!(takes.load(SeqCst), 1);
        // And that somebody was told that the store is not available, and
        // to ask again: the take was not carried out. The request had its
        // answer before the runtime of the service ended, so the answer is
        // read on a runtime of this test's own.
        let late = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let refused = late
            .block_on(second)
            .expect("the second reveal has its answer")
            .unwrap();
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(refused.headers()["retry-after"], "5");
    }

    // ----- a service that is asked to stop before it has started -----

    /// What is asked for with a SIGTERM, as a future that the test ends.
    fn asked_when(told: oneshot::Receiver<()>) -> Work {
        Box::pin(async move {
            let _ = told.await;
        })
    }

    /// A service that is the first process of its container takes its
    /// signals itself while it starts, because the kernel delivers such a
    /// process none that it has no handler for. One that is asked to stop
    /// while it waits for its store does not go on to start: the wait is
    /// dropped where it stands. One that is not asked starts as ever, and
    /// so does every other process, which takes no signal while it starts.
    #[tokio::test]
    async fn a_service_that_is_asked_to_stop_while_it_starts_does_not_start() {
        // Asked while the start is still waiting, as it is for a server
        // that is not there.
        let (tell, told) = oneshot::channel();
        let mut asked = asked_when(told);
        tell.send(()).unwrap();
        let started = unless_asked_to_stop(Some(&mut asked), pending::<u8>());
        let started = tokio::time::timeout(PATIENCE, started).await;
        assert_eq!(started.expect("the start is given up at once"), None);

        // Asked in the very moment in which the start is done: it stops.
        let mut asked: Work = Box::pin(ready(()));
        assert_eq!(unless_asked_to_stop(Some(&mut asked), ready(7)).await, None);

        // Not asked: the service starts, and whoever asks later is heard
        // by what then waits for it.
        let (tell, told) = oneshot::channel();
        let mut asked = asked_when(told);
        assert_eq!(
            unless_asked_to_stop(Some(&mut asked), ready(7)).await,
            Some(7)
        );
        tell.send(()).unwrap();
        tokio::time::timeout(PATIENCE, asked)
            .await
            .expect("what was asked after the start is still to be heard");

        // No handler at all, as in every process that is not the first of
        // its container: there is nothing but the start to wait for.
        assert_eq!(unless_asked_to_stop(None, ready(7)).await, Some(7));
        // The tests are no such process.
        assert!(!is_init());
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
        let (status, stdout, stderr) = alone_however_it_ends(name)?;
        // "1 passed" shows that the process ran the test: a name that
        // matches nothing runs nothing and still succeeds.
        assert!(
            status.success() && stdout.contains("1 passed"),
            "{stdout}{stderr}"
        );
        Some((stdout, stderr))
    }

    /// The process of [`alone`] for a test that ends its process before the
    /// test is over, so that it cannot have passed there. Nothing is checked
    /// here: how that process ended is returned with what it wrote.
    fn alone_however_it_ends(name: &str) -> Option<(std::process::ExitStatus, String, String)> {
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
        Some((output.status, stdout, stderr))
    }

    fn panics_counted() -> u64 {
        let text = telemetry::metrics().render();
        let line = text
            .lines()
            .find(|line| line.starts_with("secrets_transfer_panics_total "))
            .unwrap();
        line.rsplit_once(' ').unwrap().1.parse().unwrap()
    }

    /// One series without labels of the process-wide metrics.
    fn metric(name: &str) -> u64 {
        let text = telemetry::metrics().render();
        let series = format!("secrets_transfer_{name} ");
        let line = text.lines().find(|line| line.starts_with(&series)).unwrap();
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
            // The building of the runtime is over, as it is in a service
            // that runs: a panic ends the process only while that lasts.
            while_building(|| ());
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

    /// What the process of the test below prints if it goes on after its
    /// panic.
    const WENT_ON: &str = "went on after the panic";

    /// A panic that comes while the runtime is being built ends the process
    /// where it stands. The runtime panics there where the system refuses
    /// it a thread, and an unwinding from that panic would wait for ever
    /// for the threads that were started before.
    ///
    /// A test cannot have the system give a runtime some of its threads and
    /// refuse it the next, which is the case that would wait, so the panic
    /// is the test's own. (Every thread can be refused, by a stack that no
    /// system has room for, as a test of `tls` does; then no thread was
    /// started that an unwinding would wait for.) It comes in a process of
    /// its own, which is
    /// the service as far as `start_up` goes, and it comes where `run` has
    /// the runtime built. The panic is caught, so that a process which it
    /// did not end would go on, say so, and end with 0. The code alone
    /// would not show that: the test harness ends a process whose test has
    /// failed with 101 as well.
    ///
    /// That process ends with the exit code of a panic on the main thread.
    /// Its log has one line, which says where the panic happened, its
    /// stderr has nothing, and what stands behind the panic was never run.
    /// Once the building is over a panic ends nothing: the test above
    /// panics then, after the same `start_up`, and its process goes on.
    #[test]
    fn a_panic_while_the_runtime_is_built_ends_the_process_with_exit_code_101() {
        let name = "a_panic_while_the_runtime_is_built_ends_the_process_with_exit_code_101";
        let Some((status, stdout, stderr)) = alone_however_it_ends(name) else {
            assert_eq!(start_up(), Ok(()));
            let _ = std::panic::catch_unwind(|| while_building(|| panic!("{PANIC_CANARY}")));
            print(WENT_ON);
            return;
        };
        assert_eq!(status.code(), Some(101), "{stdout}{stderr}");
        // The lines of the service among those of the test harness.
        let lines: Vec<serde_json::Value> = stdout
            .lines()
            .filter_map(|line| serde_json::from_str(&line[line.find('{')?..]).ok())
            .collect();
        assert_eq!(lines.len(), 1, "{stdout}");
        assert_eq!(lines[0]["event"], "panic");
        assert_eq!(lines[0]["file"], file!());
        assert_eq!(stderr, "");
        assert!(!stdout.contains(WENT_ON), "{stdout}");
        assert!(!stdout.contains("CANARY"), "{stdout}");
        // Beside that line there is what the test harness says before a
        // test, and nothing behind the line.
        let beside: Vec<&str> = stdout
            .lines()
            .filter(|line| !line.contains('{') && !line.trim().is_empty())
            .collect();
        assert_eq!(beside, ["running 1 test"], "{stdout}");
        assert!(stdout.ends_with("}\n"), "{stdout}");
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
