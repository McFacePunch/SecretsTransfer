//! Binary entry point. Phase 0 skeleton: `--version` and a liveness endpoint.

use std::{io::Write as _, net::SocketAddr, process::ExitCode, time::Duration};

use axum::{Router, routing::get};
use secrets_transfer::server::{Limits, serve};
use tokio::net::TcpListener;

/// CLI output (not logging): `--version`, `--help` and startup failures before
/// the logger exists.
fn cli_print(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("--version" | "-V") => {
            cli_print(&format!("secrets-transfer {}", secrets_transfer::VERSION));
            ExitCode::SUCCESS
        }
        Some(other) => {
            cli_print(&format!("unknown argument: {other}"));
            ExitCode::from(2)
        }
        None => run(),
    }
}

fn run() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            cli_print("failed to start the async runtime");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(async {
        let addr = SocketAddr::from(([127, 0, 0, 1], 8080));
        let listener = match TcpListener::bind(addr).await {
            Ok(listener) => listener,
            Err(_) => {
                cli_print("failed to bind 127.0.0.1:8080");
                return ExitCode::FAILURE;
            }
        };
        let app = Router::new().route("/healthz", get(|| async { "ok\n" }));
        let limits = Limits {
            max_connections: 512,
            tls_handshake: Duration::from_secs(10),
            request_head: Duration::from_secs(10),
            max_header_bytes: 16 * 1024,
            connection_total: Duration::from_secs(60),
            drain: Duration::from_secs(20),
        };
        let shutdown = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        serve(listener, app, None, limits, shutdown).await;
        ExitCode::SUCCESS
    })
}
