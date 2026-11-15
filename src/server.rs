//! Accept loop: HTTP/1.1 only, one request per connection, optional TLS.
//!
//! Deliberate properties (see the plan, section 5):
//! - No HTTP/2 code path exists (hyper's `http1` builder only; ALPN `http/1.1`).
//! - Keep-alive is off, so every connection carries exactly one exchange and
//!   has one total deadline. There is no idle pool to tune or to race against
//!   a reverse proxy's keep-alive.
//! - Connections are capped by a semaphore taken *before* `accept`, so at the
//!   cap the kernel backlog absorbs the burst instead of this process.
//! - `writev(true)` keeps hyper in its queue write strategy: a response body
//!   is held (not copied) until written, which is what lets an in-flight
//!   permit travel inside the response bytes.

use std::{future::Future, net::SocketAddr, pin::pin, sync::Arc, time::Duration};

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use rustls::ServerConfig;
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
};
use tokio_rustls::TlsAcceptor;
use tower_service::Service as _;

/// Per-listener limits. All of them are hard bounds.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum simultaneously open connections on this listener.
    pub max_connections: usize,
    /// Maximum time for the TLS handshake.
    pub tls_handshake: Duration,
    /// Maximum time to receive the request head.
    pub request_head: Duration,
    /// Maximum size of the request head.
    pub max_header_bytes: usize,
    /// Maximum lifetime of a connection (head + request + response).
    pub connection_total: Duration,
    /// How long shutdown waits for in-flight exchanges.
    pub drain: Duration,
}

/// The current TLS configuration; replaced atomically on certificate reload.
pub type TlsConfig = watch::Receiver<Arc<ServerConfig>>;

/// Serve `app` on `listener` until `shutdown` resolves, then drain.
///
/// `tls` is `None` for plain HTTP (behind a TLS-terminating proxy, or loopback).
pub async fn serve(
    listener: TcpListener,
    app: Router,
    tls: Option<TlsConfig>,
    limits: Limits,
    shutdown: impl Future<Output = ()>,
) {
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(limits.request_head)
        .max_header_size(limits.max_header_bytes)
        .keep_alive(false)
        .writev(true);

    let permits = Arc::new(Semaphore::new(limits.max_connections));
    let mut make = app.into_make_service_with_connect_info::<SocketAddr>();
    let mut shutdown = pin!(shutdown);

    loop {
        let permit = tokio::select! {
            biased;
            () = &mut shutdown => break,
            permit = permits.clone().acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };
        let (tcp, peer) = tokio::select! {
            biased;
            () = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok(conn) => conn,
                Err(_) => {
                    // Typically EMFILE/ENFILE: back off instead of spinning.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let _ = tcp.set_nodelay(true);

        let service = match make.call(peer).await {
            Ok(service) => TowerToHyperService::new(service),
            Err(never) => match never {},
        };
        let tls_config = tls.as_ref().map(|rx| rx.borrow().clone());
        let http = http.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let exchange = async {
                match tls_config {
                    None => {
                        let _ = http.serve_connection(TokioIo::new(tcp), service).await;
                    }
                    Some(config) => {
                        let handshake = TlsAcceptor::from(config).accept(tcp);
                        if let Ok(Ok(stream)) =
                            tokio::time::timeout(limits.tls_handshake, handshake).await
                        {
                            let _ = http.serve_connection(TokioIo::new(stream), service).await;
                        }
                    }
                }
            };
            // One total deadline per connection; dropping the future closes the socket.
            let _ = tokio::time::timeout(limits.connection_total, exchange).await;
        });
    }

    drop(listener);
    // Every in-flight connection holds one permit: all permits back means drained.
    let all = u32::try_from(limits.max_connections).unwrap_or(u32::MAX);
    let _ = tokio::time::timeout(limits.drain, permits.acquire_many(all)).await;
}
