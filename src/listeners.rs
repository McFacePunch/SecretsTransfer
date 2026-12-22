//! The two listeners that an operator can add to the one that serves the
//! application: one that sends plain HTTP on to HTTPS, and one that the
//! metrics are read from.
//!
//! Each is a router of one handler, and neither shares anything with the
//! application: no state, no layer, no line in the access log and no count
//! among the requests. What they answer is fixed. Nothing that a client
//! sends is copied into an answer: not its `Host`, not its path, not its
//! query.

use std::sync::Arc;

use axum::{
    Router,
    http::{HeaderValue, Method, StatusCode, Uri, header},
    response::{IntoResponse as _, Response},
};

use crate::{app, telemetry};

/// The content type of the Prometheus text format.
const EXPOSITION: &str = "text/plain; version=0.0.4; charset=utf-8";

static NO_STORE: HeaderValue = HeaderValue::from_static("no-store");

/// Whether a request only reads. Neither listener answers anything else.
fn reads(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD)
}

/// The answer to everything that a listener has no answer for: nothing.
fn not_found() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

/// The listener of `ST_HTTP_REDIRECT_LISTEN`: a GET or HEAD of a page is
/// sent on to the same page at `origin`, which is `ST_PUBLIC_ORIGIN`.
///
/// A link that was typed or pasted without its `https` opens that way: the
/// part of a link after the `#`, which holds the key, never reaches a
/// server, and a browser keeps it across the redirect.
///
/// Only the pages are redirected, and only for reading. The address that a
/// client is sent to is the origin of the settings and the path of the
/// page, put together here when the router is built. Nothing of a request
/// is in it, so the listener cannot be made to send anyone anywhere else.
/// Everything else is not found. A POST in particular is never sent on:
/// its body has crossed the network in the clear by then, and a client
/// that is set up to do that should fail, not be helped along.
pub fn redirect(origin: &str) -> Router {
    let locations: Arc<[(&'static str, HeaderValue)]> = app::pages()
        .filter_map(|path| {
            // The settings take an origin only if it is `https://`, a host
            // and perhaps a port, all in characters that a header may hold.
            // So this fails for no origin that there can be.
            let location = HeaderValue::try_from(format!("{origin}{path}")).ok()?;
            Some((path, location))
        })
        .collect();
    Router::new().fallback(move |method: Method, uri: Uri| {
        let response = redirected(&locations, &method, &uri);
        async move { response }
    })
}

/// The answer of the redirect listener to one request.
fn redirected(locations: &[(&str, HeaderValue)], method: &Method, uri: &Uri) -> Response {
    if !reads(method) {
        return not_found();
    }
    // The path has to be a page's to the letter. A query is not part of the
    // path: it is ignored, and it is not passed on.
    let Some((_, location)) = locations.iter().find(|(path, _)| *path == uri.path()) else {
        return not_found();
    };
    // 308: for good, and of the kind that leaves a request as it is.
    let mut response = StatusCode::PERMANENT_REDIRECT.into_response();
    let headers = response.headers_mut();
    headers.insert(header::LOCATION, location.clone());
    // A redirect that a cache kept would outlive a change of the origin.
    headers.insert(header::CACHE_CONTROL, NO_STORE.clone());
    response
}

/// The listener of `ST_METRICS_LISTEN`: `GET /metrics` answers with every
/// metric in the Prometheus text format, and nothing else is found. The
/// listener that serves the application has no such route, so the metrics
/// are to be had only where the operator has put this one.
pub fn metrics() -> Router {
    Router::new().fallback(|method: Method, uri: Uri| async move {
        if !(reads(&method) && uri.path() == "/metrics") {
            return not_found();
        }
        // A HEAD is answered like a GET. The router leaves the body out of
        // the answer and keeps the header that says how long it is.
        let exposition = telemetry::metrics().render();
        let mut response = app::respond(StatusCode::OK, EXPOSITION, exposition.into());
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, NO_STORE.clone());
        response
    })
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use axum::{
        body::Body,
        extract::ConnectInfo,
        http::{HeaderMap, Request},
    };
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    use super::*;
    use crate::{
        app::AppState,
        assets,
        config::Config,
        store::{MemoryStore, Store},
    };

    const ORIGIN: &str = "https://secrets.example.com";

    /// Stands wherever a client could try to have its own words sent back.
    const CANARY: &str = "canary-9f3k2m7q";

    struct Reply {
        status: StatusCode,
        headers: HeaderMap,
        body: Vec<u8>,
    }

    impl Reply {
        fn header(&self, name: &str) -> Option<&str> {
            let mut values = self.headers.get_all(name).iter();
            let value = values.next()?;
            assert!(values.next().is_none(), "{name} is sent more than once");
            Some(value.to_str().unwrap())
        }

        /// Which headers the answer has, in the order of their names.
        fn header_names(&self) -> Vec<&str> {
            let mut names: Vec<&str> = self.headers.keys().map(|name| name.as_str()).collect();
            names.sort_unstable();
            names
        }

        /// The answer to everything that is not there: nothing at all, and
        /// the one header that says so.
        #[track_caller]
        fn assert_not_found(&self, what: &str) {
            assert_eq!(self.status, StatusCode::NOT_FOUND, "{what}");
            assert_eq!(self.header_names(), ["content-length"], "{what}");
            assert_eq!(self.header("content-length"), Some("0"), "{what}");
            assert_eq!(self.body, b"", "{what}");
        }

        /// The answer is a redirect to `location`, and nothing else.
        #[track_caller]
        fn assert_redirect(&self, location: &str, what: &str) {
            assert_eq!(self.status.as_u16(), 308, "{what}");
            assert_eq!(self.header("location"), Some(location), "{what}");
            assert_eq!(self.header("cache-control"), Some("no-store"), "{what}");
            assert_eq!(self.header("content-length"), Some("0"), "{what}");
            let names = ["cache-control", "content-length", "location"];
            assert_eq!(self.header_names(), names, "{what}");
            assert_eq!(self.body, b"", "{what}");
        }
    }

    async fn send(router: &Router, request: Request<Body>) -> Reply {
        let response = router.clone().oneshot(request).await.unwrap();
        let (head, body) = response.into_parts();
        Reply {
            status: head.status,
            headers: head.headers,
            body: body.collect().await.unwrap().to_bytes().to_vec(),
        }
    }

    fn request(method: &str, target: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(target)
            .body(Body::empty())
            .unwrap()
    }

    // ----- the redirect listener -----

    #[tokio::test]
    async fn every_page_is_redirected_to_itself_at_the_public_origin() {
        let router = redirect(ORIGIN);
        let pages: Vec<&str> = app::pages().collect();
        assert_eq!(pages, ["/", "/s", "/generate", "/about"]);
        for page in pages {
            for method in ["GET", "HEAD"] {
                let reply = send(&router, request(method, page)).await;
                reply.assert_redirect(&format!("{ORIGIN}{page}"), page);
            }
        }

        // The origin is passed on as the settings have it, port and all.
        let router = redirect("https://secrets.example.com:8443");
        let reply = send(&router, request("GET", "/s")).await;
        reply.assert_redirect("https://secrets.example.com:8443/s", "a port");
        let router = redirect("https://[2001:db8::1]:8443");
        let reply = send(&router, request("GET", "/")).await;
        reply.assert_redirect("https://[2001:db8::1]:8443/", "an address");
    }

    /// Where a client is sent is made of the settings and of the page that
    /// it asked for, and of nothing that it wrote itself.
    #[tokio::test]
    async fn nothing_that_a_client_sends_is_in_the_redirect() {
        let router = redirect(ORIGIN);
        let expected = format!("{ORIGIN}/s");
        let evil = format!("{CANARY}.example");
        let mut requests = vec![
            // A query is not passed on, whatever it says.
            request("GET", &format!("/s?next=//{evil}/&{CANARY}=1")),
            request("GET", "/s?"),
            // Another host in the request line: the absolute form that a
            // client uses with a proxy.
            request("GET", &format!("http://{evil}/s")),
            request("GET", &format!("https://{evil}:8443/s?{CANARY}")),
            request("HEAD", &format!("http://user:{CANARY}@{evil}/s")),
        ];
        // Another host in the headers that name one.
        for name in ["host", "x-forwarded-host", "forwarded", "origin", "referer"] {
            let mut naming = request("GET", "/s");
            let value = format!("{evil}:8443");
            naming
                .headers_mut()
                .insert(name, HeaderValue::try_from(value).unwrap());
            requests.push(naming);
        }
        assert_eq!(requests.len(), 10);
        for request in requests {
            let asked = format!("{} {}", request.method(), request.uri());
            send(&router, request)
                .await
                .assert_redirect(&expected, &asked);
        }
        // The absolute form of the first page, which has no path at all.
        let reply = send(&router, request("GET", &format!("http://{evil}"))).await;
        reply.assert_redirect(&format!("{ORIGIN}/"), "no path");
    }

    #[tokio::test]
    async fn nothing_but_a_get_or_a_head_of_a_page_is_redirected() {
        let router = redirect(ORIGIN);
        let mut asked = Vec::new();
        // Another method on a page. A POST that was sent on would be
        // repeated, body and all, by a client that follows a 308.
        for method in [
            "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CANARY",
        ] {
            for page in app::pages() {
                asked.push((method, page.to_owned()));
            }
        }
        // The API, the files and the health checks of the application, and
        // the metrics.
        for path in [
            "/api/v1/config",
            "/api/v1/secrets",
            "/api/v1/secrets/reveal",
            "/api/v1/secrets/delete",
            "/assets/app.css",
            "/assets/crypto.mjs",
            "/favicon.ico",
            "/robots.txt",
            "/healthz",
            "/readyz",
            "/metrics",
        ] {
            for method in ["GET", "HEAD", "POST"] {
                asked.push((method, path.to_owned()));
            }
        }
        // What is nearly a page, and what names one in another way.
        for path in [
            "/s/",
            "//s",
            "//",
            "/S",
            "/s.html",
            "/index.html",
            "/about/",
            "/about/us",
            "/generate/",
            "/%73",
            "/s%2F",
            "/s%3Fx",
            "/./s",
            "/../s",
            "/s/..",
            "/sx",
            "/ss",
            "/.well-known/security.txt",
            "http://secrets.example.com/s/",
            "*",
        ] {
            asked.push(("GET", path.to_owned()));
        }
        asked.push(("OPTIONS", "*".to_owned()));
        asked.push(("GET", format!("/{CANARY}?{CANARY}")));
        asked.push(("POST", format!("/s?{CANARY}")));
        assert_eq!(asked.len(), 7 * 4 + 11 * 3 + 20 + 3);

        for (method, target) in asked {
            let reply = send(&router, request(method, &target)).await;
            reply.assert_not_found(&format!("{method} {target}"));
        }

        // A request with a body is judged like one without.
        let upload = Request::builder()
            .method("POST")
            .uri("/s")
            .header("content-type", "application/octet-stream")
            .body(Body::from(CANARY))
            .unwrap();
        send(&router, upload).await.assert_not_found("an upload");
    }

    // ----- the metrics listener -----

    #[tokio::test]
    async fn the_metrics_are_served_in_the_prometheus_text_format() {
        let router = metrics();
        for target in ["/metrics", "/metrics?name[]=up"] {
            let reply = send(&router, request("GET", target)).await;
            assert_eq!(reply.status, StatusCode::OK, "{target}");
            assert_eq!(
                reply.header("content-type"),
                Some("text/plain; version=0.0.4; charset=utf-8")
            );
            assert_eq!(reply.header("cache-control"), Some("no-store"));
            let names = ["cache-control", "content-length", "content-type"];
            assert_eq!(reply.header_names(), names);
            let length = reply.header("content-length").unwrap().to_owned();
            assert_eq!(length, reply.body.len().to_string());
            let text = String::from_utf8(reply.body).unwrap();
            assert!(text.starts_with("# HELP secrets_transfer_build_info "));
            let build = format!(
                "# TYPE secrets_transfer_build_info gauge\nsecrets_transfer_build_info{{version=\"{}\"}} 1\n",
                crate::VERSION
            );
            assert!(text.contains(&build), "{text}");
            // It is the exposition of this process, all of it.
            assert!(text.contains("\n# TYPE secrets_transfer_requests_total counter\n"));
            assert!(text.contains("\n# TYPE secrets_transfer_connections_active gauge\n"));
            assert!(text.ends_with('\n'));
        }

        // A HEAD is answered like a GET, without the body: only its length
        // is announced, and the exposition is some thousands of bytes.
        let reply = send(&router, request("HEAD", "/metrics")).await;
        assert_eq!(reply.status, StatusCode::OK);
        let names = ["cache-control", "content-length", "content-type"];
        assert_eq!(reply.header_names(), names);
        assert_eq!(
            reply.header("content-type"),
            Some("text/plain; version=0.0.4; charset=utf-8")
        );
        let announced: usize = reply.header("content-length").unwrap().parse().unwrap();
        assert!(announced > 4096, "{announced}");
        assert_eq!(reply.body, b"");
    }

    #[tokio::test]
    async fn the_metrics_listener_has_nothing_else() {
        let router = metrics();
        for (method, target) in [
            ("POST", "/metrics"),
            ("PUT", "/metrics"),
            ("DELETE", "/metrics"),
            ("OPTIONS", "/metrics"),
            ("GET", "/"),
            ("GET", "/metrics/"),
            ("GET", "//metrics"),
            ("GET", "/Metrics"),
            ("GET", "/metrics.txt"),
            ("GET", "/s"),
            ("GET", "/healthz"),
            ("GET", "/api/v1/config"),
            ("POST", "/api/v1/secrets"),
            ("GET", "/assets/app.css"),
            ("OPTIONS", "*"),
        ] {
            let reply = send(&router, request(method, target)).await;
            reply.assert_not_found(&format!("{method} {target}"));
        }
    }

    /// The metrics are for the operator. The listener that every client
    /// reaches does not have them: there `/metrics` is a page that does not
    /// exist, like any other.
    #[tokio::test]
    async fn the_application_does_not_serve_the_metrics() {
        let config = Config::load(None, [("ST_METRICS_LISTEN", "127.0.0.1:9090")]).unwrap();
        let store = Store::Memory(MemoryStore::new(config.memory_max_bytes));
        let router = app::router(AppState::new(config, store));
        let peer: SocketAddr = "203.0.113.7:40000".parse().unwrap();
        for method in ["GET", "HEAD"] {
            let mut asked = request(method, "/metrics");
            asked.extensions_mut().insert(ConnectInfo(peer));
            let reply = send(&router, asked).await;
            assert_eq!(reply.status, StatusCode::NOT_FOUND);
            assert_eq!(
                reply.header("content-type"),
                Some("text/html; charset=utf-8")
            );
            if method == "GET" {
                assert_eq!(reply.body, assets::NOT_FOUND.bytes);
            }
            let text = String::from_utf8_lossy(&reply.body);
            assert!(!text.contains("secrets_transfer_"));
        }
        let mut asked = request("POST", "/metrics");
        asked.extensions_mut().insert(ConnectInfo(peer));
        let reply = send(&router, asked).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND);
        assert_eq!(reply.body, br#"{"error":"not_found"}"#);
    }
}
