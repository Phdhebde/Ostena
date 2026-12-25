//! Serves the metrics of the program to Prometheus (`[metrics]`,
//! ADR-0051): `GET /metrics`, on this machine only, read-only.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::{CONTENT_TYPE, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use ostena_common::config::MetricsConfig;
use ostena_common::metrics::{self, Kind, Text};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Semaphore};

/// Connections at once.
const MAX_CONNECTIONS: usize = 4;
/// Time to ask, and to read the answer.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);
/// A reading asked again sooner is the same: a reader never loads the
/// database.
const KEPT: Duration = Duration::from_secs(5);
const ACCEPT_PAUSE: Duration = Duration::from_millis(200);

/// What a role adds to the counts of every program.
pub(crate) trait Source: Send + Sync + 'static {
    /// Adds it to `text`.
    fn write(&self, text: &mut Text) -> impl Future<Output = ()> + Send;
}

/// Starts to serve; a metrics listener that cannot start stops nothing
/// else, and says so.
pub(crate) async fn start<S: Source>(
    config: Option<&MetricsConfig>,
    role: &'static str,
    source: S,
) -> Option<Served> {
    let listen = config?.listen;
    let listener = match TcpListener::bind(listen).await {
        Ok(listener) => listener,
        Err(e) => {
            tracing::error!(event = "metrics.unavailable", listen = %listen, "{e}");
            return None;
        }
    };
    tracing::info!(event = "metrics.started", listen = %listen);
    let page = Arc::new(Page {
        role,
        source,
        last: Mutex::new(None),
    });
    Some(Served(tokio::spawn(serve(listener, page))))
}

/// The listener, closed when dropped.
pub(crate) struct Served(tokio::task::JoinHandle<()>);

impl Drop for Served {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Page<S> {
    role: &'static str,
    source: S,
    /// The last reading; held while the next one is made.
    last: Mutex<Option<(Instant, Bytes)>>,
}

impl<S: Source> Page<S> {
    async fn read(&self) -> Bytes {
        let mut last = self.last.lock().await;
        if let Some((at, text)) = &*last
            && at.elapsed() < KEPT
        {
            return text.clone();
        }
        let mut text = Text::of(self.role);
        if let Some(bytes) = ostena_platform::memory::resident_bytes() {
            text.single(
                "process_resident_memory_bytes",
                Kind::Gauge,
                "Mémoire résidente, en octets.",
                bytes,
            );
        }
        self.source.write(&mut text).await;
        let text = Bytes::from(text.finish());
        *last = Some((Instant::now(), text.clone()));
        text
    }

    async fn answer(&self, request: &Request<Incoming>) -> Response<Full<Bytes>> {
        let (status, body) = match (request.uri().path(), request.method()) {
            ("/metrics", &Method::GET) => (StatusCode::OK, self.read().await),
            ("/metrics", _) => (StatusCode::METHOD_NOT_ALLOWED, Bytes::new()),
            _ => (StatusCode::NOT_FOUND, Bytes::new()),
        };
        let mut response = Response::new(Full::new(body));
        *response.status_mut() = status;
        let kind = HeaderValue::from_static(metrics::CONTENT_TYPE);
        response.headers_mut().insert(CONTENT_TYPE, kind);
        response
    }
}

async fn serve<S: Source>(listener: TcpListener, page: Arc<Page<S>>) {
    let places = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok(place) = Arc::clone(&places).acquire_owned().await else {
            return;
        };
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(ACCEPT_PAUSE).await;
            continue;
        };
        let page = Arc::clone(&page);
        tokio::spawn(async move {
            let _place = place;
            let service = hyper::service::service_fn(|request| {
                let page = Arc::clone(&page);
                async move { Ok::<_, Infallible>(page.answer(&request).await) }
            });
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder.timer(TokioTimer::new()).keep_alive(false);
            let connection = builder.serve_connection(TokioIo::new(stream), service);
            let _ = tokio::time::timeout(CONNECTION_TIMEOUT, connection).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpStream;

    use super::*;

    struct Reads(Arc<AtomicU32>);

    impl Source for Reads {
        async fn write(&self, text: &mut Text) {
            let reads = self.0.fetch_add(1, Ordering::Relaxed) + 1;
            text.single("reads", Kind::Counter, "Lectures.", reads);
        }
    }

    async fn ask(at: std::net::SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(at).await.unwrap();
        let request = format!("{request} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        answer
    }

    #[tokio::test]
    async fn the_metrics_are_read_and_nothing_else() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let reads = Arc::new(AtomicU32::new(0));
        let page = Page {
            role: "agent",
            source: Reads(Arc::clone(&reads)),
            last: Mutex::new(None),
        };
        let served = Served(tokio::spawn(serve(listener, Arc::new(page))));
        for _ in 0..6 {
            let answer = ask(at, "GET /metrics").await;
            assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
            assert!(answer.contains("content-type: text/plain; version=0.0.4"));
            assert!(answer.contains("role=\"agent\"} 1\n"), "{answer}");
            assert!(answer.ends_with("reads 1\n"), "{answer}");
        }
        assert_eq!(reads.load(Ordering::Relaxed), 1);
        assert!(ask(at, "POST /metrics").await.starts_with("HTTP/1.1 405"));
        assert!(ask(at, "GET /").await.starts_with("HTTP/1.1 404"));
        // Nothing but the reading, whatever the request.
        assert!(
            ask(at, "GET /metrics/../etc")
                .await
                .starts_with("HTTP/1.1 404")
        );
        let long = format!("GET /{}", "a".repeat(70_000));
        assert!(ask(at, &long).await.starts_with("HTTP/1.1 414"));
        drop(served);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(TcpStream::connect(at).await.is_err());
    }

    #[tokio::test]
    async fn a_port_already_taken_stops_nothing() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = MetricsConfig {
            listen: taken.local_addr().unwrap(),
        };
        let source = || Reads(Arc::default());
        assert!(start(Some(&config), "core", source()).await.is_none());
        assert!(start(None, "core", source()).await.is_none());
    }
}
