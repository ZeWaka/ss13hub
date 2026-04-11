//! Azure Functions custom handler shim.

use std::future::Future;
use std::pin::Pin;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::task::JoinSet;

use crate::state::AppState;

type JobFuture = Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>;
pub type JobFn = fn(AppState) -> JobFuture;

/// Wrap a `fn(&AppState) -> impl Future` into the boxed `JobFn` signature.
#[macro_export]
macro_rules! job_fn {
    ($path:path) => {{
        fn __job(
            state: $crate::state::AppState,
        ) -> ::std::pin::Pin<
            ::std::boxed::Box<
                dyn ::std::future::Future<Output = ::anyhow::Result<()>> + ::std::marker::Send,
            >,
        > {
            ::std::boxed::Box::pin(async move { $path(&state).await.map(|_| ()) })
        }
        __job as $crate::jobs::azure_handler::JobFn
    }};
}

/// Listen on `FUNCTIONS_CUSTOMHANDLER_PORT` and run `job` on every request.
pub async fn serve(state: AppState, job: JobFn) -> anyhow::Result<()> {
    let port: u16 = std::env::var("FUNCTIONS_CUSTOMHANDLER_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8080);

    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    tracing::info!(port, "job handler listening");

    let mut connections: JoinSet<()> = JoinSet::new();
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            biased;

            _ = &mut shutdown => {
                tracing::info!(
                    in_flight = connections.len(),
                    "shutdown signal received, draining in-flight requests"
                );
                break;
            }

            accept = listener.accept() => {
                let (stream, _) = accept?;
                let state = state.clone();
                connections.spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let state = state.clone();
                        async move { Ok::<_, std::convert::Infallible>(handle_request(req, state, job).await) }
                    });

                    if let Err(e) = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await
                    {
                        tracing::warn!(error = %e, "connection error");
                    }
                });
            }

            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }

    while connections.join_next().await.is_some() {}
    tracing::info!("job handler shut down cleanly");
    Ok(())
}

async fn handle_request(
    req: Request<Incoming>,
    state: AppState,
    job: JobFn,
) -> Response<Full<Bytes>> {
    match *req.method() {
        // Azure Functions host POSTs the trigger payload here.
        Method::POST => match job(state).await {
            Ok(()) => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from_static(
                    br#"{"Outputs":{},"ReturnValue":"ok"}"#,
                )))
                .unwrap(),
            Err(e) => {
                tracing::error!(error = %e, "job execution failed");
                let body = format!(r#"{{"error":"{e}"}}"#);
                Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(body)))
                    .unwrap()
            }
        },
        // GET/HEAD is used by the Functions host and container probes for
        // health/readiness — must not run the job.
        Method::GET | Method::HEAD => Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(br#"{"status":"ok"}"#)))
            .unwrap(),
        _ => Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header("allow", "GET, HEAD, POST")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    }
}

/// Resolve on SIGINT or (on Unix) SIGTERM.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut s) = signal(SignalKind::terminate()) {
            s.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

/// Entry-point helper used by `src/bin/job_*.rs`. Loads config, connects to
/// Mongo, and starts the handler loop.
pub async fn bootstrap_and_serve(job: JobFn) -> anyhow::Result<()> {
    let _ = dotenvy::dotenv();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ss13hub=info".parse().unwrap()),
        )
        .init();

    let config_path = std::env::var("SS13HUB_CONFIG").unwrap_or_else(|_| "config.toml".into());
    let config = crate::config::Config::load(&config_path)?;
    let database = crate::db::connect(&config.database.url, &config.database.name).await?;
    crate::db::init_indexes(&database).await?;
    let state = crate::build_state(database, config);

    serve(state, job).await
}
