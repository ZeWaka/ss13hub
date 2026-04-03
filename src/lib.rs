pub mod account;
pub mod admin;
pub mod audit;
pub mod auth;
pub mod config;
pub mod email;
pub mod error;
pub mod server;
pub mod spa;
pub mod state;
pub mod tasks;

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use tokio::sync::RwLock;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

use crate::state::AppState;

/// Build the full application router with the given state.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .merge(auth::router())
        .merge(account::router())
        .merge(server::router())
        .merge(admin::router())
        .fallback(spa::serve_spa)
        .layer(TraceLayer::new_for_http())
        .layer(CorsLayer::permissive())
        .with_state(state)
}

/// Build an AppState from a pool and default test config.
/// Useful for integration tests.
pub fn build_state(pool: sqlx::PgPool, config: config::Config) -> AppState {
    let email_sender = email::create_email_sender(&config.email);
    let email_queue = email::spawn_email_worker(email_sender.clone());
    AppState {
        pool,
        config: Arc::new(config),
        server_status_cache: Arc::new(RwLock::new(HashMap::new())),
        email_sender,
        email_queue,
    }
}
