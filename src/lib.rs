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

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use tokio::sync::RwLock;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

use crate::state::AppState;

/// Build the full application router with the given state.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/config", get(public_config))
        .merge(auth::router())
        .merge(account::router())
        .merge(server::router())
        .merge(admin::router())
        .fallback(spa::serve_spa)
        .layer(TraceLayer::new_for_http())
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn health(State(state): State<AppState>) -> Result<&'static str, crate::error::AppError> {
    sqlx::query("SELECT 1").execute(&state.pool).await?;
    Ok("ok")
}

async fn public_config(State(state): State<AppState>) -> Json<serde_json::Value> {
    let mut providers = Vec::new();
    if state.config.oauth.discord.is_some() {
        providers.push("discord");
    }
    if state.config.oauth.bab.is_some() {
        providers.push("bab");
    }

    Json(serde_json::json!({
        "hcaptcha_sitekey": state.config.hcaptcha.as_ref().map(|c| &c.site_key),
        "oauth_providers": providers,
    }))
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
