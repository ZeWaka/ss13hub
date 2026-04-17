pub mod audit;
pub mod auth;
pub mod config;
pub mod db;
pub mod email;
pub mod error;
pub mod server;
pub mod state;

#[cfg(feature = "api")]
pub mod account;
#[cfg(feature = "api")]
pub mod admin;
#[cfg(feature = "embed-frontend")]
pub mod spa;

#[cfg(feature = "jobs")]
pub mod jobs;

use std::collections::HashMap;
use std::sync::Arc;

use mongodb::Database;
use tokio::sync::RwLock;

use crate::state::AppState;

#[cfg(feature = "api")]
pub use api_router::build_router;

#[cfg(feature = "api")]
mod api_router {
    use axum::extract::State;
    use axum::routing::get;
    use axum::{Json, Router};
    use mongodb::bson::doc;
    use tower_http::cors::CorsLayer;
    use tower_http::trace::TraceLayer;

    use crate::state::AppState;

    pub fn build_router(state: AppState) -> Router {
        let router = Router::new()
            .route("/api/health", get(health))
            .route("/api/config", get(public_config))
            .merge(crate::auth::router())
            .merge(crate::account::router())
            .merge(crate::server::router())
            .merge(crate::admin::router());

        #[cfg(feature = "embed-frontend")]
        let router = router.fallback(crate::spa::serve_spa);

        router
            .layer(TraceLayer::new_for_http())
            .layer(cors_layer(&state))
            .with_state(state)
    }

    fn cors_layer(state: &AppState) -> CorsLayer {
        #[cfg(feature = "embed-frontend")]
        {
            let _ = state;
            CorsLayer::permissive()
        }

        #[cfg(not(feature = "embed-frontend"))]
        {
            use axum::http::{HeaderValue, Method};
            use tower_http::cors::AllowOrigin;

            let origins: Vec<HeaderValue> = state
                .config
                .cors
                .allowed_origins
                .iter()
                .filter_map(|o| HeaderValue::from_str(o).ok())
                .collect();

            if origins.is_empty() {
                tracing::warn!(
                    "CORS allow-list is empty — all cross-origin requests will be rejected"
                );
            }

            CorsLayer::new()
                .allow_origin(AllowOrigin::list(origins))
                .allow_methods([
                    Method::GET,
                    Method::POST,
                    Method::PUT,
                    Method::DELETE,
                    Method::OPTIONS,
                ])
                .allow_headers([
                    axum::http::header::CONTENT_TYPE,
                    axum::http::header::AUTHORIZATION,
                ])
                .allow_credentials(true)
        }
    }

    async fn health(State(state): State<AppState>) -> Result<&'static str, crate::error::AppError> {
        state.db.run_command(doc! { "ping": 1 }).await?;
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
        if state.config.steam.is_some() {
            providers.push("steam");
        }

        Json(serde_json::json!({
            "hcaptcha_sitekey": state.config.hcaptcha.as_ref().map(|c| &c.site_key),
            "oauth_providers": providers,
        }))
    }
}

pub fn build_state(db: Database, config: config::Config) -> AppState {
    #[cfg(feature = "api")]
    let dns_resolver: Option<Arc<dyn server::attestation::DnsResolver>> = Some(Arc::new(
        server::attestation::HickoryDnsResolver::new().expect("failed to initialize DNS resolver"),
    ));
    #[cfg(not(feature = "api"))]
    let dns_resolver: Option<Arc<dyn server::attestation::DnsResolver>> = None;

    build_state_with_dns(db, config, dns_resolver)
}

pub fn build_state_with_dns(
    db: Database,
    config: config::Config,
    dns_resolver: Option<Arc<dyn server::attestation::DnsResolver>>,
) -> AppState {
    let email_sender = email::create_email_sender(&config.email);
    AppState {
        db,
        config: Arc::new(config),
        server_status_cache: Arc::new(RwLock::new(HashMap::new())),
        email_sender,
        dns_resolver,
    }
}
