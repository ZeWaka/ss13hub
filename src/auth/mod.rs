pub mod extractors;
pub mod handlers;
pub mod oauth;
pub mod password;
pub mod session;
pub mod totp;

use axum::Router;
use axum::routing::{get, post};

use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/auth/register", post(handlers::register))
        .route("/api/auth/login", post(handlers::login))
        .route("/api/auth/logout", post(handlers::logout))
        .route("/api/auth/refresh", post(handlers::refresh))
        .route("/api/auth/me", get(handlers::auth_me))
        .route("/api/auth/confirm-email", post(handlers::confirm_email))
        .route("/api/auth/forgot-password", post(handlers::forgot_password))
        .route("/api/auth/reset-password", post(handlers::reset_password))
        .route(
            "/api/auth/oauth/{provider}/authorize",
            get(oauth::authorize_handler),
        )
        .route(
            "/api/auth/oauth/{provider}/callback",
            get(oauth::callback_handler),
        )
        .route(
            "/api/auth/oauth/exchange",
            post(oauth::exchange_code_handler),
        )
}
