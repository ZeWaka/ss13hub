pub mod session;

#[cfg(feature = "api")]
pub mod extractors;
#[cfg(feature = "api")]
pub mod handlers;
#[cfg(feature = "api")]
pub mod oauth;
#[cfg(feature = "api")]
pub mod password;
#[cfg(feature = "api")]
pub mod steam;
#[cfg(feature = "api")]
pub mod totp;

#[cfg(feature = "api")]
pub fn router() -> axum::Router<crate::state::AppState> {
    use axum::Router;
    use axum::routing::{get, post};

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
        .route("/api/auth/steam", post(steam::steam_authenticate))
        .route(
            "/api/auth/steam/web/authorize",
            get(steam::steam_web_authorize),
        )
        .route(
            "/api/auth/steam/web/callback",
            get(steam::steam_web_callback),
        )
}
