pub mod handlers;
pub mod queries;

use axum::routing::{delete, get, post};
use axum::Router;

use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/account", get(handlers::get_profile))
        .route("/api/account/change-username", post(handlers::change_username))
        .route("/api/account/change-email", post(handlers::change_email))
        .route("/api/account/change-password", post(handlers::change_password))
        .route("/api/account/enable-2fa", post(handlers::enable_2fa))
        .route("/api/account/confirm-2fa", post(handlers::confirm_2fa))
        .route("/api/account/disable-2fa", post(handlers::disable_2fa))
        .route("/api/account/link/{provider}", post(handlers::link_provider))
        .route(
            "/api/account/unlink/{provider}",
            delete(handlers::unlink_provider),
        )
}
