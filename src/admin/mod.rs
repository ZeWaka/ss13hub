pub mod handlers;
pub mod queries;

use axum::routing::get;
use axum::Router;

use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/admin/users", get(handlers::list_users))
        .route("/api/admin/users/{id}", get(handlers::get_user))
        .route(
            "/api/admin/users/{id}/lock",
            axum::routing::post(handlers::lock_user),
        )
        .route(
            "/api/admin/users/{id}/notes",
            axum::routing::post(handlers::set_notes),
        )
        .route(
            "/api/admin/users/{id}/roles",
            axum::routing::post(handlers::modify_roles),
        )
        .route("/api/admin/audit-logs", get(handlers::list_audit_logs))
        .route("/api/admin/servers", get(handlers::list_servers))
        .route(
            "/api/admin/hwid/{user_id}",
            get(handlers::get_hwid_associations),
        )
}
