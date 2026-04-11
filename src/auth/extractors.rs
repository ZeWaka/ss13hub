use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use mongodb::Database;
use mongodb::bson::doc;
use uuid::Uuid;

use crate::db;
use crate::error::AppError;
use crate::state::AppState;

/// Extractor that validates the `Authorization: SS13Auth <token>` header
/// and provides the authenticated user to the handler.
pub struct SessionUser {
    pub user_id: Uuid,
    pub username: String,
    pub email: String,
    pub email_confirmed: bool,
    pub two_factor_enabled: bool,
    pub admin_locked: bool,
    /// The raw token, so the handler can invalidate it (e.g. logout).
    pub token: String,
}

impl<S> FromRequestParts<S> for SessionUser
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app_state = AppState::from_ref(state);
        let header = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .ok_or(AppError::Unauthorized)?;

        let token = header
            .strip_prefix("SS13Auth ")
            .ok_or(AppError::Unauthorized)?;

        let session = super::session::validate_session(&app_state.db, token).await?;

        Ok(SessionUser {
            user_id: session.user_id,
            username: session.username,
            email: session.email,
            email_confirmed: session.email_confirmed,
            two_factor_enabled: session.two_factor_enabled,
            admin_locked: session.admin_locked,
            token: token.to_owned(),
        })
    }
}

use axum::extract::FromRef;

pub async fn require_role(db: &Database, user_id: Uuid, role_name: &str) -> Result<(), AppError> {
    let has_role = db::users(db)
        .find_one(doc! { "_id": user_id, "roles": role_name })
        .await?
        .is_some();

    if has_role {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

/// Check that user has SysAdmin role.
pub async fn require_sys_admin(db: &Database, user_id: Uuid) -> Result<(), AppError> {
    require_role(db, user_id, "SysAdmin").await
}

/// Check that user has SysAdmin OR ServerHubAdmin role.
pub async fn require_any_hub_admin(db: &Database, user_id: Uuid) -> Result<(), AppError> {
    let has_role = db::users(db)
        .find_one(doc! {
            "_id": user_id,
            "roles": { "$in": ["SysAdmin", "ServerHubAdmin"] },
        })
        .await?
        .is_some();

    if has_role {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}
