use chrono::{DateTime, Duration, Utc};
use mongodb::Database;
use mongodb::bson::doc;
use rand::RngCore;
use uuid::Uuid;

use crate::db::{self, SessionDoc};
use crate::error::{AppError, AppResult};

/// A validated session with associated user data.
pub struct SessionUser {
    pub user_id: Uuid,
    pub username: String,
    pub email: String,
    pub email_confirmed: bool,
    pub two_factor_enabled: bool,
    pub admin_locked: bool,
}

/// Create a new session token for a user.
/// Returns (base64_token, expires_at).
pub async fn create_session(
    db: &Database,
    user_id: Uuid,
    lifetime_days: u64,
) -> AppResult<(String, DateTime<Utc>)> {
    let mut token_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut token_bytes);

    let expires_at = Utc::now() + Duration::days(lifetime_days as i64);

    let session = SessionDoc {
        id: None,
        user_id,
        token: db::binary(token_bytes.to_vec()),
        expires_at,
        created_at: Utc::now(),
    };

    db::sessions(db).insert_one(session).await?;

    let token_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, token_bytes);
    Ok((token_b64, expires_at))
}

/// Validate a session token and return the associated user.
pub async fn validate_session(db: &Database, token_b64: &str) -> AppResult<SessionUser> {
    let token_bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, token_b64)
        .map_err(|_| AppError::Unauthorized)?;

    let session = db::sessions(db)
        .find_one(doc! { "token": db::binary(token_bytes.clone()) })
        .await?
        .ok_or(AppError::Unauthorized)?;

    if session.expires_at < Utc::now() {
        db::sessions(db)
            .delete_one(doc! { "token": db::binary(token_bytes) })
            .await?;
        return Err(AppError::Unauthorized);
    }

    let user = db::users(db)
        .find_one(doc! { "_id": session.user_id })
        .await?
        .ok_or(AppError::Unauthorized)?;

    if user.admin_locked {
        return Err(AppError::Forbidden);
    }

    Ok(SessionUser {
        user_id: user.id,
        username: user.username,
        email: user.email,
        email_confirmed: user.email_confirmed,
        two_factor_enabled: user.two_factor_enabled,
        admin_locked: user.admin_locked,
    })
}

/// Invalidate all sessions for a user (e.g. on security stamp rotation).
pub async fn invalidate_user_sessions(db: &Database, user_id: Uuid) -> AppResult<()> {
    db::sessions(db)
        .delete_many(doc! { "user_id": user_id })
        .await?;
    Ok(())
}

/// Invalidate a single session by token.
pub async fn invalidate_session(db: &Database, token_b64: &str) -> AppResult<()> {
    let token_bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, token_b64)
        .map_err(|_| AppError::Unauthorized)?;

    db::sessions(db)
        .delete_one(doc! { "token": db::binary(token_bytes) })
        .await?;
    Ok(())
}

/// Refresh a session: delete the old token and issue a new one.
pub async fn refresh_session(
    db: &Database,
    token_b64: &str,
    lifetime_days: u64,
) -> AppResult<(String, DateTime<Utc>)> {
    let token_bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, token_b64)
        .map_err(|_| AppError::Unauthorized)?;

    let deleted = db::sessions(db)
        .find_one_and_delete(doc! {
            "token": db::binary(token_bytes),
            "expires_at": { "$gt": mongodb::bson::DateTime::from_chrono(Utc::now()) },
        })
        .await?
        .ok_or(AppError::Unauthorized)?;

    create_session(db, deleted.user_id, lifetime_days).await
}

/// Rotate the security stamp for a user, invalidating all existing sessions.
pub async fn rotate_security_stamp(db: &Database, user_id: Uuid) -> AppResult<()> {
    db::users(db)
        .update_one(
            doc! { "_id": user_id },
            doc! { "$set": { "security_stamp": Uuid::new_v4() } },
        )
        .await?;
    invalidate_user_sessions(db, user_id).await?;
    Ok(())
}
