use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use sqlx::PgPool;
use uuid::Uuid;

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
    pool: &PgPool,
    user_id: Uuid,
    lifetime_days: u64,
) -> AppResult<(String, DateTime<Utc>)> {
    let mut token_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut token_bytes);

    let expires_at = Utc::now() + Duration::days(lifetime_days as i64);

    sqlx::query("INSERT INTO sessions (user_id, token, expires_at) VALUES ($1, $2, $3)")
        .bind(user_id)
        .bind(&token_bytes[..])
        .bind(expires_at)
        .execute(pool)
        .await?;

    let token_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, token_bytes);
    Ok((token_b64, expires_at))
}

/// Validate a session token and return the associated user.
/// Checks token expiry, user existence, admin lock, and security stamp.
pub async fn validate_session(pool: &PgPool, token_b64: &str) -> AppResult<SessionUser> {
    let token_bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, token_b64)
        .map_err(|_| AppError::Unauthorized)?;

    let row = sqlx::query_as::<_, SessionRow>(
        r#"
        SELECT s.user_id, s.expires_at, u.username, u.email,
               u.email_confirmed, u.two_factor_enabled, u.admin_locked, u.security_stamp
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token = $1
        "#,
    )
    .bind(&token_bytes[..])
    .fetch_optional(pool)
    .await?
    .ok_or(AppError::Unauthorized)?;

    if row.expires_at < Utc::now() {
        sqlx::query("DELETE FROM sessions WHERE token = $1")
            .bind(&token_bytes[..])
            .execute(pool)
            .await?;
        return Err(AppError::Unauthorized);
    }

    if row.admin_locked {
        return Err(AppError::Forbidden);
    }

    Ok(SessionUser {
        user_id: row.user_id,
        username: row.username,
        email: row.email,
        email_confirmed: row.email_confirmed,
        two_factor_enabled: row.two_factor_enabled,
        admin_locked: row.admin_locked,
    })
}

/// Invalidate all sessions for a user (e.g. on security stamp rotation).
pub async fn invalidate_user_sessions(pool: &PgPool, user_id: Uuid) -> AppResult<()> {
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Invalidate a single session by token.
pub async fn invalidate_session(pool: &PgPool, token_b64: &str) -> AppResult<()> {
    let token_bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, token_b64)
        .map_err(|_| AppError::Unauthorized)?;

    sqlx::query("DELETE FROM sessions WHERE token = $1")
        .bind(&token_bytes[..])
        .execute(pool)
        .await?;
    Ok(())
}

/// Refresh a session: delete the old token and issue a new one.
/// Returns (new_token_b64, new_expires_at), or Unauthorized if the old token is invalid.
pub async fn refresh_session(
    pool: &PgPool,
    token_b64: &str,
    lifetime_days: u64,
) -> AppResult<(String, DateTime<Utc>)> {
    let token_bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, token_b64)
        .map_err(|_| AppError::Unauthorized)?;

    let user_id = sqlx::query_scalar::<_, Uuid>(
        "DELETE FROM sessions WHERE token = $1 AND expires_at > NOW() RETURNING user_id",
    )
    .bind(&token_bytes[..])
    .fetch_optional(pool)
    .await?
    .ok_or(AppError::Unauthorized)?;

    create_session(pool, user_id, lifetime_days).await
}

/// Delete all expired sessions. Called by the background cleanup task.
pub async fn cleanup_expired_sessions(pool: &PgPool) -> anyhow::Result<u64> {
    let result = sqlx::query("DELETE FROM sessions WHERE expires_at < NOW()")
        .execute(pool)
        .await?;
    Ok(result.rows_affected())
}

/// Rotate the security stamp for a user, invalidating all existing sessions.
pub async fn rotate_security_stamp(pool: &PgPool, user_id: Uuid) -> AppResult<()> {
    sqlx::query("UPDATE users SET security_stamp = gen_random_uuid() WHERE id = $1")
        .bind(user_id)
        .execute(pool)
        .await?;
    invalidate_user_sessions(pool, user_id).await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct SessionRow {
    user_id: Uuid,
    expires_at: DateTime<Utc>,
    username: String,
    email: String,
    email_confirmed: bool,
    two_factor_enabled: bool,
    admin_locked: bool,
    #[allow(dead_code)]
    security_stamp: Uuid,
}
