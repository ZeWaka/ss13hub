use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppResult;

#[derive(sqlx::FromRow, serde::Serialize)]
pub struct UserProfile {
    pub id: Uuid,
    pub username: String,
    pub email: String,
    pub email_confirmed: bool,
    pub two_factor_enabled: bool,
    pub created_at: DateTime<Utc>,
    pub last_username_change: Option<DateTime<Utc>>,
}

pub async fn get_user_profile(pool: &PgPool, user_id: Uuid) -> AppResult<UserProfile> {
    let user = sqlx::query_as::<_, UserProfile>(
        r#"
        SELECT id, username, email, email_confirmed, two_factor_enabled,
               created_at, last_username_change
        FROM users WHERE id = $1
        "#,
    )
    .bind(user_id)
    .fetch_one(pool)
    .await?;
    Ok(user)
}

#[derive(sqlx::FromRow, serde::Serialize)]
pub struct ExternalAccountRow {
    pub provider: String,
    pub provider_user_id: String,
    pub provider_username: Option<String>,
    pub linked_at: DateTime<Utc>,
}

pub async fn get_external_accounts(
    pool: &PgPool,
    user_id: Uuid,
) -> AppResult<Vec<ExternalAccountRow>> {
    let accounts = sqlx::query_as::<_, ExternalAccountRow>(
        "SELECT provider, provider_user_id, provider_username, linked_at FROM external_accounts WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    Ok(accounts)
}

pub async fn link_external_account(
    pool: &PgPool,
    user_id: Uuid,
    provider: &str,
    provider_user_id: &str,
    provider_username: Option<&str>,
) -> AppResult<()> {
    sqlx::query(
        r#"
        INSERT INTO external_accounts (user_id, provider, provider_user_id, provider_username)
        VALUES ($1, $2, $3, $4)
        "#,
    )
    .bind(user_id)
    .bind(provider)
    .bind(provider_user_id)
    .bind(provider_username)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn unlink_external_account(
    pool: &PgPool,
    user_id: Uuid,
    provider: &str,
) -> AppResult<bool> {
    let result = sqlx::query("DELETE FROM external_accounts WHERE user_id = $1 AND provider = $2")
        .bind(user_id)
        .bind(provider)
        .execute(pool)
        .await?;
    Ok(result.rows_affected() > 0)
}

#[derive(sqlx::FromRow, serde::Serialize)]
pub struct UsernameHistoryRow {
    pub past_name: String,
    pub changed_at: DateTime<Utc>,
}

pub async fn get_username_history(
    pool: &PgPool,
    user_id: Uuid,
) -> AppResult<Vec<UsernameHistoryRow>> {
    let history = sqlx::query_as::<_, UsernameHistoryRow>(
        "SELECT past_name, changed_at FROM username_history WHERE user_id = $1 ORDER BY changed_at DESC",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    Ok(history)
}
