use chrono::{DateTime, Utc};
use futures_util::TryStreamExt;
use mongodb::Database;
use mongodb::bson::doc;
use uuid::Uuid;

use crate::db::{self, ExternalAccountDoc};
use crate::error::{AppError, AppResult};

#[derive(serde::Serialize)]
pub struct UserProfile {
    pub id: Uuid,
    pub username: String,
    pub email: String,
    pub email_confirmed: bool,
    pub two_factor_enabled: bool,
    pub created_at: DateTime<Utc>,
    pub last_username_change: Option<DateTime<Utc>>,
}

pub async fn get_user_profile(db: &Database, user_id: Uuid) -> AppResult<UserProfile> {
    let user = db::users(db)
        .find_one(doc! { "_id": user_id })
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(UserProfile {
        id: user.id,
        username: user.username,
        email: user.email,
        email_confirmed: user.email_confirmed,
        two_factor_enabled: user.two_factor_enabled,
        created_at: user.created_at,
        last_username_change: user.last_username_change,
    })
}

#[derive(serde::Serialize)]
pub struct ExternalAccountRow {
    pub provider: String,
    pub provider_user_id: String,
    pub provider_username: Option<String>,
    pub linked_at: DateTime<Utc>,
}

pub async fn get_external_accounts(
    db: &Database,
    user_id: Uuid,
) -> AppResult<Vec<ExternalAccountRow>> {
    let cursor = db::external_accounts(db)
        .find(doc! { "user_id": user_id })
        .await?;
    let accounts: Vec<ExternalAccountDoc> = cursor.try_collect().await?;
    Ok(accounts
        .into_iter()
        .map(|a| ExternalAccountRow {
            provider: a.provider,
            provider_user_id: a.provider_user_id,
            provider_username: a.provider_username,
            linked_at: a.linked_at,
        })
        .collect())
}

pub async fn link_external_account(
    db: &Database,
    user_id: Uuid,
    provider: &str,
    provider_user_id: &str,
    provider_username: Option<&str>,
) -> AppResult<()> {
    db::external_accounts(db)
        .insert_one(ExternalAccountDoc {
            id: None,
            user_id,
            provider: provider.to_string(),
            provider_user_id: provider_user_id.to_string(),
            provider_username: provider_username.map(|s| s.to_string()),
            linked_at: Utc::now(),
        })
        .await?;
    Ok(())
}

pub async fn unlink_external_account(
    db: &Database,
    user_id: Uuid,
    provider: &str,
) -> AppResult<bool> {
    let result = db::external_accounts(db)
        .delete_one(doc! { "user_id": user_id, "provider": provider })
        .await?;
    Ok(result.deleted_count > 0)
}

#[derive(serde::Serialize)]
pub struct UsernameHistoryRow {
    pub past_name: String,
    pub changed_at: DateTime<Utc>,
}

pub async fn get_username_history(
    db: &Database,
    user_id: Uuid,
) -> AppResult<Vec<UsernameHistoryRow>> {
    let user = db::users(db)
        .find_one(doc! { "_id": user_id })
        .await?
        .ok_or(AppError::NotFound)?;
    let mut history: Vec<UsernameHistoryRow> = user
        .username_history
        .into_iter()
        .map(|h| UsernameHistoryRow {
            past_name: h.past_name,
            changed_at: h.changed_at,
        })
        .collect();
    history.sort_by(|a, b| b.changed_at.cmp(&a.changed_at));
    Ok(history)
}
