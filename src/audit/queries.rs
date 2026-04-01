use chrono::{DateTime, Utc};
use sqlx::PgPool;
use std::net::IpAddr;
use uuid::Uuid;

use crate::error::AppResult;

#[derive(Debug, Clone, Copy)]
pub enum AuditAction {
    Created,
    Login,
    EmailChanged,
    EmailConfirmed,
    EmailChangeRequested,
    UsernameChanged,
    PasswordChanged,
    AuthenticatorEnabled,
    AuthenticatorDisabled,
    AdminLocked,
    AdminUnlocked,
    AdminNotesChanged,
    RoleAdded,
    RoleRemoved,
    ExternalAccountLinked,
    ExternalAccountUnlinked,
}

impl AuditAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Login => "login",
            Self::EmailChanged => "email_changed",
            Self::EmailConfirmed => "email_confirmed",
            Self::EmailChangeRequested => "email_change_requested",
            Self::UsernameChanged => "username_changed",
            Self::PasswordChanged => "password_changed",
            Self::AuthenticatorEnabled => "authenticator_enabled",
            Self::AuthenticatorDisabled => "authenticator_disabled",
            Self::AdminLocked => "admin_locked",
            Self::AdminUnlocked => "admin_unlocked",
            Self::AdminNotesChanged => "admin_notes_changed",
            Self::RoleAdded => "role_added",
            Self::RoleRemoved => "role_removed",
            Self::ExternalAccountLinked => "external_account_linked",
            Self::ExternalAccountUnlinked => "external_account_unlinked",
        }
    }
}

pub async fn log_action(
    pool: &PgPool,
    target_user_id: Option<Uuid>,
    actor_user_id: Option<Uuid>,
    action: AuditAction,
    data: serde_json::Value,
    actor_ip: Option<IpAddr>,
) -> AppResult<()> {
    let ip_net = actor_ip.map(ipnetwork::IpNetwork::from);
    sqlx::query(
        r#"
        INSERT INTO audit_logs (target_user_id, actor_user_id, action_type, data, actor_ip)
        VALUES ($1, $2, $3, $4, $5)
        "#,
    )
    .bind(target_user_id)
    .bind(actor_user_id)
    .bind(action.as_str())
    .bind(&data)
    .bind(ip_net)
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(sqlx::FromRow, serde::Serialize)]
pub struct AuditLogRow {
    pub id: i64,
    pub target_user_id: Option<Uuid>,
    pub actor_user_id: Option<Uuid>,
    pub action_type: String,
    pub data: serde_json::Value,
    pub actor_ip: Option<ipnetwork::IpNetwork>,
    pub created_at: DateTime<Utc>,
}

pub async fn query_logs(
    pool: &PgPool,
    target_user_id: Option<Uuid>,
    action_type: Option<&str>,
    limit: i64,
    offset: i64,
) -> AppResult<Vec<AuditLogRow>> {
    let logs = match (target_user_id, action_type) {
        (Some(uid), Some(action)) => {
            sqlx::query_as::<_, AuditLogRow>(
                r#"
                SELECT id, target_user_id, actor_user_id, action_type, data, actor_ip, created_at
                FROM audit_logs
                WHERE target_user_id = $1 AND action_type = $2
                ORDER BY created_at DESC
                LIMIT $3 OFFSET $4
                "#,
            )
            .bind(uid)
            .bind(action)
            .bind(limit)
            .bind(offset)
            .fetch_all(pool)
            .await?
        }
        (Some(uid), None) => {
            sqlx::query_as::<_, AuditLogRow>(
                r#"
                SELECT id, target_user_id, actor_user_id, action_type, data, actor_ip, created_at
                FROM audit_logs
                WHERE target_user_id = $1
                ORDER BY created_at DESC
                LIMIT $2 OFFSET $3
                "#,
            )
            .bind(uid)
            .bind(limit)
            .bind(offset)
            .fetch_all(pool)
            .await?
        }
        (None, Some(action)) => {
            sqlx::query_as::<_, AuditLogRow>(
                r#"
                SELECT id, target_user_id, actor_user_id, action_type, data, actor_ip, created_at
                FROM audit_logs
                WHERE action_type = $1
                ORDER BY created_at DESC
                LIMIT $2 OFFSET $3
                "#,
            )
            .bind(action)
            .bind(limit)
            .bind(offset)
            .fetch_all(pool)
            .await?
        }
        (None, None) => {
            sqlx::query_as::<_, AuditLogRow>(
                r#"
                SELECT id, target_user_id, actor_user_id, action_type, data, actor_ip, created_at
                FROM audit_logs
                ORDER BY created_at DESC
                LIMIT $1 OFFSET $2
                "#,
            )
            .bind(limit)
            .bind(offset)
            .fetch_all(pool)
            .await?
        }
    };
    Ok(logs)
}

/// Purge IP addresses from audit logs older than the retention period.
pub async fn purge_old_ips(pool: &PgPool, retention_days: i64) -> anyhow::Result<u64> {
    let result = sqlx::query(
        r#"
        UPDATE audit_logs
        SET actor_ip = NULL
        WHERE actor_ip IS NOT NULL
          AND created_at < NOW() - make_interval(days => $1)
        "#,
    )
    .bind(retention_days as i32)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}
