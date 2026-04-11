use chrono::{DateTime, Duration, Utc};
use futures_util::TryStreamExt;
use mongodb::Database;
use mongodb::bson::{Document, doc};
use std::net::IpAddr;
use uuid::Uuid;

use crate::db::{self, AuditLogDoc};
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
    db: &Database,
    target_user_id: Option<Uuid>,
    actor_user_id: Option<Uuid>,
    action: AuditAction,
    data: serde_json::Value,
    actor_ip: Option<IpAddr>,
) -> AppResult<()> {
    db::audit_logs(db)
        .insert_one(AuditLogDoc {
            id: None,
            target_user_id,
            actor_user_id,
            action_type: action.as_str().to_string(),
            data,
            actor_ip: actor_ip.map(|ip| ip.to_string()),
            created_at: Utc::now(),
        })
        .await?;
    Ok(())
}

#[derive(serde::Serialize)]
pub struct AuditLogRow {
    pub id: String,
    pub target_user_id: Option<Uuid>,
    pub actor_user_id: Option<Uuid>,
    pub action_type: String,
    pub data: serde_json::Value,
    pub actor_ip: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl From<AuditLogDoc> for AuditLogRow {
    fn from(d: AuditLogDoc) -> Self {
        Self {
            id: d.id.map(|o| o.to_hex()).unwrap_or_default(),
            target_user_id: d.target_user_id,
            actor_user_id: d.actor_user_id,
            action_type: d.action_type,
            data: d.data,
            actor_ip: d.actor_ip,
            created_at: d.created_at,
        }
    }
}

pub async fn query_logs(
    db: &Database,
    target_user_id: Option<Uuid>,
    action_type: Option<&str>,
    limit: i64,
    offset: i64,
) -> AppResult<Vec<AuditLogRow>> {
    let mut filter = Document::new();
    if let Some(uid) = target_user_id {
        filter.insert("target_user_id", uid);
    }
    if let Some(action) = action_type {
        filter.insert("action_type", action);
    }

    let cursor = db::audit_logs(db)
        .find(filter)
        .sort(doc! { "created_at": -1 })
        .skip(offset.max(0) as u64)
        .limit(limit.max(0))
        .await?;
    let logs: Vec<AuditLogDoc> = cursor.try_collect().await?;
    Ok(logs.into_iter().map(Into::into).collect())
}

/// Purge IP addresses from audit logs older than the retention period.
pub async fn purge_old_ips(db: &Database, retention_days: i64) -> anyhow::Result<u64> {
    let cutoff = Utc::now() - Duration::days(retention_days);
    let cutoff_bson = mongodb::bson::DateTime::from_chrono(cutoff);
    let result = db::audit_logs(db)
        .update_many(
            doc! {
                "actor_ip": { "$ne": null },
                "created_at": { "$lt": cutoff_bson },
            },
            doc! { "$set": { "actor_ip": null } },
        )
        .await?;
    Ok(result.modified_count)
}
