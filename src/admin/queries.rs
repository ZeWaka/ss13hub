use chrono::{DateTime, Utc};
use futures_util::TryStreamExt;
use mongodb::Database;
use mongodb::bson::{Bson, Document, Regex, doc};
use uuid::Uuid;

use crate::db::{self, ServerDoc, UserDoc};
use crate::error::AppResult;

#[derive(serde::Serialize)]
pub struct UserListRow {
    pub id: Uuid,
    pub username: String,
    pub email: String,
    pub email_confirmed: bool,
    pub admin_locked: bool,
    pub created_at: DateTime<Utc>,
}

impl From<UserDoc> for UserListRow {
    fn from(u: UserDoc) -> Self {
        Self {
            id: u.id,
            username: u.username,
            email: u.email,
            email_confirmed: u.email_confirmed,
            admin_locked: u.admin_locked,
            created_at: u.created_at,
        }
    }
}

pub async fn list_users(
    db: &Database,
    search: Option<&str>,
    limit: i64,
    offset: i64,
) -> AppResult<Vec<UserListRow>> {
    let filter: Document = if let Some(q) = search {
        let rx = Bson::RegularExpression(Regex {
            pattern: regex::escape(q),
            options: "i".into(),
        });
        doc! {
            "$or": [
                { "username": rx.clone() },
                { "email": rx },
            ],
        }
    } else {
        Document::new()
    };

    let cursor = db::users(db)
        .find(filter)
        .sort(doc! { "created_at": -1 })
        .skip(offset.max(0) as u64)
        .limit(limit.max(0))
        .await?;
    let users: Vec<UserDoc> = cursor.try_collect().await?;
    Ok(users.into_iter().map(Into::into).collect())
}

#[derive(serde::Serialize)]
pub struct UserDetailRow {
    pub id: Uuid,
    pub username: String,
    pub email: String,
    pub email_confirmed: bool,
    pub two_factor_enabled: bool,
    pub admin_locked: bool,
    pub admin_notes: String,
    pub created_at: DateTime<Utc>,
    pub last_username_change: Option<DateTime<Utc>>,
}

impl From<UserDoc> for UserDetailRow {
    fn from(u: UserDoc) -> Self {
        Self {
            id: u.id,
            username: u.username,
            email: u.email,
            email_confirmed: u.email_confirmed,
            two_factor_enabled: u.two_factor_enabled,
            admin_locked: u.admin_locked,
            admin_notes: u.admin_notes,
            created_at: u.created_at,
            last_username_change: u.last_username_change,
        }
    }
}

pub async fn get_user_detail(db: &Database, user_id: Uuid) -> AppResult<Option<UserDetailRow>> {
    let user = db::users(db).find_one(doc! { "_id": user_id }).await?;
    Ok(user.map(Into::into))
}

#[derive(serde::Serialize)]
pub struct RoleRow {
    pub name: String,
}

pub async fn get_user_roles(db: &Database, user_id: Uuid) -> AppResult<Vec<RoleRow>> {
    let user = db::users(db).find_one(doc! { "_id": user_id }).await?;
    Ok(user
        .map(|u| u.roles.into_iter().map(|name| RoleRow { name }).collect())
        .unwrap_or_default())
}

const VALID_ROLES: &[&str] = &["SysAdmin", "ServerHubAdmin"];

pub async fn add_role(db: &Database, user_id: Uuid, role_name: &str) -> AppResult<bool> {
    if !VALID_ROLES.contains(&role_name) {
        return Ok(false);
    }
    let result = db::users(db)
        .update_one(
            doc! { "_id": user_id },
            doc! { "$addToSet": { "roles": role_name } },
        )
        .await?;
    Ok(result.modified_count > 0)
}

pub async fn remove_role(db: &Database, user_id: Uuid, role_name: &str) -> AppResult<bool> {
    let result = db::users(db)
        .update_one(
            doc! { "_id": user_id },
            doc! { "$pull": { "roles": role_name } },
        )
        .await?;
    Ok(result.modified_count > 0)
}

#[derive(serde::Serialize)]
pub struct ServerListRow {
    pub id: Uuid,
    pub address: String,
    pub port: i32,
    pub version: Option<String>,
    pub last_heartbeat: DateTime<Utc>,
    pub active: bool,
    pub source: String,
    pub status: Option<serde_json::Value>,
    pub last_status_update: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub consecutive_poll_failures: i32,
}

impl From<ServerDoc> for ServerListRow {
    fn from(s: ServerDoc) -> Self {
        Self {
            id: s.id,
            address: s.address,
            port: s.port,
            version: s.version,
            last_heartbeat: s.last_heartbeat,
            active: s.active,
            source: s.source,
            status: s.status,
            last_status_update: s.last_status_update,
            created_at: s.created_at,
            consecutive_poll_failures: s.consecutive_poll_failures,
        }
    }
}

pub async fn list_servers(db: &Database) -> AppResult<Vec<ServerListRow>> {
    let cursor = db::servers(db)
        .find(doc! {})
        .sort(doc! { "active": -1, "last_heartbeat": -1 })
        .await?;
    let servers: Vec<ServerDoc> = cursor.try_collect().await?;
    Ok(servers.into_iter().map(Into::into).collect())
}
