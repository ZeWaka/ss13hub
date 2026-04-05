use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppResult;

#[derive(sqlx::FromRow, serde::Serialize)]
pub struct UserListRow {
    pub id: Uuid,
    pub username: String,
    pub email: String,
    pub email_confirmed: bool,
    pub admin_locked: bool,
    pub created_at: DateTime<Utc>,
}

pub async fn list_users(
    pool: &PgPool,
    search: Option<&str>,
    limit: i64,
    offset: i64,
) -> AppResult<Vec<UserListRow>> {
    let users = if let Some(q) = search {
        let pattern = format!("%{q}%");
        sqlx::query_as::<_, UserListRow>(
            r#"
            SELECT id, username, email, email_confirmed, admin_locked, created_at
            FROM users
            WHERE username ILIKE $1 OR email ILIKE $1
            ORDER BY created_at DESC
            LIMIT $2 OFFSET $3
            "#,
        )
        .bind(&pattern)
        .bind(limit)
        .bind(offset)
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query_as::<_, UserListRow>(
            r#"
            SELECT id, username, email, email_confirmed, admin_locked, created_at
            FROM users
            ORDER BY created_at DESC
            LIMIT $1 OFFSET $2
            "#,
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(pool)
        .await?
    };
    Ok(users)
}

#[derive(sqlx::FromRow, serde::Serialize)]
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

pub async fn get_user_detail(pool: &PgPool, user_id: Uuid) -> AppResult<Option<UserDetailRow>> {
    let user = sqlx::query_as::<_, UserDetailRow>(
        r#"
        SELECT id, username, email, email_confirmed, two_factor_enabled,
               admin_locked, admin_notes, created_at, last_username_change
        FROM users WHERE id = $1
        "#,
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(user)
}

#[derive(sqlx::FromRow, serde::Serialize)]
pub struct RoleRow {
    pub name: String,
}

pub async fn get_user_roles(pool: &PgPool, user_id: Uuid) -> AppResult<Vec<RoleRow>> {
    let roles = sqlx::query_as::<_, RoleRow>(
        r#"
        SELECT r.name
        FROM user_roles ur
        JOIN roles r ON r.id = ur.role_id
        WHERE ur.user_id = $1
        "#,
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    Ok(roles)
}

pub async fn add_role(pool: &PgPool, user_id: Uuid, role_name: &str) -> AppResult<bool> {
    let result = sqlx::query(
        r#"
        INSERT INTO user_roles (user_id, role_id)
        SELECT $1, id FROM roles WHERE name = $2
        ON CONFLICT DO NOTHING
        "#,
    )
    .bind(user_id)
    .bind(role_name)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

pub async fn remove_role(pool: &PgPool, user_id: Uuid, role_name: &str) -> AppResult<bool> {
    let result = sqlx::query(
        r#"
        DELETE FROM user_roles
        WHERE user_id = $1 AND role_id = (SELECT id FROM roles WHERE name = $2)
        "#,
    )
    .bind(user_id)
    .bind(role_name)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

#[derive(sqlx::FromRow, serde::Serialize)]
pub struct ServerListRow {
    pub id: Uuid,
    pub address: ipnetwork::IpNetwork,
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

pub async fn list_servers(pool: &PgPool) -> AppResult<Vec<ServerListRow>> {
    let servers = sqlx::query_as::<_, ServerListRow>(
        "SELECT id, address, port, version, last_heartbeat, active, source, status, last_status_update, created_at, consecutive_poll_failures FROM servers ORDER BY active DESC, last_heartbeat DESC",
    )
    .fetch_all(pool)
    .await?;
    Ok(servers)
}
