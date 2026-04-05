use chrono::{DateTime, Utc};
use sqlx::PgPool;
use std::net::IpAddr;
use uuid::Uuid;

use crate::error::AppResult;

#[derive(sqlx::FromRow)]
pub struct ServerRow {
    pub id: Uuid,
    pub address: ipnetwork::IpNetwork,
    pub port: i32,
    pub version: Option<String>,
    pub last_heartbeat: DateTime<Utc>,
    pub active: bool,
    pub source: String,
    pub status: Option<serde_json::Value>,
    pub last_status_update: Option<DateTime<Utc>>,
    pub consecutive_poll_failures: i32,
}

/// Register a new server or return the existing server_id for the (address, port) pair.
pub async fn register_or_get_server(
    pool: &PgPool,
    address: IpAddr,
    port: i32,
    version: Option<&str>,
) -> AppResult<Uuid> {
    let net = ipnetwork::IpNetwork::from(address);
    let row = sqlx::query_scalar::<_, Uuid>(
        r#"
        INSERT INTO servers (address, port, version)
        VALUES ($1, $2, $3)
        ON CONFLICT (address, port) DO UPDATE
            SET version = COALESCE(EXCLUDED.version, servers.version),
                last_heartbeat = NOW(),
                active = TRUE,
                consecutive_poll_failures = 0
        RETURNING id
        "#,
    )
    .bind(net)
    .bind(port)
    .bind(version)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

/// Heartbeat from a game server: re-activate it and reset the failure
/// counter so the topic poll loop picks it up again. Used when a server
/// has been temporarily delisted due to heavy load.
pub async fn mark_heartbeat(pool: &PgPool, address: IpAddr, port: i32) -> AppResult<bool> {
    let net = ipnetwork::IpNetwork::from(address);
    let result = sqlx::query(
        "UPDATE servers SET last_heartbeat = NOW(), active = TRUE, consecutive_poll_failures = 0 WHERE address = $1 AND port = $2",
    )
    .bind(net)
    .bind(port)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Record a successful topic poll: reset the failure counter and refresh
/// the liveness timestamp.
pub async fn mark_poll_success(pool: &PgPool, server_id: Uuid) -> AppResult<()> {
    sqlx::query(
        "UPDATE servers SET last_heartbeat = NOW(), active = TRUE, consecutive_poll_failures = 0 WHERE id = $1",
    )
    .bind(server_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Record a failed topic poll. Increments the consecutive failure counter;
/// if the counter reaches `max_misses`, the server is marked inactive.
/// Returns `true` if the server was just deactivated by this call.
pub async fn mark_poll_failure(
    pool: &PgPool,
    server_id: Uuid,
    max_misses: i32,
) -> AppResult<bool> {
    let newly_inactive = sqlx::query_scalar::<_, bool>(
        r#"
        UPDATE servers
        SET consecutive_poll_failures = consecutive_poll_failures + 1,
            active = CASE
                WHEN consecutive_poll_failures + 1 >= $2 THEN FALSE
                ELSE active
            END
        WHERE id = $1
        RETURNING (consecutive_poll_failures >= $2 AND NOT active)
        "#,
    )
    .bind(server_id)
    .bind(max_misses)
    .fetch_optional(pool)
    .await?
    .unwrap_or(false);
    Ok(newly_inactive)
}

/// Get all active servers.
pub async fn get_active_servers(pool: &PgPool) -> AppResult<Vec<ServerRow>> {
    let servers = sqlx::query_as::<_, ServerRow>(
        "SELECT id, address, port, version, last_heartbeat, active, source, status, last_status_update, consecutive_poll_failures FROM servers WHERE active = TRUE",
    )
    .fetch_all(pool)
    .await?;
    Ok(servers)
}

/// Get all active ss13lib-sourced servers eligible for topic polling.
/// Servers marked inactive (via missed poll threshold) are excluded until
/// they come back via a fresh handshake.
pub async fn get_pollable_ss13lib_servers(pool: &PgPool) -> AppResult<Vec<ServerRow>> {
    let servers = sqlx::query_as::<_, ServerRow>(
        "SELECT id, address, port, version, last_heartbeat, active, source, status, last_status_update, consecutive_poll_failures FROM servers WHERE active = TRUE AND source = 'ss13lib'",
    )
    .fetch_all(pool)
    .await?;
    Ok(servers)
}

/// Look up a server by its UUID.
pub async fn get_server_by_id(pool: &PgPool, server_id: Uuid) -> AppResult<Option<ServerRow>> {
    let server = sqlx::query_as::<_, ServerRow>(
        "SELECT id, address, port, version, last_heartbeat, active, source, status, last_status_update, consecutive_poll_failures FROM servers WHERE id = $1",
    )
    .bind(server_id)
    .fetch_optional(pool)
    .await?;
    Ok(server)
}

/// Create a short-lived auth ticket scoped to a server.
pub async fn create_auth_ticket(
    pool: &PgPool,
    user_id: Uuid,
    server_id: Uuid,
    ticket: &str,
    lifetime_secs: i64,
    hwid_id: Option<i64>,
) -> AppResult<()> {
    sqlx::query(
        r#"
        INSERT INTO auth_tickets (user_id, server_id, ticket, expires_at, hwid_id)
        VALUES ($1, $2, $3, NOW() + make_interval(secs => $4), $5)
        "#,
    )
    .bind(user_id)
    .bind(server_id)
    .bind(ticket)
    .bind(lifetime_secs as f64)
    .bind(hwid_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Consume an auth ticket. Returns (user_id, server_id, hwid_id) if valid.
pub async fn consume_auth_ticket(pool: &PgPool, ticket: &str) -> AppResult<Option<ConsumedTicket>> {
    let row = sqlx::query_as::<_, ConsumedTicket>(
        r#"
        UPDATE auth_tickets
        SET consumed = TRUE
        WHERE ticket = $1 AND consumed = FALSE AND expires_at > NOW()
        RETURNING user_id, server_id, hwid_id
        "#,
    )
    .bind(ticket)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

#[derive(sqlx::FromRow)]
pub struct ConsumedTicket {
    pub user_id: Uuid,
    pub server_id: Uuid,
    pub hwid_id: Option<i64>,
}
