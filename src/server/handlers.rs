use axum::Json;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::HeaderMap;
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use uuid::Uuid;

use crate::auth::extractors::SessionUser;
use crate::error::{AppError, AppResult};
use crate::state::AppState;

/// Parse a request body as JSON if Content-Type is application/json,
/// otherwise fall back to form-urlencoded (for BYOND world.Export compatibility).
fn parse_json_or_form<T: DeserializeOwned>(headers: &HeaderMap, body: &Bytes) -> AppResult<T> {
    let is_json = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.to_lowercase().contains("application/json"))
        .unwrap_or(false);

    if is_json {
        serde_json::from_slice(body).map_err(|e| AppError::BadRequest(format!("invalid JSON: {e}")))
    } else {
        serde_urlencoded::from_bytes(body)
            .map_err(|e| AppError::BadRequest(format!("invalid form data: {e}")))
    }
}

use super::queries;

/// Extract the real client IP, preferring X-Forwarded-For / X-Real-IP over ConnectInfo.
fn real_ip(headers: &HeaderMap, connect_addr: SocketAddr) -> std::net::IpAddr {
    // X-Forwarded-For can contain multiple IPs; the first is the original client
    if let Some(forwarded) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = forwarded.split(',').next() {
            if let Ok(ip) = first.trim().parse::<std::net::IpAddr>() {
                return ip;
            }
        }
    }
    if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        if let Ok(ip) = real_ip.trim().parse::<std::net::IpAddr>() {
            return ip;
        }
    }
    connect_addr.ip()
}

#[derive(Deserialize)]
pub struct HandshakeQuery {
    pub port: i32,
    pub version: Option<String>,
}

#[derive(Serialize)]
pub struct HandshakeResponse {
    pub server_id: String,
}

pub async fn handshake(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(query): Query<HandshakeQuery>,
) -> AppResult<Json<HandshakeResponse>> {
    let client_ip = real_ip(&headers, addr);
    tracing::info!(
        ip = %client_ip,
        port = query.port,
        version = ?query.version,
        "server handshake"
    );
    let server_id = queries::register_or_get_server(
        &state.pool,
        client_ip,
        query.port,
        query.version.as_deref(),
    )
    .await?;

    tracing::info!(
        ip = %client_ip,
        port = query.port,
        server_id = %server_id,
        "server registered"
    );

    Ok(Json(HandshakeResponse {
        server_id: server_id.to_string(),
    }))
}

#[derive(Deserialize)]
pub struct HeartbeatQuery {
    pub port: i32,
}

pub async fn heartbeat(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Query(query): Query<HeartbeatQuery>,
) -> AppResult<()> {
    let client_ip = real_ip(&headers, addr);
    tracing::debug!(ip = %client_ip, port = query.port, "heartbeat");
    queries::mark_heartbeat(&state.pool, client_ip, query.port).await?;
    Ok(())
}

#[derive(Deserialize)]
pub struct AuthenticateRequest {
    pub auth_ticket: String,
    pub server_id: String,
}

#[derive(Serialize)]
pub struct AuthenticateResponse {
    /// The BYOND ckey (provider_user_id from BAB), or null if no BYOND account linked.
    pub ckey: Option<String>,
    /// The BYOND display key (provider_username from BAB), or null if no BYOND account linked.
    pub key: Option<String>,
    /// The SS13Hub username.
    pub username: String,
    /// Account creation timestamp.
    pub created_at: chrono::DateTime<chrono::Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hwid: Option<String>,
}

pub async fn authenticate(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> AppResult<Json<AuthenticateResponse>> {
    let req: AuthenticateRequest = parse_json_or_form(&headers, &body)?;
    tracing::info!(server_id = %req.server_id, "authenticate request");

    let claimed_server_id: Uuid = req
        .server_id
        .parse()
        .map_err(|_| AppError::BadRequest("invalid server_id".into()))?;

    let ticket = queries::consume_auth_ticket(&state.pool, &req.auth_ticket)
        .await?
        .ok_or_else(|| {
            tracing::warn!(server_id = %req.server_id, "authenticate failed: invalid or expired ticket");
            AppError::Forbidden
        })?;

    if ticket.server_id != claimed_server_id {
        tracing::warn!(
            claimed = %claimed_server_id,
            actual = %ticket.server_id,
            "authenticate failed: server_id mismatch"
        );
        return Err(AppError::Forbidden);
    }

    let user_row = sqlx::query_as::<_, UserAuthRow>(
        "SELECT username, created_at FROM users WHERE id = $1",
    )
    .bind(ticket.user_id)
    .fetch_one(&state.pool)
    .await?;

    let username = user_row.username;
    let created_at = user_row.created_at;

    let bab_account = sqlx::query_as::<_, BabAccountRow>(
        "SELECT provider_user_id, provider_username FROM external_accounts WHERE user_id = $1 AND provider = 'bab'",
    )
    .bind(ticket.user_id)
    .fetch_optional(&state.pool)
    .await?;

    let ckey = bab_account.as_ref().map(|a| a.provider_user_id.clone());
    let key = bab_account.and_then(|a| a.provider_username);

    // Look up the anonymized HWID value to send to the game server
    let hwid = if let Some(hwid_id) = ticket.hwid_id {
        sqlx::query_scalar::<_, Vec<u8>>("SELECT value FROM hwids WHERE id = $1")
            .bind(hwid_id)
            .fetch_optional(&state.pool)
            .await?
            .map(|bytes| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes))
    } else {
        None
    };

    tracing::info!(
        server_id = %claimed_server_id,
        user = %username,
        ckey = ?ckey,
        "authenticate success"
    );

    Ok(Json(AuthenticateResponse {
        ckey,
        key,
        username,
        created_at,
        hwid,
    }))
}

#[derive(Deserialize)]
pub struct JoinRequest {
    pub server_ip: String,
    pub server_port: i32,
    #[serde(default)]
    pub hwid: Option<String>,
}

#[derive(Serialize)]
pub struct JoinResponse {
    pub auth_ticket: String,
}

pub async fn join(
    State(state): State<AppState>,
    user: SessionUser,
    Json(req): Json<JoinRequest>,
) -> AppResult<Json<JoinResponse>> {
    tracing::info!(
        user = %user.username,
        server = %req.server_ip,
        port = req.server_port,
        "join request"
    );

    let server_ip: std::net::IpAddr = req
        .server_ip
        .parse()
        .map_err(|_| AppError::BadRequest("invalid server_ip".into()))?;

    let net = ipnetwork::IpNetwork::from(server_ip);
    let server_id = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM servers WHERE address = $1 AND port = $2 AND active = TRUE",
    )
    .bind(net)
    .bind(req.server_port)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| {
        tracing::warn!(
            user = %user.username,
            server = %req.server_ip,
            port = req.server_port,
            "join failed: server not found"
        );
        AppError::NotFound
    })?;

    let hwid_id = if let Some(ref hwid_b64) = req.hwid {
        let hwid_bytes =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, hwid_b64)
                .map_err(|_| AppError::BadRequest("invalid hwid encoding".into()))?;

        Some(super::hwid::get_or_add_hwid(&state.pool, user.user_id, &hwid_bytes).await?)
    } else {
        None
    };

    let mut ticket_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut ticket_bytes);
    let ticket = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        ticket_bytes,
    );

    queries::create_auth_ticket(
        &state.pool,
        user.user_id,
        server_id,
        &ticket,
        state.config.auth.ticket_lifetime_secs as i64,
        hwid_id,
    )
    .await?;

    Ok(Json(JoinResponse {
        auth_ticket: ticket,
    }))
}

pub async fn list_servers(
    State(state): State<AppState>,
) -> AppResult<Json<Vec<serde_json::Value>>> {
    let servers = queries::get_active_servers(&state.pool).await?;

    let listing: Vec<serde_json::Value> = servers
        .into_iter()
        .map(|server| {
            let status: Option<super::ServerStatus> = server
                .status
                .as_ref()
                .and_then(|v| serde_json::from_value(v.clone()).ok());

            let (name, players, topic_status) = if let Some(ref s) = status {
                let round = s.round.as_ref();
                let topic = serde_json::json!({
                    "round_id": round.and_then(|r| r.id.as_deref()).and_then(|id| id.parse::<i64>().ok()),
                    "mode": round.and_then(|r| r.gamemode.as_deref()),
                    "map_name": round.and_then(|r| r.map_name.as_deref()),
                    "round_duration": round.and_then(|r| r.duration),
                    "players": s.pop,
                    "popcap": s.pop_cap,
                    "security_level": round.and_then(|r| r.security_level.as_deref()),
                    "version": s.client_version,
                    "tags": s.server_tags.as_deref().map(super::filter_tags),
                });
                (s.display_name.clone(), s.pop, Some(topic))
            } else {
                (format!("{}:{}", server.address.ip(), server.port), 0, None)
            };

            let auth_methods: Vec<&str> = match server.source.as_str() {
                "ss13lib" => vec!["hub", "byond"],
                _ => vec!["byond"],
            };

            serde_json::json!({
                "name": name,
                "address": format!("{}:{}", server.address.ip(), server.port),
                "online": true,
                "status": "",
                "players": players,
                "topic_status": topic_status,
                "auth_methods": auth_methods,
            })
        })
        .collect();

    Ok(Json(listing))
}

#[derive(sqlx::FromRow)]
struct UserAuthRow {
    username: String,
    created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(sqlx::FromRow)]
struct BabAccountRow {
    provider_user_id: String,
    provider_username: Option<String>,
}
