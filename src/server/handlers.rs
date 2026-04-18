use axum::Json;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::HeaderMap;
use mongodb::bson::doc;
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use uuid::Uuid;

use crate::auth::extractors::SessionUser;
use crate::db;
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
/// Azure App Service / Front Door prefix entries with `:port`, so we accept both
/// bare `IpAddr` and `SocketAddr` forms.
fn real_ip(headers: &HeaderMap, connect_addr: SocketAddr) -> std::net::IpAddr {
    if let Some(forwarded) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(ip) = forwarded
            .split(',')
            .next()
            .and_then(|s| parse_ip_entry(s.trim()))
    {
        return ip;
    }
    if let Some(real_ip_hdr) = headers.get("x-real-ip").and_then(|v| v.to_str().ok())
        && let Some(ip) = parse_ip_entry(real_ip_hdr.trim())
    {
        return ip;
    }
    connect_addr.ip()
}

/// Parse a single proxy-header entry. Accepts `IpAddr` (`1.2.3.4`, `::1`),
/// `SocketAddr` (`1.2.3.4:5678`, `[::1]:5678`), and bracketed IPv6.
fn parse_ip_entry(s: &str) -> Option<std::net::IpAddr> {
    if let Ok(ip) = s.parse::<std::net::IpAddr>() {
        return Some(ip);
    }
    if let Ok(sa) = s.parse::<std::net::SocketAddr>() {
        return Some(sa.ip());
    }

    if let Some((host, _port)) = s.rsplit_once(':')
        && let Ok(ip) = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
    {
        return Some(ip);
    }
    None
}

#[derive(Deserialize)]
pub struct HandshakeQuery {
    pub port: i32,
    pub version: Option<String>,
}

#[derive(Serialize)]
pub struct HandshakeResponse {
    pub server_id: String,
    pub nonce: String,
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
    let server_id =
        queries::register_or_get_server(&state.db, client_ip, query.port, query.version.as_deref())
            .await?;

    tracing::info!(
        ip = %client_ip,
        port = query.port,
        server_id = %server_id,
        "server registered"
    );

    let nonce = super::attestation::create_nonce(&state.db, server_id).await?;

    Ok(Json(HandshakeResponse {
        server_id: server_id.to_string(),
        nonce,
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
    queries::mark_heartbeat(&state.db, client_ip, query.port).await?;
    Ok(())
}

#[derive(Deserialize)]
pub struct AuthenticateRequest {
    pub auth_ticket: String,
    pub server_id: String,
}

#[derive(Serialize)]
pub struct AuthenticateResponse {
    pub ckey: Option<String>,
    pub key: Option<String>,
    pub username: String,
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

    let ticket = queries::consume_auth_ticket(&state.db, &req.auth_ticket)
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

    let user = db::users(&state.db)
        .find_one(doc! { "_id": ticket.user_id })
        .await?
        .ok_or(AppError::NotFound)?;
    let username = user.username;
    let created_at = user.created_at;

    let bab_account = db::external_accounts(&state.db)
        .find_one(doc! { "user_id": ticket.user_id, "provider": "bab" })
        .await?;

    let ckey = bab_account.as_ref().map(|a| a.provider_user_id.clone());
    let key = bab_account.and_then(|a| a.provider_username);

    // Look up the anonymized HWID value to send to the game server
    let hwid = if let Some(hwid_id) = ticket.hwid_id {
        db::hwids(&state.db)
            .find_one(doc! { "_id": hwid_id })
            .await?
            .map(|h| {
                base64::Engine::encode(&base64::engine::general_purpose::STANDARD, h.value.bytes)
            })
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
    pub server_id: Uuid,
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
        server_id = %req.server_id,
        "join request"
    );

    let server = db::servers(&state.db)
        .find_one(doc! { "_id": req.server_id, "active": true })
        .await?
        .ok_or_else(|| {
            tracing::warn!(
                user = %user.username,
                server_id = %req.server_id,
                "join failed: server not found"
            );
            AppError::NotFound
        })?;

    let hwid_id = if let Some(ref hwid_b64) = req.hwid {
        let hwid_bytes =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, hwid_b64)
                .map_err(|_| AppError::BadRequest("invalid hwid encoding".into()))?;

        Some(super::hwid::get_or_add_hwid(&state.db, user.user_id, &hwid_bytes).await?)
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
        &state.db,
        user.user_id,
        server.id,
        &ticket,
        state.config.auth.ticket_lifetime_secs as i64,
        hwid_id,
    )
    .await?;

    Ok(Json(JoinResponse {
        auth_ticket: ticket,
    }))
}

#[derive(Serialize)]
pub struct ServerListEntry {
    id: Uuid,
    address: String,
    auth_methods: Vec<&'static str>,
    status: super::ServerStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified_domain: Option<String>,
}

pub async fn list_servers(State(state): State<AppState>) -> AppResult<Json<Vec<ServerListEntry>>> {
    let servers = queries::get_active_servers(&state.db).await?;

    let listing: Vec<ServerListEntry> = servers
        .into_iter()
        .filter_map(|server| {
            let status: super::ServerStatus = server
                .status
                .as_ref()
                .and_then(|v| serde_json::from_value(v.clone()).ok())?;

            let auth_methods: Vec<&str> = match server.source.as_str() {
                "ss13lib" => vec!["hub", "byond"],
                _ => vec!["byond"],
            };

            let address = status
                .connection_address
                .clone()
                .unwrap_or_else(|| format!("{}:{}", server.address, server.port));

            Some(ServerListEntry {
                id: server.id,
                address,
                auth_methods,
                status,
                verified_domain: server.verified_domain,
            })
        })
        .collect();

    Ok(Json(listing))
}

#[derive(Deserialize)]
pub struct AttestVerifyRequest {
    pub server_id: String,
    pub domain: String,
    #[serde(deserialize_with = "deserialize_i64_or_string")]
    pub timestamp: i64,
    pub signature: String,
}

fn deserialize_i64_or_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    let value = serde_json::Value::deserialize(d)?;
    match value {
        serde_json::Value::Number(n) => n
            .as_i64()
            .ok_or_else(|| serde::de::Error::custom("timestamp out of range")),
        serde_json::Value::String(s) => s
            .parse::<i64>()
            .map_err(|_| serde::de::Error::custom("invalid timestamp string")),
        _ => Err(serde::de::Error::custom("timestamp must be a number or string")),
    }
}

#[derive(Serialize)]
pub struct AttestVerifyResponse {
    pub verified_domain: String,
}

pub async fn attest_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> AppResult<Json<AttestVerifyResponse>> {
    let req: AttestVerifyRequest = parse_json_or_form(&headers, &body)?;
    let client_ip = real_ip(&headers, addr);

    let claimed_server_id: Uuid = req
        .server_id
        .parse()
        .map_err(|_| AppError::BadRequest("invalid server_id".into()))?;

    super::attestation::validate_domain(&req.domain)?;

    let now = chrono::Utc::now().timestamp();
    let drift = (now - req.timestamp).abs();
    if drift > 300 {
        return Err(AppError::BadRequest(
            "timestamp too far from server time".into(),
        ));
    }

    let nonce_doc = crate::db::attestation_nonces(&state.db)
        .find_one_and_delete(mongodb::bson::doc! {
            "server_id": claimed_server_id,
            "expires_at": { "$gt": mongodb::bson::DateTime::from_chrono(chrono::Utc::now()) },
        })
        .await?
        .ok_or_else(|| AppError::BadRequest("no valid nonce for this server".into()))?;

    let server = crate::db::servers(&state.db)
        .find_one(mongodb::bson::doc! { "_id": claimed_server_id, "active": true })
        .await?
        .ok_or(AppError::NotFound)?;

    let server_ip: std::net::IpAddr = server
        .address
        .parse()
        .map_err(|_| AppError::Internal(anyhow::anyhow!("invalid stored server address")))?;
    if client_ip != server_ip {
        tracing::warn!(
            claimed = %claimed_server_id,
            client_ip = %client_ip,
            server_ip = %server_ip,
            "attest failed: IP mismatch"
        );
        return Err(AppError::Forbidden);
    }

    let signature_bytes =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &req.signature)
            .map_err(|_| AppError::BadRequest("invalid signature encoding".into()))?;

    let resolver = state
        .dns_resolver
        .as_ref()
        .ok_or_else(|| AppError::Internal(anyhow::anyhow!("DNS resolver not configured")))?;
    let pubkey = super::attestation::resolve_pubkey(resolver.as_ref(), &req.domain).await?;

    if !super::attestation::verify_signature(
        &pubkey,
        claimed_server_id,
        &nonce_doc.nonce,
        req.timestamp,
        &signature_bytes,
    ) {
        return Err(AppError::BadRequest("signature verification failed".into()));
    }

    let now_bson = mongodb::bson::DateTime::from_chrono(chrono::Utc::now());
    crate::db::servers(&state.db)
        .update_one(
            mongodb::bson::doc! { "_id": claimed_server_id },
            mongodb::bson::doc! { "$set": {
                "verified_domain": &req.domain,
                "domain_verified_at": now_bson,
            } },
        )
        .await?;

    tracing::info!(
        server_id = %claimed_server_id,
        domain = %req.domain,
        "domain attestation succeeded"
    );

    Ok(Json(AttestVerifyResponse {
        verified_domain: req.domain,
    }))
}
