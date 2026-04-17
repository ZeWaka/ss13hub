use chrono::{DateTime, Duration, Utc};
use futures_util::TryStreamExt;
use mongodb::Database;
use mongodb::bson::{doc, oid::ObjectId};
use serde::Serialize;
use std::net::IpAddr;
use uuid::Uuid;

use crate::db::{self, ServerDoc};
use crate::error::AppResult;

#[derive(Debug, Clone, Serialize)]
pub struct ServerRow {
    pub id: Uuid,
    pub address: String,
    pub port: i32,
    pub version: Option<String>,
    pub last_heartbeat: DateTime<Utc>,
    pub active: bool,
    pub source: String,
    pub status: Option<serde_json::Value>,
    pub last_status_update: Option<DateTime<Utc>>,
    pub consecutive_poll_failures: i32,
    pub verified_domain: Option<String>,
    pub domain_verified_at: Option<DateTime<Utc>>,
}

impl From<ServerDoc> for ServerRow {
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
            consecutive_poll_failures: s.consecutive_poll_failures,
            verified_domain: s.verified_domain,
            domain_verified_at: s.domain_verified_at,
        }
    }
}

/// Register a new server or return the existing server_id for the (address, port) pair.
pub async fn register_or_get_server(
    db: &Database,
    address: IpAddr,
    port: i32,
    version: Option<&str>,
) -> AppResult<Uuid> {
    let addr_str = address.to_string();
    let now = mongodb::bson::DateTime::from_chrono(Utc::now());

    let existing = db::servers(db)
        .find_one(doc! { "address": &addr_str, "port": port })
        .await?;

    if let Some(existing) = existing {
        let mut set = doc! {
            "last_heartbeat": now,
            "active": true,
            "consecutive_poll_failures": 0,
        };
        if let Some(v) = version {
            set.insert("version", v);
        }
        let mut unset = doc! {};
        if existing.verified_domain.is_some() {
            unset.insert("verified_domain", "");
            unset.insert("domain_verified_at", "");
        }
        let mut update = doc! { "$set": set };
        if !unset.is_empty() {
            update.insert("$unset", unset);
        }
        db::servers(db)
            .update_one(doc! { "_id": existing.id }, update)
            .await?;
        return Ok(existing.id);
    }

    let new_id = Uuid::new_v4();
    let server = ServerDoc {
        id: new_id,
        address: addr_str.clone(),
        port,
        version: version.map(|v| v.to_string()),
        last_heartbeat: Utc::now(),
        active: true,
        source: "ss13lib".into(),
        status: None,
        last_status_update: None,
        consecutive_poll_failures: 0,
        created_at: Utc::now(),
        verified_domain: None,
        domain_verified_at: None,
    };

    match db::servers(db).insert_one(server).await {
        Ok(_) => Ok(new_id),
        Err(e) if crate::error::is_duplicate_key(&e) => {
            // Raced with another insert — re-fetch.
            let existing = db::servers(db)
                .find_one(doc! { "address": &addr_str, "port": port })
                .await?
                .ok_or(crate::error::AppError::NotFound)?;
            Ok(existing.id)
        }
        Err(e) => Err(e.into()),
    }
}

pub async fn mark_heartbeat(db: &Database, address: IpAddr, port: i32) -> AppResult<bool> {
    let now = mongodb::bson::DateTime::from_chrono(Utc::now());
    let result = db::servers(db)
        .update_one(
            doc! { "address": address.to_string(), "port": port },
            doc! { "$set": {
                "last_heartbeat": now,
                "active": true,
                "consecutive_poll_failures": 0,
            } },
        )
        .await?;
    Ok(result.matched_count > 0)
}

pub async fn mark_poll_success(db: &Database, server_id: Uuid) -> AppResult<()> {
    let now = mongodb::bson::DateTime::from_chrono(Utc::now());
    db::servers(db)
        .update_one(
            doc! { "_id": server_id },
            doc! { "$set": {
                "last_heartbeat": now,
                "active": true,
                "consecutive_poll_failures": 0,
            } },
        )
        .await?;
    Ok(())
}

/// Returns `true` if the server was just deactivated.
pub async fn mark_poll_failure(db: &Database, server_id: Uuid, max_misses: i32) -> AppResult<bool> {
    db::servers(db)
        .update_one(
            doc! { "_id": server_id },
            doc! { "$inc": { "consecutive_poll_failures": 1 } },
        )
        .await?;

    let server = db::servers(db).find_one(doc! { "_id": server_id }).await?;

    let Some(server) = server else {
        return Ok(false);
    };

    if server.consecutive_poll_failures >= max_misses && server.active {
        db::servers(db)
            .update_one(
                doc! { "_id": server_id },
                doc! { "$set": { "active": false } },
            )
            .await?;
        return Ok(true);
    }

    Ok(false)
}

/// Get all active servers.
pub async fn get_active_servers(db: &Database) -> AppResult<Vec<ServerRow>> {
    let cursor = db::servers(db).find(doc! { "active": true }).await?;
    let servers: Vec<ServerDoc> = cursor.try_collect().await?;
    Ok(servers.into_iter().map(Into::into).collect())
}

/// Get all active ss13lib-sourced servers eligible for topic polling.
pub async fn get_pollable_ss13lib_servers(db: &Database) -> AppResult<Vec<ServerRow>> {
    let cursor = db::servers(db)
        .find(doc! { "active": true, "source": "ss13lib" })
        .await?;
    let servers: Vec<ServerDoc> = cursor.try_collect().await?;
    Ok(servers.into_iter().map(Into::into).collect())
}

/// Look up a server by its UUID.
pub async fn get_server_by_id(db: &Database, server_id: Uuid) -> AppResult<Option<ServerRow>> {
    let server = db::servers(db).find_one(doc! { "_id": server_id }).await?;
    Ok(server.map(Into::into))
}

/// Create a short-lived auth ticket scoped to a server.
pub async fn create_auth_ticket(
    db: &Database,
    user_id: Uuid,
    server_id: Uuid,
    ticket: &str,
    lifetime_secs: i64,
    hwid_id: Option<ObjectId>,
) -> AppResult<()> {
    db::auth_tickets(db)
        .insert_one(crate::db::AuthTicketDoc {
            id: None,
            user_id,
            ticket: ticket.to_string(),
            server_id,
            hwid_id,
            expires_at: Utc::now() + Duration::seconds(lifetime_secs),
            consumed: false,
            created_at: Utc::now(),
        })
        .await?;
    Ok(())
}

/// Consume an auth ticket. Returns (user_id, server_id, hwid_id) if valid.
pub async fn consume_auth_ticket(db: &Database, ticket: &str) -> AppResult<Option<ConsumedTicket>> {
    let now = mongodb::bson::DateTime::from_chrono(Utc::now());
    let updated = db::auth_tickets(db)
        .find_one_and_update(
            doc! {
                "ticket": ticket,
                "consumed": false,
                "expires_at": { "$gt": now },
            },
            doc! { "$set": { "consumed": true } },
        )
        .await?;

    Ok(updated.map(|t| ConsumedTicket {
        user_id: t.user_id,
        server_id: t.server_id,
        hwid_id: t.hwid_id,
    }))
}

#[derive(Debug, Clone)]
pub struct ConsumedTicket {
    pub user_id: Uuid,
    pub server_id: Uuid,
    pub hwid_id: Option<ObjectId>,
}
