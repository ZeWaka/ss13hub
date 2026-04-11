use std::net::SocketAddr;
use std::time::Duration;

use mongodb::Database;
use mongodb::bson::doc;
use uuid::Uuid;

use crate::db;
use crate::server::queries;
use crate::server::{ServerStatus, sanitize_status};
use crate::state::AppState;

/// Poll every pollable server once, updating cached + persisted status.
pub async fn run_once(state: &AppState) -> anyhow::Result<()> {
    let query_code = state.config.topic.query_code.clone();
    let max_misses = state.config.topic.max_missed_polls as i32;

    let servers = queries::get_pollable_ss13lib_servers(&state.db).await?;

    let db = state.db.clone();
    let cache = state.server_status_cache.clone();

    let handles: Vec<_> = servers
        .into_iter()
        .map(|server| {
            let db = db.clone();
            let cache = cache.clone();
            let code = query_code.clone();
            let server_id = server.id;
            let Some(addr) = parse_socket_addr(&server.address, server.port) else {
                tracing::warn!(
                    server_id = %server_id,
                    addr = %server.address,
                    "skipping poll: invalid stored address"
                );
                return tokio::spawn(async {});
            };

            tokio::spawn(async move {
                match poll_server(addr, code).await {
                    Ok(mut status) => {
                        if let Some(prev) = cache.read().await.get(&server_id) {
                            status.backfill_from(prev);
                        }
                        save_status(&db, server_id, &status).await;
                        cache.write().await.insert(server_id, status);
                        if let Err(e) = queries::mark_poll_success(&db, server_id).await {
                            tracing::error!(server_id = %server_id, error = %e, "failed to mark poll success");
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            server_id = %server_id,
                            addr = %addr,
                            "topic poll failed: {e}"
                        );
                        clear_status(&db, server_id).await;
                        cache.write().await.remove(&server_id);
                        match queries::mark_poll_failure(&db, server_id, max_misses).await {
                            Ok(true) => {
                                tracing::info!(
                                    server_id = %server_id,
                                    addr = %addr,
                                    misses = max_misses,
                                    "server deactivated after consecutive poll failures"
                                );
                            }
                            Ok(false) => {}
                            Err(e) => {
                                tracing::error!(server_id = %server_id, error = %e, "failed to mark poll failure");
                            }
                        }
                    }
                }
            })
        })
        .collect();

    for handle in handles {
        let _ = handle.await;
    }

    Ok(())
}

pub async fn run_loop(state: AppState) {
    let mut interval =
        tokio::time::interval(Duration::from_secs(state.config.topic.poll_interval_secs));

    loop {
        interval.tick().await;
        if let Err(e) = run_once(&state).await {
            tracing::error!(error = %e, "failed to fetch servers for topic poll");
        }
    }
}

async fn poll_server(addr: SocketAddr, query_code: String) -> anyhow::Result<ServerStatus> {
    let result = tokio::task::spawn_blocking(move || {
        let query = format!("{query_code}=1");
        http2byond::send_byond(&addr, &query)
    })
    .await??;

    match result {
        http2byond::ByondTopicValue::String(mut s) => {
            if s.ends_with('\0') {
                s.pop();
            }
            let mut status: ServerStatus = serde_json::from_str(&s)?;
            sanitize_status(&mut status);
            Ok(status)
        }
        http2byond::ByondTopicValue::Number(n) => Err(anyhow::anyhow!(
            "unexpected number response from server: {n}"
        )),
        http2byond::ByondTopicValue::None => Err(anyhow::anyhow!("no response from server")),
    }
}

async fn save_status(db: &Database, server_id: Uuid, status: &ServerStatus) {
    let json = serde_json::to_value(status).unwrap_or_default();
    let bson_status = match mongodb::bson::to_bson(&json) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(server_id = %server_id, error = %e, "failed to serialize status");
            return;
        }
    };
    let now = mongodb::bson::DateTime::from_chrono(chrono::Utc::now());
    if let Err(e) = db::servers(db)
        .update_one(
            doc! { "_id": server_id },
            doc! { "$set": { "status": bson_status, "last_status_update": now } },
        )
        .await
    {
        tracing::error!(server_id = %server_id, error = %e, "failed to save server status");
    }
}

async fn clear_status(db: &Database, server_id: Uuid) {
    if let Err(e) = db::servers(db)
        .update_one(
            doc! { "_id": server_id },
            doc! { "$set": { "status": null, "last_status_update": null } },
        )
        .await
    {
        tracing::error!(server_id = %server_id, error = %e, "failed to clear server status");
    }
}

fn parse_socket_addr(addr: &str, port: i32) -> Option<SocketAddr> {
    let ip: std::net::IpAddr = addr.parse().ok()?;
    Some(SocketAddr::new(ip, port as u16))
}
