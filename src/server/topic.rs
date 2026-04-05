use std::net::SocketAddr;
use std::time::Duration;

use sqlx::PgPool;
use uuid::Uuid;

use super::{ServerStatus, queries};
use crate::state::AppState;

/// Send a BYOND Topic query to a game server and parse the response.
pub async fn poll_server(addr: SocketAddr, query_code: String) -> anyhow::Result<ServerStatus> {
    // http2byond::send_byond is blocking, so run in a blocking thread
    let result = tokio::task::spawn_blocking(move || {
        let query = format!("{query_code}=1");
        http2byond::send_byond(&addr, &query)
    })
    .await??;

    match result {
        http2byond::ByondTopicValue::String(mut s) => {
            // Remove trailing null byte if present
            if s.ends_with('\0') {
                s.pop();
            }
            let mut status: ServerStatus = serde_json::from_str(&s)?;
            super::sanitize_status(&mut status);
            Ok(status)
        }
        http2byond::ByondTopicValue::Number(n) => Err(anyhow::anyhow!(
            "unexpected number response from server: {n}"
        )),
        http2byond::ByondTopicValue::None => Err(anyhow::anyhow!("no response from server")),
    }
}

/// Persist a topic poll result to the database.
async fn save_status(pool: &PgPool, server_id: Uuid, status: &ServerStatus) {
    let json = serde_json::to_value(status).unwrap_or_default();
    if let Err(e) =
        sqlx::query("UPDATE servers SET status = $1, last_status_update = NOW() WHERE id = $2")
            .bind(&json)
            .bind(server_id)
            .execute(pool)
            .await
    {
        tracing::error!(server_id = %server_id, error = %e, "failed to save server status");
    }
}

/// Clear status when a poll fails.
async fn clear_status(pool: &PgPool, server_id: Uuid) {
    if let Err(e) =
        sqlx::query("UPDATE servers SET status = NULL, last_status_update = NULL WHERE id = $1")
            .bind(server_id)
            .execute(pool)
            .await
    {
        tracing::error!(server_id = %server_id, error = %e, "failed to clear server status");
    }
}

/// Background task: polls all active ss13lib-sourced servers on an interval,
/// tracking consecutive failures to determine liveness. A server that misses
/// `max_missed_polls` polls in a row is marked inactive until it re-handshakes.
pub async fn topic_poll_loop(state: AppState) {
    let interval_secs = state.config.topic.poll_interval_secs;
    let query_code = state.config.topic.query_code.clone();
    let max_misses = state.config.topic.max_missed_polls as i32;
    let mut interval = tokio::time::interval(Duration::from_secs(interval_secs));

    loop {
        interval.tick().await;

        let servers = match queries::get_pollable_ss13lib_servers(&state.pool).await {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(error = %e, "failed to fetch servers for topic poll");
                continue;
            }
        };

        let pool = state.pool.clone();
        let cache = state.server_status_cache.clone();
        let code = query_code.clone();

        let handles: Vec<_> = servers
            .into_iter()
            .map(|server| {
                let pool = pool.clone();
                let cache = cache.clone();
                let code = code.clone();
                let addr = SocketAddr::new(server.address.ip(), server.port as u16);
                let server_id = server.id;

                tokio::spawn(async move {
                    match poll_server(addr, code).await {
                        Ok(mut status) => {
                            if let Some(prev) = cache.read().await.get(&server_id) {
                                status.backfill_from(prev);
                            }
                            save_status(&pool, server_id, &status).await;
                            cache.write().await.insert(server_id, status);
                            if let Err(e) = queries::mark_poll_success(&pool, server_id).await {
                                tracing::error!(server_id = %server_id, error = %e, "failed to mark poll success");
                            }
                        }
                        Err(e) => {
                            tracing::warn!(
                                server_id = %server_id,
                                addr = %addr,
                                "topic poll failed: {e}"
                            );
                            clear_status(&pool, server_id).await;
                            cache.write().await.remove(&server_id);
                            match queries::mark_poll_failure(&pool, server_id, max_misses).await {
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
    }
}
