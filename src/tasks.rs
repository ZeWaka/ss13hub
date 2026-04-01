use std::time::Duration;

use crate::audit;
use crate::auth::session;
use crate::server::{queries as server_queries, topic};
use crate::state::AppState;

/// Spawn all background tasks.
pub fn spawn_all(state: &AppState) {
    tokio::spawn(session_cleanup_loop(state.clone()));
    tokio::spawn(ip_purge_loop(state.clone()));
    tokio::spawn(stale_server_loop(state.clone()));
    tokio::spawn(topic::topic_poll_loop(state.clone()));
}

async fn session_cleanup_loop(state: AppState) {
    let mut interval = tokio::time::interval(Duration::from_secs(
        state.config.background.cleanup_interval_secs,
    ));

    loop {
        interval.tick().await;
        match session::cleanup_expired_sessions(&state.pool).await {
            Ok(count) if count > 0 => {
                tracing::info!(count, "cleaned up expired sessions");
            }
            Err(e) => {
                tracing::error!(error = %e, "session cleanup failed");
            }
            _ => {}
        }
    }
}

async fn ip_purge_loop(state: AppState) {
    let mut interval = tokio::time::interval(Duration::from_secs(
        state.config.background.cleanup_interval_secs,
    ));

    loop {
        interval.tick().await;
        match audit::purge_old_ips(
            &state.pool,
            state.config.background.ip_retention_days as i64,
        )
        .await
        {
            Ok(count) if count > 0 => {
                tracing::info!(count, "purged old IP addresses from audit logs");
            }
            Err(e) => {
                tracing::error!(error = %e, "IP purge failed");
            }
            _ => {}
        }
    }
}

async fn stale_server_loop(state: AppState) {
    let mut interval = tokio::time::interval(Duration::from_secs(60));

    loop {
        interval.tick().await;
        match server_queries::deactivate_stale_servers(
            &state.pool,
            state.config.background.heartbeat_timeout_secs as i64,
        )
        .await
        {
            Ok(count) if count > 0 => {
                tracing::info!(count, "deactivated stale servers");
            }
            Err(e) => {
                tracing::error!(error = %e, "stale server cleanup failed");
            }
            _ => {}
        }
    }
}
