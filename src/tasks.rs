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

    if state.config.scraper.is_some() {
        tokio::spawn(scraper_sync_loop(state.clone()));
    }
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

/// Periodically fetch servers from the byond-hub-scraper API and upsert them.
async fn scraper_sync_loop(state: AppState) {
    let scraper = state.config.scraper.as_ref().unwrap();
    let base_url = scraper.url.trim_end_matches('/').to_string();
    let mut interval = tokio::time::interval(Duration::from_secs(scraper.poll_interval_secs));
    let http = reqwest::Client::new();

    loop {
        interval.tick().await;

        match fetch_and_sync_scraper(&state, &http, &base_url).await {
            Ok(count) => {
                tracing::debug!(count, "synced servers from scraper");
            }
            Err(e) => {
                tracing::error!(error = %e, "scraper sync failed");
            }
        }
    }
}

#[derive(serde::Deserialize)]
struct ScraperServer {
    address: String,
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    topic_status: Option<serde_json::Value>,
    #[serde(default)]
    players: i32,
    #[serde(default)]
    online: bool,
}

async fn fetch_and_sync_scraper(
    state: &AppState,
    http: &reqwest::Client,
    base_url: &str,
) -> anyhow::Result<usize> {
    let servers: Vec<ScraperServer> = http
        .get(format!("{base_url}/servers"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    let mut synced = 0;

    for server in &servers {
        let Some((ip_str, port_str)) = server.address.rsplit_once(':') else {
            continue;
        };
        let Ok(ip) = ip_str.parse::<std::net::IpAddr>() else {
            continue;
        };
        let Ok(port) = port_str.parse::<i32>() else {
            continue;
        };

        let net = ipnetwork::IpNetwork::from(ip);

        let status_json = build_scraper_status(&server);

        let result = sqlx::query(
            r#"
            INSERT INTO servers (address, port, source, active, status, last_heartbeat, last_status_update)
            VALUES ($1, $2, 'scraper', $3, $4, NOW(), NOW())
            ON CONFLICT (address, port) DO UPDATE
                SET active = EXCLUDED.active,
                    status = EXCLUDED.status,
                    last_heartbeat = NOW(),
                    last_status_update = NOW()
                WHERE servers.source = 'scraper'
            "#,
        )
        .bind(net)
        .bind(port)
        .bind(server.online)
        .bind(&status_json)
        .execute(&state.pool)
        .await?;

        if result.rows_affected() > 0 {
            synced += 1;
        }
    }

    let addresses: Vec<String> = servers.iter().map(|s| s.address.clone()).collect();
    if !addresses.is_empty() {
        sqlx::query(
            r#"
            UPDATE servers SET active = FALSE
            WHERE source = 'scraper'
              AND active = TRUE
              AND NOT (host(address) || ':' || port::text) = ANY($1)
            "#,
        )
        .bind(&addresses)
        .execute(&state.pool)
        .await?;
    }

    Ok(synced)
}

/// Convert a scraper server into a status JSON matching ss13hub's ServerStatus format.
fn build_scraper_status(server: &ScraperServer) -> serde_json::Value {
    let topic = server.topic_status.as_ref();

    let round = if topic.and_then(|t| t.get("round_id")).is_some()
        || topic.and_then(|t| t.get("map_name")).is_some()
    {
        let get_str = |key| topic.and_then(|t| t.get(key)).and_then(|v| v.as_str());
        let get_f64 = |key| topic.and_then(|t| t.get(key)).and_then(|v| v.as_f64());
        serde_json::json!({
            "map_name": get_str("map_name"),
            "gamemode": get_str("mode"),
            "security_level": get_str("security_level"),
            "duration": get_f64("round_duration"),
            "id": topic.and_then(|t| t.get("round_id")).map(|v| v.to_string()),
        })
    } else {
        serde_json::Value::Null
    };

    serde_json::json!({
        "pop": server.players,
        "display_name": server.name,
        "language": "en",
        "round": round,
    })
}
