use std::time::Duration;

use chrono::Utc;
use futures_util::TryStreamExt;
use mongodb::bson::doc;

use crate::db::{self, ServerDoc};
use crate::state::AppState;

pub async fn run_once(state: &AppState) -> anyhow::Result<usize> {
    let Some(scraper) = state.config.scraper.as_ref() else {
        return Ok(0);
    };
    let base_url = scraper.url.trim_end_matches('/').to_string();
    let http = reqwest::Client::new();
    let synced = fetch_and_sync(state, &http, &base_url).await?;
    tracing::debug!(count = synced, "synced servers from scraper");
    Ok(synced)
}

pub async fn run_loop(state: AppState) {
    let Some(scraper) = state.config.scraper.as_ref() else {
        return;
    };
    let mut interval = tokio::time::interval(Duration::from_secs(scraper.poll_interval_secs));

    loop {
        interval.tick().await;
        if let Err(e) = run_once(&state).await {
            tracing::error!(error = %e, "scraper sync failed");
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

async fn fetch_and_sync(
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
        let Ok(_ip) = ip_str.parse::<std::net::IpAddr>() else {
            continue;
        };
        let Ok(port) = port_str.parse::<i32>() else {
            continue;
        };

        let status_json = build_scraper_status(server);
        let status_bson = mongodb::bson::to_bson(&status_json)?;
        let now = mongodb::bson::DateTime::from_chrono(Utc::now());

        let existing = db::servers(&state.db)
            .find_one(doc! { "address": ip_str, "port": port })
            .await?;

        let updated = match existing {
            Some(existing) if existing.source == "scraper" => {
                db::servers(&state.db)
                    .update_one(
                        doc! { "_id": existing.id },
                        doc! { "$set": {
                            "active": server.online,
                            "status": status_bson,
                            "last_heartbeat": now,
                            "last_status_update": now,
                        } },
                    )
                    .await?;
                true
            }
            Some(_) => false,
            None => {
                let new = ServerDoc {
                    id: uuid::Uuid::new_v4(),
                    address: ip_str.to_string(),
                    port,
                    version: None,
                    last_heartbeat: Utc::now(),
                    active: server.online,
                    source: "scraper".into(),
                    status: Some(status_json),
                    last_status_update: Some(Utc::now()),
                    consecutive_poll_failures: 0,
                    created_at: Utc::now(),
                    verified_domain: None,
                    domain_verified_at: None,
                };
                db::servers(&state.db).insert_one(new).await?;
                true
            }
        };

        if updated {
            synced += 1;
        }
    }

    let seen_addresses: std::collections::HashSet<String> = servers
        .iter()
        .filter_map(|s| {
            let (ip, port) = s.address.rsplit_once(':')?;
            Some(format!("{ip}:{port}"))
        })
        .collect();

    let cursor = db::servers(&state.db)
        .find(doc! { "source": "scraper", "active": true })
        .await?;
    let active: Vec<ServerDoc> = cursor.try_collect().await?;

    for s in active {
        let key = format!("{}:{}", s.address, s.port);
        if !seen_addresses.contains(&key) {
            db::servers(&state.db)
                .update_one(doc! { "_id": s.id }, doc! { "$set": { "active": false } })
                .await?;
        }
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

    let has_18_plus = [
        Some(server.name.as_str()),
        server.description.as_deref(),
        server.status.as_deref(),
    ]
    .iter()
    .any(|s| s.is_some_and(|s| s.contains("18+")));

    let server_tags = if has_18_plus {
        serde_json::json!(["18+"])
    } else {
        serde_json::Value::Null
    };

    serde_json::json!({
        "pop": server.players,
        "display_name": server.name,
        "language": "en",
        "round": round,
        "server_tags": server_tags,
    })
}
