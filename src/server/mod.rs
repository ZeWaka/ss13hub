pub mod handlers;
pub mod hwid;
pub mod queries;
pub mod topic;

use axum::routing::{get, post};
use axum::Router;
use serde::{Deserialize, Deserializer, Serialize};

use crate::state::AppState;

/// Cached status from a Topic poll, stored in memory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerStatus {
    pub pop: i32,
    pub display_name: String,
    pub language: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pop_cap: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_tags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "deserialize_round")]
    pub round: Option<RoundInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoundInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub map_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gamemode: Option<String>,
}

/// Deserialize round info, falling back to None if the value is not a valid object
/// (e.g. DM sends an empty list as `[]` instead of `{}`)
fn deserialize_round<'de, D>(deserializer: D) -> Result<Option<RoundInfo>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    match serde_json::from_value::<RoundInfo>(value) {
        Ok(info) => Ok(Some(info)),
        Err(_) => Ok(None),
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        // Game-server-facing endpoints (match ss13lib wire format)
        .route("/api/server/handshake", get(handlers::handshake))
        .route("/api/server/heartbeat", get(handlers::heartbeat))
        .route("/api/server/authenticate", post(handlers::authenticate))
        // Launcher endpoint
        .route("/api/session/join", post(handlers::join))
}
