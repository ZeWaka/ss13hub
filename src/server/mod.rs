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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "deserialize_round")]
    pub round: Option<RoundInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoundInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub map_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "deserialize_string_or_number")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "deserialize_string_or_number")]
    pub security_level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gamemode: Option<String>,
}

/// Deserialize a value that may be a string, number, or null into Option<String>.
fn deserialize_string_or_number<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    match value {
        serde_json::Value::String(s) => Ok(Some(s)),
        serde_json::Value::Number(n) => Ok(Some(n.to_string())),
        serde_json::Value::Null => Ok(None),
        other => Ok(Some(other.to_string())),
    }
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

pub const ALLOWED_TAGS: &[&str] = &[
    "total conversion",
    "18+",
    "nsfw",
    "traditional",
    "roleplay",
    "combat",
    "grimdark",
    "persistent",
    "experimental",
    "casual",
];

/// Filter and normalize tags to only include approved values (lowercased).
pub fn filter_tags(tags: &[String]) -> Vec<String> {
    tags.iter()
        .map(|t| t.to_lowercase())
        .filter(|t| ALLOWED_TAGS.contains(&t.as_str()))
        .collect()
}

pub fn router() -> Router<AppState> {
    Router::new()
        // Game-server-facing endpoints (match ss13lib wire format)
        .route("/api/server/handshake", get(handlers::handshake))
        .route("/api/server/heartbeat", get(handlers::heartbeat))
        .route("/api/server/authenticate", post(handlers::authenticate))
        // Launcher endpoints
        .route("/api/session/join", post(handlers::join))
        .route("/api/servers", get(handlers::list_servers))
}
