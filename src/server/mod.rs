pub mod attestation;
pub mod queries;

#[cfg(feature = "api")]
pub mod handlers;
#[cfg(feature = "api")]
pub mod hwid;

use serde::{Deserialize, Deserializer, Serialize};

/// Cached status from a Topic poll, stored in memory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerStatus {
    pub pop: i32,
    pub display_name: String,
    pub language: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pop_cap: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub community_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_tags: Option<Vec<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_engine"
    )]
    pub engine: Option<EngineInfo>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_round"
    )]
    pub round: Option<RoundInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_links"
    )]
    pub links: Option<Vec<ServerLink>>,
}

pub const ALLOWED_LINK_TYPES: &[&str] = &["discord", "wiki", "web", "github", "forum", "signal"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerLink {
    pub link: String,
    #[serde(rename = "type")]
    pub link_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blacklisted_versions: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoundInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub map_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration: Option<f64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_string_or_number"
    )]
    pub id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_string_or_number"
    )]
    pub security_level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gamemode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

impl ServerStatus {
    /// Fill in any None/empty fields from a previous status, so that transient
    /// omissions in a Topic response don't wipe out known-good data.
    pub fn backfill_from(&mut self, prev: &ServerStatus) {
        self.pop_cap = self.pop_cap.or(prev.pop_cap);
        self.community_name = self
            .community_name
            .take()
            .or_else(|| prev.community_name.clone());
        self.region = self.region.take().or_else(|| prev.region.clone());
        self.server_tags = self.server_tags.take().or_else(|| prev.server_tags.clone());
        match (&mut self.engine, &prev.engine) {
            (Some(new), Some(old)) => new.backfill_from(old),
            (None, Some(_)) => self.engine = prev.engine.clone(),
            _ => {}
        }
        self.connection_address = self
            .connection_address
            .take()
            .or_else(|| prev.connection_address.clone());
        self.description = self.description.take().or_else(|| prev.description.clone());
        self.links = self.links.take().or_else(|| prev.links.clone());

        match (&mut self.round, &prev.round) {
            (Some(new), Some(old)) => new.backfill_from(old),
            (None, Some(_)) => self.round = prev.round.clone(),
            _ => {}
        }
    }
}

impl RoundInfo {
    fn backfill_from(&mut self, prev: &RoundInfo) {
        self.map_name = self.map_name.take().or_else(|| prev.map_name.clone());
        self.id = self.id.take().or_else(|| prev.id.clone());
        self.security_level = self
            .security_level
            .take()
            .or_else(|| prev.security_level.clone());
        self.gamemode = self.gamemode.take().or_else(|| prev.gamemode.clone());
        self.state = self.state.take().or_else(|| prev.state.clone());
        self.duration = self.duration.or(prev.duration);
    }
}

impl EngineInfo {
    fn backfill_from(&mut self, prev: &EngineInfo) {
        self.min_version = self.min_version.take().or_else(|| prev.min_version.clone());
        self.max_version = self.max_version.take().or_else(|| prev.max_version.clone());
        self.blacklisted_versions = self
            .blacklisted_versions
            .take()
            .or_else(|| prev.blacklisted_versions.clone());
    }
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

/// Deserialize engine info, falling back to None if the value is not a valid object
/// (e.g. DM sends an empty list as `[]` instead of `{}`)
fn deserialize_engine<'de, D>(deserializer: D) -> Result<Option<EngineInfo>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    match serde_json::from_value::<EngineInfo>(value) {
        Ok(info) => Ok(Some(info)),
        Err(_) => Ok(None),
    }
}

/// Deserialize links, falling back to None if the value is not a valid array of links.
fn deserialize_links<'de, D>(deserializer: D) -> Result<Option<Vec<ServerLink>>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    match serde_json::from_value::<Vec<ServerLink>>(value) {
        Ok(links) => Ok(Some(links)),
        Err(_) => Ok(None),
    }
}

/// Sanitize a ServerStatus after deserialization from a Topic response.
/// Truncates strings, clamps numbers, and filters tags.
pub fn sanitize_status(status: &mut ServerStatus) {
    truncate(&mut status.display_name, 128);
    // Validate language as ISO 639-1 (2 lowercase alpha chars)
    if status.language.len() != 2 || !status.language.chars().all(|c| c.is_ascii_lowercase()) {
        status.language = "en".to_string();
    }
    if status.pop < 0 {
        status.pop = 0;
    }
    if let Some(ref mut cap) = status.pop_cap
        && *cap < 0
    {
        *cap = 0;
    }
    if let Some(ref mut tags) = status.server_tags {
        *tags = filter_tags(tags);
        tags.truncate(10);
    }
    if let Some(ref mut v) = status.community_name {
        truncate(v, 64);
    }
    if let Some(ref v) = status.region
        && !ALLOWED_REGIONS.contains(&v.as_str())
    {
        status.region = None;
    }
    if let Some(ref mut engine) = status.engine {
        if let Some(ref mut v) = engine.min_version {
            truncate(v, 32);
        }
        if let Some(ref mut v) = engine.max_version {
            truncate(v, 32);
        }
        if let Some(ref mut versions) = engine.blacklisted_versions {
            versions.truncate(50);
            for v in versions.iter_mut() {
                truncate(v, 32);
            }
        }
    }
    if let Some(ref mut round) = status.round {
        if let Some(ref mut v) = round.map_name {
            truncate(v, 64);
        }
        if let Some(ref mut v) = round.gamemode {
            truncate(v, 64);
        }
        if let Some(ref mut v) = round.security_level {
            truncate(v, 32);
        }
        if let Some(ref mut v) = round.id {
            truncate(v, 32);
        }
        if let Some(ref mut v) = round.state {
            const ALLOWED_ROUND_STATES: &[&str] = &["initializing", "lobby", "playing", "finished"];
            if !ALLOWED_ROUND_STATES.contains(&v.as_str()) {
                round.state = None;
            }
        }
    }
    if let Some(ref mut v) = status.connection_address {
        truncate(v, 128);
    }
    if let Some(ref mut v) = status.description {
        truncate(v, 1024);
    }
    if let Some(ref mut links) = status.links {
        links.retain(|l| ALLOWED_LINK_TYPES.contains(&l.link_type.as_str()));
        links.truncate(10);
        for link in links.iter_mut() {
            truncate(&mut link.link, 256);
        }
    }
}

fn truncate(s: &mut String, max: usize) {
    if s.len() > max {
        s.truncate(max);
    }
}

pub const ALLOWED_REGIONS: &[&str] = &[
    "africa_central",
    "africa_north",
    "africa_south",
    "antarctica",
    "asia_east",
    "asia_north",
    "asia_southeast",
    "central_america",
    "europe_east",
    "europe_west",
    "greenland",
    "india",
    "middle_east",
    "moon",
    "north_america_central",
    "north_america_east",
    "north_america_west",
    "oceania",
    "south_america_east",
    "south_america_south",
    "south_america_west",
];

pub const ALLOWED_TAGS: &[&str] = &[
    "total conversion",
    "18+",
    "nsfw",
    "vanilla",
    "roleplay",
    "combat",
    "grimdark",
    "persistent",
    "experimental",
    "casual",
    "teams",
];

/// Filter and normalize tags to only include approved values (lowercased).
pub fn filter_tags(tags: &[String]) -> Vec<String> {
    tags.iter()
        .map(|t| t.to_lowercase())
        .filter(|t| ALLOWED_TAGS.contains(&t.as_str()))
        .collect()
}

#[cfg(feature = "api")]
pub fn router() -> axum::Router<crate::state::AppState> {
    use axum::Router;
    use axum::routing::{get, post};

    Router::new()
        // Game-server-facing endpoints (match ss13lib wire format)
        .route("/api/server/handshake", get(handlers::handshake))
        .route("/api/server/heartbeat", get(handlers::heartbeat))
        .route("/api/server/authenticate", post(handlers::authenticate))
        .route("/api/server/attest", post(handlers::attest_verify))
        // Launcher endpoints
        .route("/api/session/join", post(handlers::join))
        .route("/api/servers", get(handlers::list_servers))
}
