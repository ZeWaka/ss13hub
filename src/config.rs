use serde::Deserialize;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    #[serde(default = "default_server")]
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub email: EmailConfig,
    #[serde(default)]
    pub oauth: OAuthConfig,
    #[serde(default)]
    pub topic: TopicConfig,
    #[serde(default)]
    pub background: BackgroundConfig,
    #[serde(default)]
    pub scraper: Option<ScraperConfig>,
    #[serde(default)]
    pub hcaptcha: Option<HcaptchaConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScraperConfig {
    /// URL of the byond-hub-scraper API (e.g. "http://localhost:3333")
    pub url: String,
    /// How often to fetch from the scraper, in seconds
    #[serde(default = "default_scraper_interval")]
    pub poll_interval_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// Public-facing URL of the hub (e.g. "https://ss13.cm-ss13.com")
    /// Used to construct links in emails.
    #[serde(default = "default_public_url")]
    pub public_url: String,
}

fn default_public_url() -> String {
    "http://localhost:3000".into()
}

#[derive(Debug, Clone, Deserialize)]
pub struct DatabaseConfig {
    pub url: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthConfig {
    /// Session token lifetime in days
    #[serde(default = "default_session_days")]
    pub session_lifetime_days: u64,
    /// Auth ticket lifetime in seconds
    #[serde(default = "default_ticket_seconds")]
    pub ticket_lifetime_secs: u64,
    /// Minimum password length
    #[serde(default = "default_min_password")]
    pub min_password_length: usize,
    /// Minimum username length
    #[serde(default = "default_min_username")]
    pub min_username_length: usize,
    /// Maximum username length
    #[serde(default = "default_max_username")]
    pub max_username_length: usize,
    /// Whether email confirmation is required to log in
    #[serde(default = "default_true")]
    pub require_email_confirmation: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EmailConfig {
    #[serde(default)]
    pub provider: EmailProvider,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub from_address: String,
    #[serde(default)]
    pub from_name: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EmailProvider {
    Resend,
    #[default]
    Log,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OAuthConfig {
    #[serde(default)]
    pub discord: Option<OAuthProviderConfig>,
    #[serde(default)]
    pub bab: Option<BabConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OAuthProviderConfig {
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BabConfig {
    pub base_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TopicConfig {
    /// Topic poll interval in seconds
    #[serde(default = "default_poll_interval")]
    pub poll_interval_secs: u64,
    /// BYOND Topic query code
    #[serde(default = "default_query_code")]
    pub query_code: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BackgroundConfig {
    /// How often to run cleanup tasks (in seconds)
    #[serde(default = "default_cleanup_interval")]
    pub cleanup_interval_secs: u64,
    /// How long before a server with no heartbeat is marked inactive (in seconds)
    #[serde(default = "default_heartbeat_timeout")]
    pub heartbeat_timeout_secs: u64,
    /// How many days to retain IP addresses in audit logs
    #[serde(default = "default_ip_retention_days")]
    pub ip_retention_days: u64,
}

fn default_server() -> ServerConfig {
    ServerConfig {
        host: default_host(),
        port: default_port(),
        public_url: default_public_url(),
    }
}
fn default_host() -> String {
    "0.0.0.0".into()
}
fn default_port() -> u16 {
    3000
}
fn default_session_days() -> u64 {
    30
}
fn default_ticket_seconds() -> u64 {
    60
}
fn default_min_password() -> usize {
    8
}
fn default_min_username() -> usize {
    3
}
fn default_max_username() -> usize {
    32
}
fn default_true() -> bool {
    true
}
fn default_poll_interval() -> u64 {
    30
}
fn default_query_code() -> String {
    "ss13hub".into()
}
fn default_cleanup_interval() -> u64 {
    3600
}
fn default_heartbeat_timeout() -> u64 {
    120
}
fn default_ip_retention_days() -> u64 {
    14
}
fn default_scraper_interval() -> u64 {
    60
}

#[derive(Debug, Clone, Deserialize)]
pub struct HcaptchaConfig {
    pub site_key: String,
    pub secret_key: String,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            session_lifetime_days: default_session_days(),
            ticket_lifetime_secs: default_ticket_seconds(),
            min_password_length: default_min_password(),
            min_username_length: default_min_username(),
            max_username_length: default_max_username(),
            require_email_confirmation: true,
        }
    }
}

impl Default for EmailConfig {
    fn default() -> Self {
        Self {
            provider: EmailProvider::Log,
            api_key: String::new(),
            from_address: String::new(),
            from_name: String::new(),
        }
    }
}

impl Default for OAuthConfig {
    fn default() -> Self {
        Self {
            discord: None,
            bab: None,
        }
    }
}

impl Default for TopicConfig {
    fn default() -> Self {
        Self {
            poll_interval_secs: default_poll_interval(),
            query_code: default_query_code(),
        }
    }
}

impl Default for BackgroundConfig {
    fn default() -> Self {
        Self {
            cleanup_interval_secs: default_cleanup_interval(),
            heartbeat_timeout_secs: default_heartbeat_timeout(),
            ip_retention_days: default_ip_retention_days(),
        }
    }
}

/// Resolve an environment variable override for a config field.
/// Convention: SS13HUB_SECTION__FIELD (double underscore for nesting).
fn env_override(val: &mut String, key: &str) {
    if let Ok(v) = std::env::var(key) {
        *val = v;
    }
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let contents = std::fs::read_to_string(path.as_ref())?;
        let mut config: Config = toml::from_str(&contents)?;

        env_override(&mut config.database.url, "SS13HUB_DATABASE__URL");
        if let Some(ref mut email) = Some(&mut config.email) {
            env_override(&mut email.api_key, "SS13HUB_EMAIL__API_KEY");
        }
        if let Some(ref mut discord) = config.oauth.discord {
            env_override(
                &mut discord.client_secret,
                "SS13HUB_OAUTH__DISCORD__CLIENT_SECRET",
            );
        }
        if let Some(ref mut bab) = config.oauth.bab {
            env_override(&mut bab.client_secret, "SS13HUB_OAUTH__BAB__CLIENT_SECRET");
        }
        if let Some(ref mut hcaptcha) = config.hcaptcha {
            env_override(
                &mut hcaptcha.secret_key,
                "SS13HUB_HCAPTCHA__SECRET_KEY",
            );
        }

        Ok(config)
    }
}
