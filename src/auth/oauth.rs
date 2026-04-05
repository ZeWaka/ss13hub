use axum::extract::{Path, Query, State};
use axum::response::Redirect;
use serde::Deserialize;
use uuid::Uuid;

use crate::config::{BabConfig, OAuthProviderConfig};
use crate::error::{AppError, AppResult};
use crate::state::AppState;

#[async_trait::async_trait]
pub trait OAuthProvider: Send + Sync {
    fn name(&self) -> &'static str;
    /// User-facing display name (e.g. "BYOND" instead of "bab").
    fn display_name(&self) -> &'static str {
        self.name()
    }
    fn authorize_url(&self, state: &str) -> String;
    async fn exchange_code(&self, code: &str) -> anyhow::Result<OAuthTokens>;
    async fn get_user_info(&self, access_token: &str) -> anyhow::Result<OAuthUserInfo>;

    fn supports_registration(&self) -> bool {
        true
    }
}

pub struct OAuthTokens {
    pub access_token: String,
    pub id_token: Option<String>,
}

pub struct OAuthUserInfo {
    pub provider_user_id: String,
    pub username: Option<String>,
    pub email: Option<String>,
    pub extra: serde_json::Value,
}

pub struct DiscordProvider {
    client_id: String,
    client_secret: String,
    redirect_uri: String,
    client: reqwest::Client,
}

impl DiscordProvider {
    pub fn new(config: &OAuthProviderConfig) -> Self {
        Self {
            client_id: config.client_id.clone(),
            client_secret: config.client_secret.clone(),
            redirect_uri: config.redirect_uri.clone(),
            client: reqwest::Client::new(),
        }
    }
}

#[async_trait::async_trait]
impl OAuthProvider for DiscordProvider {
    fn name(&self) -> &'static str {
        "discord"
    }

    fn display_name(&self) -> &'static str {
        "Discord"
    }

    fn authorize_url(&self, state: &str) -> String {
        format!(
            "https://discord.com/api/oauth2/authorize?client_id={}&redirect_uri={}&response_type=code&scope=identify%20email&state={}",
            self.client_id,
            urlencoding::encode(&self.redirect_uri),
            urlencoding::encode(state),
        )
    }

    async fn exchange_code(&self, code: &str) -> anyhow::Result<OAuthTokens> {
        let resp: serde_json::Value = self
            .client
            .post("https://discord.com/api/oauth2/token")
            .form(&[
                ("client_id", self.client_id.as_str()),
                ("client_secret", self.client_secret.as_str()),
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.redirect_uri.as_str()),
            ])
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        Ok(OAuthTokens {
            access_token: resp["access_token"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("missing access_token"))?
                .to_owned(),
            id_token: None,
        })
    }

    async fn get_user_info(&self, access_token: &str) -> anyhow::Result<OAuthUserInfo> {
        let resp: serde_json::Value = self
            .client
            .get("https://discord.com/api/users/@me")
            .bearer_auth(access_token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        Ok(OAuthUserInfo {
            provider_user_id: resp["id"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("missing id"))?
                .to_owned(),
            username: resp["username"].as_str().map(|s| s.to_owned()),
            email: resp["email"].as_str().map(|s| s.to_owned()),
            extra: resp,
        })
    }
}

pub struct BabProvider {
    base_url: String,
    client_id: String,
    client_secret: String,
    redirect_uri: String,
    client: reqwest::Client,
}

impl BabProvider {
    pub fn new(config: &BabConfig) -> Self {
        Self {
            base_url: config.base_url.trim_end_matches('/').to_owned(),
            client_id: config.client_id.clone(),
            client_secret: config.client_secret.clone(),
            redirect_uri: config.redirect_uri.clone(),
            client: reqwest::Client::new(),
        }
    }
}

#[async_trait::async_trait]
impl OAuthProvider for BabProvider {
    fn name(&self) -> &'static str {
        "bab"
    }

    fn display_name(&self) -> &'static str {
        "BYOND"
    }

    fn supports_registration(&self) -> bool {
        false
    }

    fn authorize_url(&self, state: &str) -> String {
        format!(
            "{}/auth/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid&state={}",
            self.base_url,
            urlencoding::encode(&self.client_id),
            urlencoding::encode(&self.redirect_uri),
            urlencoding::encode(state),
        )
    }

    async fn exchange_code(&self, code: &str) -> anyhow::Result<OAuthTokens> {
        let resp: serde_json::Value = self
            .client
            .post(format!("{}/auth/token", self.base_url))
            .basic_auth(&self.client_id, Some(&self.client_secret))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.redirect_uri.as_str()),
            ])
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        Ok(OAuthTokens {
            access_token: resp["access_token"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("missing access_token"))?
                .to_owned(),
            id_token: resp["id_token"].as_str().map(|s| s.to_owned()),
        })
    }

    async fn get_user_info(&self, access_token: &str) -> anyhow::Result<OAuthUserInfo> {
        let resp: serde_json::Value = self
            .client
            .get(format!("{}/auth/userinfo", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        // BAB returns sub as "user:{ckey}"
        let sub = resp["sub"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing sub claim"))?;
        let ckey = resp["ckey"]
            .as_str()
            .map(|s| s.to_owned())
            .or_else(|| sub.strip_prefix("user:").map(|s| s.to_owned()))
            .ok_or_else(|| anyhow::anyhow!("cannot determine ckey from BAB response"))?;

        Ok(OAuthUserInfo {
            provider_user_id: ckey.clone(),
            username: Some(ckey),
            email: None,
            extra: resp,
        })
    }
}

#[derive(Deserialize)]
pub struct AuthorizeQuery {
    #[serde(default)]
    pub redirect_after: Option<String>,
}

pub async fn authorize_handler(
    State(state): State<AppState>,
    Path(provider): Path<String>,
    Query(query): Query<AuthorizeQuery>,
) -> AppResult<Redirect> {
    let oauth_state = generate_oauth_state();

    sqlx::query(
        "INSERT INTO oauth_states (state, provider, redirect_after, expires_at) VALUES ($1, $2, $3, NOW() + INTERVAL '10 minutes')",
    )
    .bind(&oauth_state)
    .bind(&provider)
    .bind(query.redirect_after.as_deref())
    .execute(&state.pool)
    .await?;

    let url = build_authorize_url(&state.config, &provider, &oauth_state)?;

    Ok(Redirect::temporary(&url))
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    pub code: String,
    pub state: String,
}

pub async fn callback_handler(
    State(state): State<AppState>,
    Path(provider_name): Path<String>,
    Query(query): Query<CallbackQuery>,
) -> AppResult<Redirect> {
    let oauth_row = sqlx::query_as::<_, OAuthStateRow>(
        "DELETE FROM oauth_states WHERE state = $1 AND provider = $2 AND expires_at > NOW() RETURNING link_user_id",
    )
    .bind(&query.state)
    .bind(&provider_name)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::BadRequest("invalid or expired oauth state".to_string()))?;

    let provider = build_provider(&state.config, &provider_name)?;

    let tokens = provider
        .exchange_code(&query.code)
        .await
        .map_err(|e| AppError::BadRequest(format!("oauth code exchange failed: {e}")))?;

    let user_info = provider
        .get_user_info(&tokens.access_token)
        .await
        .map_err(|e| AppError::BadRequest(format!("failed to get user info: {e}")))?;

    let public_url = &state.config.server.public_url;

    // Link flow: authenticated user is linking a new external account
    if let Some(link_user_id) = oauth_row.link_user_id {
        let existing = sqlx::query_scalar::<_, Uuid>(
            "SELECT user_id FROM external_accounts WHERE provider = $1 AND provider_user_id = $2",
        )
        .bind(provider.name())
        .bind(&user_info.provider_user_id)
        .fetch_optional(&state.pool)
        .await?;

        if let Some(other_user_id) = existing {
            let msg = if other_user_id == link_user_id {
                "this account is already linked"
            } else {
                "this external account is already linked to another user"
            };
            let redirect_url = format!(
                "{public_url}/oauth/callback?error={}",
                urlencoding::encode(msg)
            );
            return Ok(Redirect::temporary(&redirect_url));
        }

        crate::account::queries::link_external_account(
            &state.pool,
            link_user_id,
            provider.name(),
            &user_info.provider_user_id,
            user_info.username.as_deref(),
        )
        .await?;

        crate::audit::log_action(
            &state.pool,
            Some(link_user_id),
            Some(link_user_id),
            crate::audit::AuditAction::ExternalAccountLinked,
            serde_json::json!({
                "provider": provider.name(),
                "provider_user_id": user_info.provider_user_id,
            }),
            None,
        )
        .await?;

        let redirect_url = format!("{public_url}/oauth/callback?linked=true");
        return Ok(Redirect::temporary(&redirect_url));
    }

    // Login flow: look up existing linked account
    let existing = sqlx::query_scalar::<_, Uuid>(
        "SELECT user_id FROM external_accounts WHERE provider = $1 AND provider_user_id = $2",
    )
    .bind(provider.name())
    .bind(&user_info.provider_user_id)
    .fetch_optional(&state.pool)
    .await?;

    if let Some(user_id) = existing {
        let code = generate_oauth_state();
        sqlx::query(
            "INSERT INTO oauth_states (state, provider, link_user_id, expires_at) VALUES ($1, 'login_code', $2, NOW() + INTERVAL '2 minutes')",
        )
        .bind(&code)
        .bind(user_id)
        .execute(&state.pool)
        .await?;

        let redirect_url = format!(
            "{public_url}/oauth/callback?code={}",
            urlencoding::encode(&code)
        );
        Ok(Redirect::temporary(&redirect_url))
    } else {
        if !provider.supports_registration() {
            let msg = format!(
                "{} cannot be used to register a new account — register with a username and password first, then link it from your account page",
                provider.display_name()
            );
            let redirect_url = format!(
                "{public_url}/oauth/callback?error={}",
                urlencoding::encode(&msg)
            );
            return Ok(Redirect::temporary(&redirect_url));
        }

        let email = user_info.email.as_deref().ok_or_else(|| {
            AppError::BadRequest("email scope is required to register via OAuth".into())
        })?;

        // If a user with this email already exists, auto-link to it (email is
        // verified by the OAuth provider).
        let existing_by_email =
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM users WHERE email = $1")
                .bind(email)
                .fetch_optional(&state.pool)
                .await?;

        let (user_id, was_created) = if let Some(id) = existing_by_email {
            (id, false)
        } else {
            let base_username = user_info
                .username
                .as_deref()
                .unwrap_or("user")
                .chars()
                .filter(|c| c.is_alphanumeric() || *c == '_' || *c == '-')
                .collect::<String>();
            let base_username = if base_username.len() < 3 {
                "user".to_string()
            } else {
                base_username
            };

            let id = register_oauth_user(&state.pool, &base_username, email).await?;
            (id, true)
        };

        crate::account::queries::link_external_account(
            &state.pool,
            user_id,
            provider.name(),
            &user_info.provider_user_id,
            user_info.username.as_deref(),
        )
        .await?;

        crate::audit::log_action(
            &state.pool,
            Some(user_id),
            Some(user_id),
            if was_created {
                crate::audit::AuditAction::Created
            } else {
                crate::audit::AuditAction::ExternalAccountLinked
            },
            serde_json::json!({
                "via": provider.name(),
                "provider_user_id": user_info.provider_user_id,
                "auto_linked_by_email": !was_created,
            }),
            None,
        )
        .await?;

        let code = generate_oauth_state();
        sqlx::query(
            "INSERT INTO oauth_states (state, provider, link_user_id, expires_at) VALUES ($1, 'login_code', $2, NOW() + INTERVAL '2 minutes')",
        )
        .bind(&code)
        .bind(user_id)
        .execute(&state.pool)
        .await?;

        let redirect_url = format!(
            "{public_url}/oauth/callback?code={}",
            urlencoding::encode(&code)
        );
        Ok(Redirect::temporary(&redirect_url))
    }
}

/// Create a user account from OAuth info (no password).
/// Handles username conflicts by appending a numeric suffix.
async fn register_oauth_user(
    pool: &sqlx::PgPool,
    base_username: &str,
    email: &str,
) -> AppResult<Uuid> {
    let mut username = base_username.to_string();
    for attempt in 0..100 {
        if attempt > 0 {
            username = format!("{base_username}{attempt}");
        }

        let result = sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO users (username, email, email_confirmed) VALUES ($1, $2, TRUE) RETURNING id",
        )
        .bind(&username)
        .bind(email)
        .fetch_one(pool)
        .await;

        match result {
            Ok(id) => return Ok(id),
            Err(sqlx::Error::Database(ref e))
                if e.is_unique_violation()
                    && e.constraint() == Some("users_username_key") =>
            {
                continue
            }
            Err(e) => return Err(AppError::Sqlx(e)),
        }
    }

    Err(AppError::Conflict(
        "could not generate a unique username".into(),
    ))
}

#[derive(Deserialize)]
pub struct ExchangeCodeRequest {
    pub code: String,
}

#[derive(serde::Serialize)]
pub struct ExchangeCodeResponse {
    pub token: String,
    pub expire_time: chrono::DateTime<chrono::Utc>,
    pub user_id: Uuid,
    pub username: String,
}

pub async fn exchange_code_handler(
    State(state): State<AppState>,
    axum::Json(req): axum::Json<ExchangeCodeRequest>,
) -> AppResult<axum::Json<ExchangeCodeResponse>> {
    let user_id = sqlx::query_scalar::<_, Option<Uuid>>(
        "WITH deleted AS (DELETE FROM oauth_states WHERE state = $1 AND provider = 'login_code' AND expires_at > NOW() RETURNING link_user_id) SELECT link_user_id FROM deleted",
    )
    .bind(&req.code)
    .fetch_optional(&state.pool)
    .await?
    .flatten()
    .ok_or_else(|| AppError::BadRequest("invalid or expired code".into()))?;

    let (token, expire_time) = super::session::create_session(
        &state.pool,
        user_id,
        state.config.auth.session_lifetime_days,
    )
    .await?;

    let username = sqlx::query_scalar::<_, String>("SELECT username FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&state.pool)
        .await?;

    Ok(axum::Json(ExchangeCodeResponse {
        token,
        expire_time,
        user_id,
        username,
    }))
}

#[derive(sqlx::FromRow)]
struct OAuthStateRow {
    link_user_id: Option<Uuid>,
}

pub fn build_authorize_url(
    config: &crate::config::Config,
    provider: &str,
    oauth_state: &str,
) -> AppResult<String> {
    match provider {
        "discord" => {
            let c = config.oauth.discord.as_ref().ok_or(AppError::NotFound)?;
            Ok(DiscordProvider::new(c).authorize_url(oauth_state))
        }
        "bab" => {
            let c = config.oauth.bab.as_ref().ok_or(AppError::NotFound)?;
            Ok(BabProvider::new(c).authorize_url(oauth_state))
        }
        _ => Err(AppError::NotFound),
    }
}

pub fn build_provider(
    config: &crate::config::Config,
    name: &str,
) -> AppResult<Box<dyn OAuthProvider>> {
    match name {
        "discord" => {
            let c = config.oauth.discord.as_ref().ok_or(AppError::NotFound)?;
            Ok(Box::new(DiscordProvider::new(c)))
        }
        "bab" => {
            let c = config.oauth.bab.as_ref().ok_or(AppError::NotFound)?;
            Ok(Box::new(BabProvider::new(c)))
        }
        _ => Err(AppError::NotFound),
    }
}

pub fn generate_oauth_state() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
}
