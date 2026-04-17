use axum::extract::{Path, Query, State};
use axum::response::Redirect;
use chrono::{Duration, Utc};
use mongodb::Database;
use mongodb::bson::doc;
use serde::Deserialize;
use uuid::Uuid;

use crate::config::{BabConfig, OAuthProviderConfig};
use crate::db::{self, OAuthStateDoc, UserDoc};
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

    db::oauth_states(&state.db)
        .insert_one(OAuthStateDoc {
            id: None,
            state: oauth_state.clone(),
            provider: provider.clone(),
            redirect_after: query.redirect_after.clone(),
            link_user_id: None,
            expires_at: Utc::now() + Duration::minutes(10),
            created_at: Utc::now(),
        })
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
    let deleted = db::oauth_states(&state.db)
        .find_one_and_delete(doc! {
            "state": &query.state,
            "provider": &provider_name,
            "expires_at": { "$gt": mongodb::bson::DateTime::from_chrono(Utc::now()) },
        })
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
    let redirect_after = deleted.redirect_after.as_deref();

    // Link flow: authenticated user is linking a new external account
    if let Some(link_user_id) = deleted.link_user_id {
        let existing = db::external_accounts(&state.db)
            .find_one(doc! {
                "provider": provider.name(),
                "provider_user_id": &user_info.provider_user_id,
            })
            .await?;

        if let Some(existing) = existing {
            let msg = if existing.user_id == link_user_id {
                "this account is already linked"
            } else {
                "this external account is already linked to another user"
            };
            let redirect_url = callback_redirect_url(
                public_url,
                redirect_after,
                &format!("error={}", urlencoding::encode(msg)),
            );
            return Ok(Redirect::temporary(&redirect_url));
        }

        crate::account::queries::link_external_account(
            &state.db,
            link_user_id,
            provider.name(),
            &user_info.provider_user_id,
            user_info.username.as_deref(),
        )
        .await?;

        crate::audit::log_action(
            &state.db,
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

        let redirect_url = callback_redirect_url(public_url, redirect_after, "linked=true");
        return Ok(Redirect::temporary(&redirect_url));
    }

    // Login flow: look up existing linked account
    let existing = db::external_accounts(&state.db)
        .find_one(doc! {
            "provider": provider.name(),
            "provider_user_id": &user_info.provider_user_id,
        })
        .await?;

    if let Some(existing) = existing {
        let code = generate_oauth_state();
        db::oauth_states(&state.db)
            .insert_one(OAuthStateDoc {
                id: None,
                state: code.clone(),
                provider: "login_code".into(),
                redirect_after: None,
                link_user_id: Some(existing.user_id),
                expires_at: Utc::now() + Duration::minutes(2),
                created_at: Utc::now(),
            })
            .await?;

        let redirect_url = callback_redirect_url(
            public_url,
            redirect_after,
            &format!("code={}", urlencoding::encode(&code)),
        );
        Ok(Redirect::temporary(&redirect_url))
    } else {
        if !provider.supports_registration() {
            let msg = format!(
                "{} cannot be used to register a new account — register with a username and password first, then link it from your account page",
                provider.display_name()
            );
            let redirect_url = callback_redirect_url(
                public_url,
                redirect_after,
                &format!("error={}", urlencoding::encode(&msg)),
            );
            return Ok(Redirect::temporary(&redirect_url));
        }

        let email = user_info.email.as_deref().ok_or_else(|| {
            AppError::BadRequest("email scope is required to register via OAuth".into())
        })?;

        // If a user with this email already exists, auto-link to it (email is
        // verified by the OAuth provider).
        let existing_by_email = db::users(&state.db)
            .find_one(doc! { "email": email })
            .await?;

        let (user_id, was_created) = if let Some(u) = existing_by_email {
            (u.id, false)
        } else {
            let base_username = user_info
                .username
                .as_deref()
                .unwrap_or("user")
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect::<String>();
            let base_username = if base_username.len() < 3 {
                "user".to_string()
            } else {
                base_username
            };

            let id = register_oauth_user(&state.db, &base_username, email).await?;
            (id, true)
        };

        crate::account::queries::link_external_account(
            &state.db,
            user_id,
            provider.name(),
            &user_info.provider_user_id,
            user_info.username.as_deref(),
        )
        .await?;

        crate::audit::log_action(
            &state.db,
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
        db::oauth_states(&state.db)
            .insert_one(OAuthStateDoc {
                id: None,
                state: code.clone(),
                provider: "login_code".into(),
                redirect_after: None,
                link_user_id: Some(user_id),
                expires_at: Utc::now() + Duration::minutes(2),
                created_at: Utc::now(),
            })
            .await?;

        let redirect_url = callback_redirect_url(
            public_url,
            redirect_after,
            &format!("code={}", urlencoding::encode(&code)),
        );
        Ok(Redirect::temporary(&redirect_url))
    }
}

/// Create a user account from OAuth info (no password).
/// Handles username conflicts by appending a numeric suffix.
pub async fn register_oauth_user(
    db: &Database,
    base_username: &str,
    email: &str,
) -> AppResult<Uuid> {
    for attempt in 0..100 {
        let username = if attempt == 0 {
            base_username.to_string()
        } else {
            format!("{base_username}{attempt}")
        };

        let user_id = Uuid::new_v4();
        let user = UserDoc {
            id: user_id,
            username: username.clone(),
            email: email.to_string(),
            password_hash: None,
            email_confirmed: true,
            two_factor_enabled: false,
            two_factor_secret: None,
            security_stamp: Uuid::new_v4(),
            admin_locked: false,
            admin_notes: String::new(),
            last_username_change: None,
            created_at: Utc::now(),
            roles: Vec::new(),
            recovery_codes: Vec::new(),
            username_history: Vec::new(),
        };

        match db::users(db).insert_one(user).await {
            Ok(_) => return Ok(user_id),
            Err(e) if crate::error::is_duplicate_key(&e) => continue,
            Err(e) => return Err(AppError::Mongo(e)),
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
    let deleted = db::oauth_states(&state.db)
        .find_one_and_delete(doc! {
            "state": &req.code,
            "provider": "login_code",
            "expires_at": { "$gt": mongodb::bson::DateTime::from_chrono(Utc::now()) },
        })
        .await?
        .ok_or_else(|| AppError::BadRequest("invalid or expired code".into()))?;

    let user_id = deleted
        .link_user_id
        .ok_or_else(|| AppError::BadRequest("invalid or expired code".into()))?;

    let (token, expire_time) =
        super::session::create_session(&state.db, user_id, state.config.auth.session_lifetime_days)
            .await?;

    let user = db::users(&state.db)
        .find_one(doc! { "_id": user_id })
        .await?
        .ok_or(AppError::NotFound)?;

    Ok(axum::Json(ExchangeCodeResponse {
        token,
        expire_time,
        user_id,
        username: user.username,
    }))
}

/// Build the redirect URL for the OAuth callback, using `redirect_after` if
/// it points at localhost (the launcher), otherwise falling back to the hub
/// frontend.
pub fn callback_redirect_url(
    public_url: &str,
    redirect_after: Option<&str>,
    query: &str,
) -> String {
    let default = format!("{public_url}/oauth/callback");
    let base = redirect_after
        .filter(|u| u.starts_with("http://127.0.0.1"))
        .unwrap_or(&default);
    format!("{base}?{query}")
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
