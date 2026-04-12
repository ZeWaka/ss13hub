use axum::Json;
use axum::extract::{Query, State};
use axum::response::Redirect;
use chrono::{Duration, Utc};
use mongodb::bson::doc;
use serde::{Deserialize, Serialize};

use crate::config::SteamConfig;
use crate::db::{self, OAuthStateDoc};
use crate::error::{AppError, AppResult};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct SteamAuthRequest {
    pub ticket: String,
    pub steam_id: String,
    pub instance: String,
    pub display_name: String,
    #[serde(default)]
    pub create_account_if_missing: bool,
}

#[derive(Debug, Serialize)]
pub struct SteamAuthResponse {
    pub success: bool,
    pub user_exists: bool,
    pub access_token: Option<String>,
    pub requires_linking: bool,
    pub linking_url: Option<String>,
    pub error: Option<String>,
}

// -- Steam Web API ticket validation --

#[derive(Debug, Deserialize)]
struct TicketApiResponse {
    response: TicketApiResponseInner,
}

#[derive(Debug, Deserialize)]
struct TicketApiResponseInner {
    params: Option<TicketParams>,
    error: Option<TicketError>,
}

#[derive(Debug, Deserialize)]
struct TicketParams {
    result: String,
    #[serde(rename = "steamid")]
    steam_id: String,
    #[serde(rename = "vacbanned")]
    vac_banned: bool,
    #[serde(rename = "publisherbanned")]
    publisher_banned: bool,
}

#[derive(Debug, Deserialize)]
struct TicketError {
    #[serde(rename = "errorcode")]
    error_code: i32,
    #[serde(rename = "errordesc")]
    error_desc: String,
}

async fn validate_ticket(
    http: &reqwest::Client,
    config: &SteamConfig,
    instance: &str,
    ticket: &str,
    expected_steam_id: &str,
) -> Result<(), String> {
    let app_id = config
        .app_id
        .get(instance)
        .ok_or_else(|| format!("unknown instance: {instance}"))?;

    let url = format!(
        "https://api.steampowered.com/ISteamUserAuth/AuthenticateUserTicket/v1/\
         ?key={}&appid={}&ticket={}",
        config.web_api_key, app_id, ticket
    );

    let response = http
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("failed to contact Steam API: {e}"))?;

    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        return Err(format!("Steam API error {status}: {body}"));
    }

    let parsed: TicketApiResponse = response
        .json()
        .await
        .map_err(|e| format!("failed to parse Steam API response: {e}"))?;

    if let Some(err) = parsed.response.error {
        return Err(format!(
            "ticket validation failed ({}): {}",
            err.error_code, err.error_desc
        ));
    }

    let params = parsed
        .response
        .params
        .ok_or("Steam API returned no params")?;

    if params.result != "OK" {
        return Err(format!("ticket validation failed: {}", params.result));
    }

    if params.steam_id != expected_steam_id {
        return Err(format!(
            "Steam ID mismatch: expected {expected_steam_id}, got {}",
            params.steam_id
        ));
    }

    if params.vac_banned {
        return Err("user is VAC banned".into());
    }

    if params.publisher_banned {
        return Err("user is publisher banned".into());
    }

    Ok(())
}

fn error_response(msg: impl Into<String>) -> SteamAuthResponse {
    SteamAuthResponse {
        success: false,
        user_exists: false,
        access_token: None,
        requires_linking: false,
        linking_url: None,
        error: Some(msg.into()),
    }
}

pub async fn steam_authenticate(
    State(state): State<AppState>,
    Json(req): Json<SteamAuthRequest>,
) -> AppResult<Json<SteamAuthResponse>> {
    let steam_config = state.config.steam.as_ref().ok_or(AppError::NotFound)?;

    let http = reqwest::Client::new();

    if let Err(msg) = validate_ticket(
        &http,
        steam_config,
        &req.instance,
        &req.ticket,
        &req.steam_id,
    )
    .await
    {
        return Ok(Json(error_response(msg)));
    }

    let existing = db::external_accounts(&state.db)
        .find_one(doc! {
            "provider": "steam",
            "provider_user_id": &req.steam_id,
        })
        .await?;

    if let Some(account) = existing {
        let (token, expire_time) = super::session::create_session(
            &state.db,
            account.user_id,
            state.config.auth.session_lifetime_days,
        )
        .await?;

        let user = db::users(&state.db)
            .find_one(doc! { "_id": account.user_id })
            .await?
            .ok_or(AppError::NotFound)?;

        crate::audit::log_action(
            &state.db,
            Some(user.id),
            Some(user.id),
            crate::audit::AuditAction::Login,
            serde_json::json!({ "via": "steam", "steam_id": &req.steam_id }),
            None,
        )
        .await?;

        let _ = expire_time;

        return Ok(Json(SteamAuthResponse {
            success: true,
            user_exists: true,
            access_token: Some(token),
            requires_linking: false,
            linking_url: None,
            error: None,
        }));
    }

    if !req.create_account_if_missing {
        return Ok(Json(SteamAuthResponse {
            success: false,
            user_exists: false,
            access_token: None,
            requires_linking: true,
            linking_url: None,
            error: None,
        }));
    }

    let base_username = derive_steam_username(Some(&req.display_name), &req.steam_id);

    let user_id = super::oauth::register_oauth_user(&state.db, &base_username, "").await?;

    crate::account::queries::link_external_account(
        &state.db,
        user_id,
        "steam",
        &req.steam_id,
        Some(&req.display_name),
    )
    .await?;

    crate::audit::log_action(
        &state.db,
        Some(user_id),
        Some(user_id),
        crate::audit::AuditAction::Created,
        serde_json::json!({
            "via": "steam",
            "steam_id": &req.steam_id,
        }),
        None,
    )
    .await?;

    let (token, _expire_time) =
        super::session::create_session(&state.db, user_id, state.config.auth.session_lifetime_days)
            .await?;

    Ok(Json(SteamAuthResponse {
        success: true,
        user_exists: true,
        access_token: Some(token),
        requires_linking: false,
        linking_url: None,
        error: None,
    }))
}

const STEAM_OPENID_URL: &str = "https://steamcommunity.com/openid/login";

#[derive(Debug, Deserialize)]
struct GetPlayerSummariesResponse {
    response: GetPlayerSummariesInner,
}

#[derive(Debug, Deserialize)]
struct GetPlayerSummariesInner {
    players: Vec<SteamPlayer>,
}

#[derive(Debug, Deserialize)]
struct SteamPlayer {
    #[serde(rename = "personaname")]
    persona_name: String,
}

/// Fetch a user's Steam persona name. Returns `None` on any failure — the
/// caller should fall back to a synthetic username.
async fn fetch_persona_name(
    http: &reqwest::Client,
    api_key: &str,
    steam_id: &str,
) -> Option<String> {
    let url = format!(
        "https://api.steampowered.com/ISteamUser/GetPlayerSummaries/v2/\
         ?key={api_key}&steamids={steam_id}"
    );
    let response = http.get(&url).send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    let summaries: GetPlayerSummariesResponse = response.json().await.ok()?;
    summaries
        .response
        .players
        .into_iter()
        .next()
        .map(|p| p.persona_name)
}

/// Derive a base username from a display name, falling back to a Steam ID
/// suffix if the display name has too few ASCII-safe characters.
fn derive_steam_username(display_name: Option<&str>, steam_id: &str) -> String {
    let filtered: String = display_name
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    if filtered.len() >= 3 {
        filtered
    } else {
        format!("steam_{}", &steam_id[steam_id.len().saturating_sub(8)..])
    }
}

#[derive(Deserialize)]
pub struct SteamWebAuthorizeQuery {
    #[serde(default)]
    pub redirect_after: Option<String>,
}

/// `GET /api/auth/steam/web/authorize` — redirect the user to Steam OpenID.
pub async fn steam_web_authorize(
    State(state): State<AppState>,
    Query(query): Query<SteamWebAuthorizeQuery>,
) -> AppResult<Redirect> {
    state.config.steam.as_ref().ok_or(AppError::NotFound)?;

    let oauth_state = super::oauth::generate_oauth_state();
    let public_url = &state.config.server.public_url;
    let return_to = format!("{public_url}/api/auth/steam/web/callback");

    db::oauth_states(&state.db)
        .insert_one(OAuthStateDoc {
            id: None,
            state: oauth_state.clone(),
            provider: "steam_web".into(),
            redirect_after: query.redirect_after,
            link_user_id: None,
            expires_at: Utc::now() + Duration::minutes(10),
            created_at: Utc::now(),
        })
        .await?;

    let url = format!(
        "{STEAM_OPENID_URL}\
         ?openid.ns=http://specs.openid.net/auth/2.0\
         &openid.mode=checkid_setup\
         &openid.return_to={return_to}%3Fstate%3D{oauth_state}\
         &openid.realm={public_url}\
         &openid.identity=http://specs.openid.net/auth/2.0/identifier_select\
         &openid.claimed_id=http://specs.openid.net/auth/2.0/identifier_select",
    );

    Ok(Redirect::temporary(&url))
}

#[derive(Deserialize)]
pub struct SteamWebCallbackQuery {
    pub state: String,
    #[serde(rename = "openid.claimed_id")]
    pub openid_claimed_id: Option<String>,
    #[serde(rename = "openid.sig")]
    pub openid_sig: Option<String>,
    #[serde(rename = "openid.assoc_handle")]
    pub openid_assoc_handle: Option<String>,
    #[serde(rename = "openid.signed")]
    pub openid_signed: Option<String>,
    #[serde(rename = "openid.ns")]
    pub openid_ns: Option<String>,
    #[serde(rename = "openid.op_endpoint")]
    pub openid_op_endpoint: Option<String>,
    #[serde(rename = "openid.response_nonce")]
    pub openid_response_nonce: Option<String>,
    #[serde(rename = "openid.return_to")]
    pub openid_return_to: Option<String>,
    #[serde(rename = "openid.identity")]
    pub openid_identity: Option<String>,
}

async fn verify_steam_openid(
    http: &reqwest::Client,
    params: &SteamWebCallbackQuery,
) -> Result<String, String> {
    let claimed_id = params
        .openid_claimed_id
        .as_deref()
        .ok_or("missing openid.claimed_id")?;

    let form: Vec<(&str, &str)> = vec![
        ("openid.ns", params.openid_ns.as_deref().unwrap_or("")),
        ("openid.mode", "check_authentication"),
        ("openid.sig", params.openid_sig.as_deref().unwrap_or("")),
        (
            "openid.assoc_handle",
            params.openid_assoc_handle.as_deref().unwrap_or(""),
        ),
        (
            "openid.signed",
            params.openid_signed.as_deref().unwrap_or(""),
        ),
        (
            "openid.op_endpoint",
            params.openid_op_endpoint.as_deref().unwrap_or(""),
        ),
        ("openid.claimed_id", claimed_id),
        (
            "openid.identity",
            params.openid_identity.as_deref().unwrap_or(""),
        ),
        (
            "openid.return_to",
            params.openid_return_to.as_deref().unwrap_or(""),
        ),
        (
            "openid.response_nonce",
            params.openid_response_nonce.as_deref().unwrap_or(""),
        ),
    ];

    let response = http
        .post(STEAM_OPENID_URL)
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("failed to verify with Steam: {e}"))?;

    let body = response
        .text()
        .await
        .map_err(|e| format!("failed to read Steam response: {e}"))?;

    if !body.contains("is_valid:true") {
        return Err("Steam OpenID verification failed".into());
    }

    // Extract Steam ID from claimed_id: https://steamcommunity.com/openid/id/76561198...
    let steam_id = claimed_id
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
        .ok_or("invalid Steam claimed_id")?;

    Ok(steam_id.to_string())
}

/// `GET /api/auth/steam/web/callback` — Steam redirects here after login.
pub async fn steam_web_callback(
    State(state): State<AppState>,
    Query(params): Query<SteamWebCallbackQuery>,
) -> AppResult<Redirect> {
    let deleted = db::oauth_states(&state.db)
        .find_one_and_delete(doc! {
            "state": &params.state,
            "provider": "steam_web",
            "expires_at": { "$gt": mongodb::bson::DateTime::from_chrono(Utc::now()) },
        })
        .await?
        .ok_or_else(|| AppError::BadRequest("invalid or expired state".into()))?;

    let public_url = &state.config.server.public_url;
    let redirect_after = deleted.redirect_after.as_deref();

    let http = reqwest::Client::new();
    let steam_id = match verify_steam_openid(&http, &params).await {
        Ok(id) => id,
        Err(msg) => {
            let redirect_url = super::oauth::callback_redirect_url(
                public_url,
                redirect_after,
                &format!("error={}", urlencoding::encode(&msg)),
            );
            return Ok(Redirect::temporary(&redirect_url));
        }
    };

    let existing = db::external_accounts(&state.db)
        .find_one(doc! {
            "provider": "steam",
            "provider_user_id": &steam_id,
        })
        .await?;

    let user_id = if let Some(account) = existing {
        account.user_id
    } else {
        let persona_name = if let Some(steam_config) = state.config.steam.as_ref() {
            fetch_persona_name(&http, &steam_config.web_api_key, &steam_id).await
        } else {
            None
        };

        let base_username = derive_steam_username(persona_name.as_deref(), &steam_id);
        let user_id = super::oauth::register_oauth_user(&state.db, &base_username, "").await?;

        crate::account::queries::link_external_account(
            &state.db,
            user_id,
            "steam",
            &steam_id,
            persona_name.as_deref(),
        )
        .await?;

        crate::audit::log_action(
            &state.db,
            Some(user_id),
            Some(user_id),
            crate::audit::AuditAction::Created,
            serde_json::json!({ "via": "steam_web", "steam_id": &steam_id }),
            None,
        )
        .await?;

        user_id
    };

    let code = super::oauth::generate_oauth_state();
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

    let redirect_url = super::oauth::callback_redirect_url(
        public_url,
        redirect_after,
        &format!("code={}", urlencoding::encode(&code)),
    );
    Ok(Redirect::temporary(&redirect_url))
}
