use axum::Json;
use axum::extract::{Path, State};
use serde::Deserialize;
use uuid::Uuid;

use crate::audit;
use crate::auth::extractors::SessionUser;
use crate::auth::{password, session, totp};
use crate::error::{AppError, AppResult};
use crate::state::AppState;

use super::queries;

pub async fn get_profile(
    State(state): State<AppState>,
    user: SessionUser,
) -> AppResult<Json<serde_json::Value>> {
    let profile = queries::get_user_profile(&state.pool, user.user_id).await?;
    let external = queries::get_external_accounts(&state.pool, user.user_id).await?;

    Ok(Json(serde_json::json!({
        "user": profile,
        "external_accounts": external,
    })))
}

#[derive(Deserialize)]
pub struct ChangeEmailRequest {
    pub new_email: String,
}

pub async fn change_email(
    State(state): State<AppState>,
    user: SessionUser,
    Json(req): Json<ChangeEmailRequest>,
) -> AppResult<()> {
    if !req.new_email.contains('@') || !req.new_email.contains('.') {
        return Err(AppError::BadRequest("invalid email address".into()));
    }

    let token = {
        use rand::RngCore;
        let mut bytes = [0u8; 48];
        rand::thread_rng().fill_bytes(&mut bytes);
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
    };

    sqlx::query(
        r#"
        INSERT INTO email_confirmation_tokens (user_id, token, new_email, expires_at)
        VALUES ($1, $2, $3, NOW() + INTERVAL '24 hours')
        "#,
    )
    .bind(user.user_id)
    .bind(&token)
    .bind(&req.new_email)
    .execute(&state.pool)
    .await?;

    let public_url = &state.config.server.public_url;
    let confirm_url = format!("{public_url}/confirm-email?token={token}");
    let body = format!(
        "Please confirm your new email by clicking the link below:<br>\
         <a href=\"{confirm_url}\">{confirm_url}</a>"
    );
    state.email_queue.send(
        req.new_email.clone(),
        "SS13Hub Email Change Confirmation".into(),
        body,
    );

    audit::log_action(
        &state.pool,
        Some(user.user_id),
        Some(user.user_id),
        audit::AuditAction::EmailChangeRequested,
        serde_json::json!({ "new_email": req.new_email }),
        None,
    )
    .await?;

    Ok(())
}

#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

pub async fn change_password(
    State(state): State<AppState>,
    user: SessionUser,
    Json(req): Json<ChangePasswordRequest>,
) -> AppResult<()> {
    if req.new_password.len() < state.config.auth.min_password_length {
        return Err(AppError::BadRequest(format!(
            "password must be at least {} characters",
            state.config.auth.min_password_length
        )));
    }

    let hash = sqlx::query_scalar::<_, Option<String>>(
        "SELECT password_hash FROM users WHERE id = $1",
    )
    .bind(user.user_id)
    .fetch_one(&state.pool)
    .await?
    .ok_or(AppError::BadRequest(
        "no password set on this account — use password reset to set one".into(),
    ))?;

    if !password::verify_password(&req.current_password, &hash) {
        return Err(AppError::Unauthorized);
    }

    let new_hash = password::hash_password(&req.new_password)?;
    sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
        .bind(&new_hash)
        .bind(user.user_id)
        .execute(&state.pool)
        .await?;

    session::rotate_security_stamp(&state.pool, user.user_id).await?;

    audit::log_action(
        &state.pool,
        Some(user.user_id),
        Some(user.user_id),
        audit::AuditAction::PasswordChanged,
        serde_json::json!({}),
        None,
    )
    .await?;

    Ok(())
}

#[derive(serde::Serialize)]
pub struct Enable2FAResponse {
    pub secret: String,
    pub otpauth_uri: String,
}

pub async fn enable_2fa(
    State(state): State<AppState>,
    user: SessionUser,
) -> AppResult<Json<Enable2FAResponse>> {
    if user.two_factor_enabled {
        return Err(AppError::BadRequest("2FA is already enabled".into()));
    }

    let (secret, uri) = totp::generate_secret(&user.username)?;

    sqlx::query("UPDATE users SET two_factor_secret = $1 WHERE id = $2")
        .bind(&secret)
        .bind(user.user_id)
        .execute(&state.pool)
        .await?;

    Ok(Json(Enable2FAResponse {
        secret,
        otpauth_uri: uri,
    }))
}

#[derive(Deserialize)]
pub struct Confirm2FARequest {
    pub code: String,
}

pub async fn confirm_2fa(
    State(state): State<AppState>,
    user: SessionUser,
    Json(req): Json<Confirm2FARequest>,
) -> AppResult<Json<Confirm2FAResponse>> {
    let secret = sqlx::query_scalar::<_, Option<String>>(
        "SELECT two_factor_secret FROM users WHERE id = $1",
    )
    .bind(user.user_id)
    .fetch_one(&state.pool)
    .await?
    .ok_or(AppError::BadRequest(
        "no 2FA secret set — call enable-2fa first".into(),
    ))?;

    if !totp::verify_code(&secret, &req.code) {
        return Err(AppError::BadRequest("invalid 2FA code".into()));
    }

    sqlx::query("UPDATE users SET two_factor_enabled = TRUE WHERE id = $1")
        .bind(user.user_id)
        .execute(&state.pool)
        .await?;

    let recovery_codes = generate_recovery_codes(&state.pool, user.user_id).await?;

    audit::log_action(
        &state.pool,
        Some(user.user_id),
        Some(user.user_id),
        audit::AuditAction::AuthenticatorEnabled,
        serde_json::json!({}),
        None,
    )
    .await?;

    Ok(Json(Confirm2FAResponse { recovery_codes }))
}

#[derive(serde::Serialize)]
pub struct Confirm2FAResponse {
    pub recovery_codes: Vec<String>,
}

#[derive(Deserialize)]
pub struct Disable2FARequest {
    pub code: String,
}

pub async fn disable_2fa(
    State(state): State<AppState>,
    user: SessionUser,
    Json(req): Json<Disable2FARequest>,
) -> AppResult<()> {
    if !user.two_factor_enabled {
        return Err(AppError::BadRequest("2FA is not enabled".into()));
    }

    let secret = sqlx::query_scalar::<_, Option<String>>(
        "SELECT two_factor_secret FROM users WHERE id = $1",
    )
    .bind(user.user_id)
    .fetch_one(&state.pool)
    .await?
    .ok_or(AppError::BadRequest("no 2FA secret found".into()))?;

    if !totp::verify_code(&secret, &req.code) {
        return Err(AppError::BadRequest("invalid 2FA code".into()));
    }

    sqlx::query(
        "UPDATE users SET two_factor_enabled = FALSE, two_factor_secret = NULL WHERE id = $1",
    )
    .bind(user.user_id)
    .execute(&state.pool)
    .await?;

    audit::log_action(
        &state.pool,
        Some(user.user_id),
        Some(user.user_id),
        audit::AuditAction::AuthenticatorDisabled,
        serde_json::json!({}),
        None,
    )
    .await?;

    Ok(())
}

async fn generate_recovery_codes(pool: &sqlx::PgPool, user_id: Uuid) -> AppResult<Vec<String>> {
    use rand::RngCore;

    sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(pool)
        .await?;

    let mut codes = Vec::with_capacity(10);
    for _ in 0..10 {
        let mut bytes = [0u8; 5];
        rand::thread_rng().fill_bytes(&mut bytes);
        let hex: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
        let formatted = format!("{}-{}", &hex[..5], &hex[5..]);
        let hash = password::hash_password(&formatted)?;

        sqlx::query("INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)")
            .bind(user_id)
            .bind(&hash)
            .execute(pool)
            .await?;

        codes.push(formatted);
    }

    Ok(codes)
}

#[derive(serde::Serialize)]
pub struct LinkProviderResponse {
    pub authorize_url: String,
}

pub async fn link_provider(
    State(state): State<AppState>,
    user: SessionUser,
    Path(provider): Path<String>,
) -> AppResult<Json<LinkProviderResponse>> {
    use crate::auth::oauth::{build_authorize_url, generate_oauth_state};

    let oauth_state = generate_oauth_state();

    sqlx::query(
        "INSERT INTO oauth_states (state, provider, link_user_id, expires_at) VALUES ($1, $2, $3, NOW() + INTERVAL '10 minutes')",
    )
    .bind(&oauth_state)
    .bind(&provider)
    .bind(user.user_id)
    .execute(&state.pool)
    .await?;

    let authorize_url = build_authorize_url(&state.config, &provider, &oauth_state)?;

    Ok(Json(LinkProviderResponse { authorize_url }))
}

pub async fn unlink_provider(
    State(state): State<AppState>,
    user: SessionUser,
    Path(provider): Path<String>,
) -> AppResult<()> {
    let removed = queries::unlink_external_account(&state.pool, user.user_id, &provider).await?;
    if !removed {
        return Err(AppError::NotFound);
    }

    audit::log_action(
        &state.pool,
        Some(user.user_id),
        Some(user.user_id),
        audit::AuditAction::ExternalAccountUnlinked,
        serde_json::json!({ "provider": provider }),
        None,
    )
    .await?;

    Ok(())
}
