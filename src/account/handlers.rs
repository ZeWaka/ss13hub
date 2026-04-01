use axum::extract::{Path, State};
use axum::Json;
use serde::Deserialize;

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
pub struct ChangeUsernameRequest {
    pub new_username: String,
}

pub async fn change_username(
    State(state): State<AppState>,
    user: SessionUser,
    Json(req): Json<ChangeUsernameRequest>,
) -> AppResult<()> {
    let config = &state.config.auth;
    if req.new_username.len() < config.min_username_length
        || req.new_username.len() > config.max_username_length
    {
        return Err(AppError::BadRequest(format!(
            "username must be between {} and {} characters",
            config.min_username_length, config.max_username_length
        )));
    }
    if !req
        .new_username
        .chars()
        .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
    {
        return Err(AppError::BadRequest(
            "username may only contain alphanumeric characters, underscores, and hyphens".into(),
        ));
    }

    sqlx::query(
        "INSERT INTO username_history (user_id, past_name) VALUES ($1, $2)",
    )
    .bind(user.user_id)
    .bind(&user.username)
    .execute(&state.pool)
    .await?;

    sqlx::query("UPDATE users SET username = $1, last_username_change = NOW() WHERE id = $2")
        .bind(&req.new_username)
        .bind(user.user_id)
        .execute(&state.pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(ref db_err) if db_err.is_unique_violation() => {
                AppError::Conflict("username already taken".into())
            }
            other => AppError::Sqlx(other),
        })?;

    audit::log_action(
        &state.pool,
        Some(user.user_id),
        Some(user.user_id),
        audit::AuditAction::UsernameChanged,
        serde_json::json!({ "old": user.username, "new": req.new_username }),
        None,
    )
    .await?;

    Ok(())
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

    let email_sender = state.email_sender.clone();
    let new_email = req.new_email.clone();
    tokio::spawn(async move {
        let body = format!("Please confirm your new email using this token: {token}");
        if let Err(e) = email_sender
            .send_email(&new_email, "SS13Hub Email Change Confirmation", &body)
            .await
        {
            tracing::error!(error = %e, "failed to send email change confirmation");
        }
    });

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

    let hash = sqlx::query_scalar::<_, String>(
        "SELECT password_hash FROM users WHERE id = $1",
    )
    .bind(user.user_id)
    .fetch_one(&state.pool)
    .await?;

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
) -> AppResult<()> {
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

    audit::log_action(
        &state.pool,
        Some(user.user_id),
        Some(user.user_id),
        audit::AuditAction::AuthenticatorEnabled,
        serde_json::json!({}),
        None,
    )
    .await?;

    Ok(())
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

pub async fn link_provider(
    State(state): State<AppState>,
    user: SessionUser,
    Path(provider): Path<String>,
) -> AppResult<()> {
    // This endpoint is hit after the user has completed OAuth and the frontend
    // has the provider user info. For now, return a redirect to the OAuth authorize flow.
    // The full link flow would involve storing a "pending link" state.
    Err(AppError::BadRequest(
        "use /api/auth/oauth/{provider}/authorize to start the link flow".into(),
    ))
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
