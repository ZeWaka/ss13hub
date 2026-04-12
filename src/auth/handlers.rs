use axum::Json;
use axum::extract::State;
use chrono::{Duration, Utc};
use mongodb::Database;
use mongodb::bson::doc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::audit;
use crate::auth::extractors::SessionUser;
use crate::auth::{password, session};
use crate::db::{self, EmailConfirmationTokenDoc, PasswordResetTokenDoc, UserDoc};
use crate::error::{AppError, AppResult};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct RegisterRequest {
    pub username: String,
    pub email: String,
    pub password: String,
    pub captcha_token: Option<String>,
}

#[derive(Serialize)]
pub struct RegisterResponse {
    pub user_id: Uuid,
}

pub async fn register(
    State(state): State<AppState>,
    Json(req): Json<RegisterRequest>,
) -> AppResult<Json<RegisterResponse>> {
    tracing::info!(username = %req.username, email = %req.email, "register request");

    if let Some(ref hcaptcha) = state.config.hcaptcha {
        let token = req
            .captcha_token
            .as_deref()
            .ok_or_else(|| AppError::BadRequest("captcha token is required".into()))?;
        verify_hcaptcha(&hcaptcha.secret_key, token).await?;
    }

    let config = &state.config.auth;

    if req.username.len() < config.min_username_length
        || req.username.len() > config.max_username_length
    {
        return Err(AppError::BadRequest(format!(
            "username must be between {} and {} characters",
            config.min_username_length, config.max_username_length
        )));
    }
    if !req
        .username
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(AppError::BadRequest(
            "username may only contain alphanumeric characters, underscores, and hyphens".into(),
        ));
    }

    if req.password.len() < config.min_password_length {
        return Err(AppError::BadRequest(format!(
            "password must be at least {} characters",
            config.min_password_length
        )));
    }

    if !req.email.contains('@') || !req.email.contains('.') {
        return Err(AppError::BadRequest("invalid email address".into()));
    }

    let password_hash = password::hash_password(&req.password)?;
    let user_id = Uuid::new_v4();

    let user = UserDoc {
        id: user_id,
        username: req.username.clone(),
        email: req.email.clone(),
        password_hash: Some(password_hash),
        email_confirmed: false,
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

    db::users(&state.db).insert_one(user).await.map_err(|e| {
        if crate::error::is_duplicate_key(&e) {
            AppError::Conflict("username or email already taken".into())
        } else {
            AppError::Mongo(e)
        }
    })?;

    let token = generate_random_token();
    db::email_confirmation_tokens(&state.db)
        .insert_one(EmailConfirmationTokenDoc {
            id: None,
            user_id,
            token: token.clone(),
            new_email: None,
            expires_at: Utc::now() + Duration::hours(24),
            consumed: false,
        })
        .await?;

    let public_url = &state.config.server.public_url;
    let confirm_url = format!("{public_url}/confirm-email?token={token}");
    let body = format!(
        "Welcome to SS13Hub!<br><br>\
         Please confirm your email by clicking the link below:<br>\
         <a href=\"{confirm_url}\">{confirm_url}</a>"
    );
    if let Err(e) = state
        .email_sender
        .send_email(&req.email, "Confirm your SS13Hub account", &body)
        .await
    {
        tracing::error!(to = %req.email, error = %e, "failed to send confirmation email");
    }

    audit::log_action(
        &state.db,
        Some(user_id),
        None,
        audit::AuditAction::Created,
        serde_json::json!({ "username": req.username }),
        None,
    )
    .await?;

    Ok(Json(RegisterResponse { user_id }))
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username_or_email: String,
    pub password: String,
    pub totp_code: Option<String>,
    pub recovery_code: Option<String>,
}

#[derive(Serialize)]
pub struct LoginResponse {
    pub token: String,
    pub expire_time: chrono::DateTime<chrono::Utc>,
    pub user_id: Uuid,
    pub username: String,
}

pub async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> AppResult<Json<LoginResponse>> {
    tracing::info!(user = %req.username_or_email, "login attempt");
    let user = db::users(&state.db)
        .find_one(doc! {
            "$or": [
                { "username": &req.username_or_email },
                { "email": &req.username_or_email },
            ],
        })
        .await?
        .ok_or(AppError::Unauthorized)?;

    if user.admin_locked {
        return Err(AppError::Forbidden);
    }

    let password_hash = user.password_hash.as_deref().ok_or(AppError::BadRequest(
        "this account has no password — log in via an external provider, or use password reset to set one".into(),
    ))?;
    if !password::verify_password(&req.password, password_hash) {
        return Err(AppError::Unauthorized);
    }

    if user.two_factor_enabled {
        if let Some(ref recovery_code) = req.recovery_code {
            consume_recovery_code(&state.db, user.id, recovery_code).await?;
        } else {
            let code = req.totp_code.as_deref().ok_or(AppError::Requires2FA)?;
            let secret = user
                .two_factor_secret
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("2FA enabled but no secret stored"))?;
            if !super::totp::verify_code(secret, code) {
                return Err(AppError::Unauthorized);
            }
        }
    }

    if state.config.auth.require_email_confirmation && !user.email_confirmed {
        return Err(AppError::BadRequest("email not confirmed".into()));
    }

    let (token, expire_time) =
        session::create_session(&state.db, user.id, state.config.auth.session_lifetime_days)
            .await?;

    audit::log_action(
        &state.db,
        Some(user.id),
        Some(user.id),
        audit::AuditAction::Login,
        serde_json::json!({}),
        None,
    )
    .await?;

    tracing::info!(user = %user.username, user_id = %user.id, "login success");

    Ok(Json(LoginResponse {
        token,
        expire_time,
        user_id: user.id,
        username: user.username,
    }))
}

pub async fn logout(State(state): State<AppState>, user: SessionUser) -> AppResult<()> {
    tracing::info!(user = %user.username, "logout");
    session::invalidate_session(&state.db, &user.token).await?;
    Ok(())
}

pub async fn refresh(
    State(state): State<AppState>,
    user: SessionUser,
) -> AppResult<Json<LoginResponse>> {
    let (token, expire_time) = session::refresh_session(
        &state.db,
        &user.token,
        state.config.auth.session_lifetime_days,
    )
    .await?;

    Ok(Json(LoginResponse {
        token,
        expire_time,
        user_id: user.user_id,
        username: user.username,
    }))
}

// -- Auth Me (for SPA) --

#[derive(Serialize)]
pub struct AuthMeResponse {
    pub user_id: Uuid,
    pub username: String,
    pub email: String,
    pub email_confirmed: bool,
    pub two_factor_enabled: bool,
    pub roles: Vec<String>,
}

pub async fn auth_me(
    State(state): State<AppState>,
    user: SessionUser,
) -> AppResult<Json<AuthMeResponse>> {
    let user_doc = db::users(&state.db)
        .find_one(doc! { "_id": user.user_id })
        .await?
        .ok_or(AppError::Unauthorized)?;

    Ok(Json(AuthMeResponse {
        user_id: user.user_id,
        username: user.username,
        email: user.email,
        email_confirmed: user.email_confirmed,
        two_factor_enabled: user.two_factor_enabled,
        roles: user_doc.roles,
    }))
}

#[derive(Deserialize)]
pub struct ConfirmEmailRequest {
    pub token: String,
}

pub async fn confirm_email(
    State(state): State<AppState>,
    Json(req): Json<ConfirmEmailRequest>,
) -> AppResult<()> {
    let tokens = db::email_confirmation_tokens(&state.db);
    let token_doc = tokens
        .find_one(doc! {
            "token": &req.token,
            "expires_at": { "$gt": mongodb::bson::DateTime::from_chrono(Utc::now()) },
        })
        .await?
        .ok_or(AppError::BadRequest("invalid or expired token".into()))?;

    if token_doc.consumed {
        return Err(AppError::BadRequest("token already used".into()));
    }

    tokens
        .update_one(
            doc! { "_id": token_doc.id },
            doc! { "$set": { "consumed": true } },
        )
        .await?;

    if let Some(new_email) = token_doc.new_email {
        db::users(&state.db)
            .update_one(
                doc! { "_id": token_doc.user_id },
                doc! { "$set": { "email": &new_email } },
            )
            .await?;
        audit::log_action(
            &state.db,
            Some(token_doc.user_id),
            None,
            audit::AuditAction::EmailChanged,
            serde_json::json!({ "new_email": new_email }),
            None,
        )
        .await?;
    } else {
        db::users(&state.db)
            .update_one(
                doc! { "_id": token_doc.user_id },
                doc! { "$set": { "email_confirmed": true } },
            )
            .await?;
        audit::log_action(
            &state.db,
            Some(token_doc.user_id),
            None,
            audit::AuditAction::EmailConfirmed,
            serde_json::json!({}),
            None,
        )
        .await?;
    }

    Ok(())
}

#[derive(Deserialize)]
pub struct ForgotPasswordRequest {
    pub email: String,
}

pub async fn forgot_password(
    State(state): State<AppState>,
    Json(req): Json<ForgotPasswordRequest>,
) -> AppResult<()> {
    // Always return 200 to avoid leaking email existence
    let user = db::users(&state.db)
        .find_one(doc! { "email": &req.email })
        .await?;

    if let Some(user) = user {
        let token = generate_random_token();
        db::password_reset_tokens(&state.db)
            .insert_one(PasswordResetTokenDoc {
                id: None,
                user_id: user.id,
                token: token.clone(),
                expires_at: Utc::now() + Duration::hours(1),
                consumed: false,
            })
            .await?;

        let public_url = &state.config.server.public_url;
        let reset_url = format!("{public_url}/reset-password?token={token}");
        let body = format!(
            "A password reset was requested for your SS13Hub account.<br><br>\
             Click the link below to reset your password:<br>\
             <a href=\"{reset_url}\">{reset_url}</a><br><br>\
             If you did not request this, you can ignore this email."
        );
        if let Err(e) = state
            .email_sender
            .send_email(&req.email, "SS13Hub Password Reset", &body)
            .await
        {
            tracing::error!(to = %req.email, error = %e, "failed to send password reset email");
        }
    }

    Ok(())
}

#[derive(Deserialize)]
pub struct ResetPasswordRequest {
    pub token: String,
    pub new_password: String,
}

pub async fn reset_password(
    State(state): State<AppState>,
    Json(req): Json<ResetPasswordRequest>,
) -> AppResult<()> {
    if req.new_password.len() < state.config.auth.min_password_length {
        return Err(AppError::BadRequest(format!(
            "password must be at least {} characters",
            state.config.auth.min_password_length
        )));
    }

    let tokens = db::password_reset_tokens(&state.db);
    let token_doc = tokens
        .find_one(doc! {
            "token": &req.token,
            "expires_at": { "$gt": mongodb::bson::DateTime::from_chrono(Utc::now()) },
        })
        .await?
        .ok_or(AppError::BadRequest("invalid or expired token".into()))?;

    if token_doc.consumed {
        return Err(AppError::BadRequest("token already used".into()));
    }

    let password_hash = password::hash_password(&req.new_password)?;

    tokens
        .update_one(
            doc! { "_id": token_doc.id },
            doc! { "$set": { "consumed": true } },
        )
        .await?;

    db::users(&state.db)
        .update_one(
            doc! { "_id": token_doc.user_id },
            doc! { "$set": { "password_hash": password_hash } },
        )
        .await?;

    session::rotate_security_stamp(&state.db, token_doc.user_id).await?;

    audit::log_action(
        &state.db,
        Some(token_doc.user_id),
        None,
        audit::AuditAction::PasswordChanged,
        serde_json::json!({}),
        None,
    )
    .await?;

    Ok(())
}

async fn consume_recovery_code(db: &Database, user_id: Uuid, code: &str) -> AppResult<()> {
    let user = db::users(db)
        .find_one(doc! { "_id": user_id })
        .await?
        .ok_or(AppError::Unauthorized)?;

    for (idx, entry) in user.recovery_codes.iter().enumerate() {
        if !entry.used && password::verify_password(code, &entry.code_hash) {
            let path = format!("recovery_codes.{idx}.used");
            db::users(db)
                .update_one(doc! { "_id": user_id }, doc! { "$set": { path: true } })
                .await?;
            return Ok(());
        }
    }

    Err(AppError::Unauthorized)
}

async fn verify_hcaptcha(secret: &str, token: &str) -> AppResult<()> {
    #[derive(Deserialize)]
    struct HcaptchaResponse {
        success: bool,
    }

    let resp: HcaptchaResponse = reqwest::Client::new()
        .post("https://api.hcaptcha.com/siteverify")
        .form(&[("secret", secret), ("response", token)])
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("captcha verification failed: {e}")))?
        .json()
        .await
        .map_err(|e| AppError::BadRequest(format!("captcha verification failed: {e}")))?;

    if !resp.success {
        return Err(AppError::BadRequest("captcha verification failed".into()));
    }

    Ok(())
}

fn generate_random_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 48];
    rand::thread_rng().fill_bytes(&mut bytes);
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
}
