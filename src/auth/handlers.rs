use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::audit;
use crate::auth::extractors::SessionUser;
use crate::auth::{password, session};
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
        .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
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

    let user_id = sqlx::query_scalar::<_, Uuid>(
        r#"
        INSERT INTO users (username, email, password_hash)
        VALUES ($1, $2, $3)
        RETURNING id
        "#,
    )
    .bind(&req.username)
    .bind(&req.email)
    .bind(&password_hash)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db_err) if db_err.is_unique_violation() => {
            AppError::Conflict("username or email already taken".into())
        }
        other => AppError::Sqlx(other),
    })?;

    let token = generate_random_token();
    sqlx::query(
        r#"
        INSERT INTO email_confirmation_tokens (user_id, token, expires_at)
        VALUES ($1, $2, NOW() + INTERVAL '24 hours')
        "#,
    )
    .bind(user_id)
    .bind(&token)
    .execute(&state.pool)
    .await?;

    let public_url = &state.config.server.public_url;
    let confirm_url = format!("{public_url}/confirm-email?token={token}");
    let body = format!(
        "Welcome to SS13Hub!<br><br>\
         Please confirm your email by clicking the link below:<br>\
         <a href=\"{confirm_url}\">{confirm_url}</a>"
    );
    state.email_queue.send(
        req.email.clone(),
        "Confirm your SS13Hub account".into(),
        body,
    );

    audit::log_action(
        &state.pool,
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
    let user = sqlx::query_as::<_, UserAuthRow>(
        r#"
        SELECT id, username, email, password_hash, email_confirmed,
               two_factor_enabled, two_factor_secret, admin_locked
        FROM users
        WHERE username = $1 OR email = $1
        "#,
    )
    .bind(&req.username_or_email)
    .fetch_optional(&state.pool)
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
            consume_recovery_code(&state.pool, user.id, recovery_code).await?;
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

    let (token, expire_time) = session::create_session(
        &state.pool,
        user.id,
        state.config.auth.session_lifetime_days,
    )
    .await?;

    audit::log_action(
        &state.pool,
        Some(user.id),
        Some(user.id),
        audit::AuditAction::Login,
        serde_json::json!({}),
        None, // TODO: extract IP from request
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
    session::invalidate_session(&state.pool, &user.token).await?;
    Ok(())
}

pub async fn refresh(
    State(state): State<AppState>,
    user: SessionUser,
) -> AppResult<Json<LoginResponse>> {
    let (token, expire_time) = session::refresh_session(
        &state.pool,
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
    let roles = sqlx::query_scalar::<_, String>(
        r#"
        SELECT r.name FROM user_roles ur
        JOIN roles r ON r.id = ur.role_id
        WHERE ur.user_id = $1
        "#,
    )
    .bind(user.user_id)
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(AuthMeResponse {
        user_id: user.user_id,
        username: user.username,
        email: user.email,
        email_confirmed: user.email_confirmed,
        two_factor_enabled: user.two_factor_enabled,
        roles,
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
    let row = sqlx::query_as::<_, TokenRow>(
        r#"
        SELECT id, user_id, new_email, consumed
        FROM email_confirmation_tokens
        WHERE token = $1 AND expires_at > NOW()
        "#,
    )
    .bind(&req.token)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::BadRequest("invalid or expired token".into()))?;

    if row.consumed {
        return Err(AppError::BadRequest("token already used".into()));
    }

    sqlx::query("UPDATE email_confirmation_tokens SET consumed = TRUE WHERE id = $1")
        .bind(row.id)
        .execute(&state.pool)
        .await?;

    if let Some(new_email) = row.new_email {
        sqlx::query("UPDATE users SET email = $1 WHERE id = $2")
            .bind(&new_email)
            .execute(&state.pool)
            .await?;
        audit::log_action(
            &state.pool,
            Some(row.user_id),
            None,
            audit::AuditAction::EmailChanged,
            serde_json::json!({ "new_email": new_email }),
            None,
        )
        .await?;
    } else {
        sqlx::query("UPDATE users SET email_confirmed = TRUE WHERE id = $1")
            .bind(row.user_id)
            .execute(&state.pool)
            .await?;
        audit::log_action(
            &state.pool,
            Some(row.user_id),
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
    let user = sqlx::query_scalar::<_, Uuid>("SELECT id FROM users WHERE email = $1")
        .bind(&req.email)
        .fetch_optional(&state.pool)
        .await?;

    if let Some(user_id) = user {
        let token = generate_random_token();
        sqlx::query(
            r#"
            INSERT INTO password_reset_tokens (user_id, token, expires_at)
            VALUES ($1, $2, NOW() + INTERVAL '1 hour')
            "#,
        )
        .bind(user_id)
        .bind(&token)
        .execute(&state.pool)
        .await?;

        let public_url = &state.config.server.public_url;
        let reset_url = format!("{public_url}/reset-password?token={token}");
        let body = format!(
            "A password reset was requested for your SS13Hub account.<br><br>\
             Click the link below to reset your password:<br>\
             <a href=\"{reset_url}\">{reset_url}</a><br><br>\
             If you did not request this, you can ignore this email."
        );
        state
            .email_queue
            .send(req.email.clone(), "SS13Hub Password Reset".into(), body);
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

    let row = sqlx::query_as::<_, PasswordResetRow>(
        r#"
        SELECT id, user_id, consumed
        FROM password_reset_tokens
        WHERE token = $1 AND expires_at > NOW()
        "#,
    )
    .bind(&req.token)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::BadRequest("invalid or expired token".into()))?;

    if row.consumed {
        return Err(AppError::BadRequest("token already used".into()));
    }

    let password_hash = password::hash_password(&req.new_password)?;

    sqlx::query("UPDATE password_reset_tokens SET consumed = TRUE WHERE id = $1")
        .bind(row.id)
        .execute(&state.pool)
        .await?;

    sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
        .bind(&password_hash)
        .bind(row.user_id)
        .execute(&state.pool)
        .await?;

    session::rotate_security_stamp(&state.pool, row.user_id).await?;

    audit::log_action(
        &state.pool,
        Some(row.user_id),
        None,
        audit::AuditAction::PasswordChanged,
        serde_json::json!({}),
        None,
    )
    .await?;

    Ok(())
}

async fn consume_recovery_code(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    code: &str,
) -> AppResult<()> {
    let rows = sqlx::query_as::<_, RecoveryCodeRow>(
        "SELECT id, code_hash FROM recovery_codes WHERE user_id = $1 AND used = FALSE",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;

    for row in rows {
        if password::verify_password(code, &row.code_hash) {
            sqlx::query("UPDATE recovery_codes SET used = TRUE WHERE id = $1")
                .bind(row.id)
                .execute(pool)
                .await?;
            return Ok(());
        }
    }

    Err(AppError::Unauthorized)
}

#[derive(sqlx::FromRow)]
struct RecoveryCodeRow {
    id: i64,
    code_hash: String,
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

#[derive(sqlx::FromRow)]
struct UserAuthRow {
    id: Uuid,
    username: String,
    #[allow(dead_code)]
    email: String,
    password_hash: Option<String>,
    email_confirmed: bool,
    two_factor_enabled: bool,
    two_factor_secret: Option<String>,
    admin_locked: bool,
}

#[derive(sqlx::FromRow)]
struct TokenRow {
    id: i64,
    user_id: Uuid,
    new_email: Option<String>,
    consumed: bool,
}

#[derive(sqlx::FromRow)]
struct PasswordResetRow {
    id: i64,
    user_id: Uuid,
    consumed: bool,
}
