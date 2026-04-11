mod helpers;

use axum::http::StatusCode;
use mongodb::bson::doc;
use serde_json::json;
use totp_rs::{Algorithm, Secret, TOTP};

use helpers::*;
use ss13hub::db;

/// Generate a valid TOTP code from a base32 secret.
fn generate_totp_code(secret_b32: &str) -> String {
    let secret = Secret::Encoded(secret_b32.to_string()).to_bytes().unwrap();
    let totp = TOTP::new(Algorithm::SHA1, 6, 1, 30, secret, None, String::new()).unwrap();
    totp.generate_current().unwrap()
}

#[tokio::test]
async fn register_success() {
    let (app, _db) = test_app().await;
    let (status, body) = post_json(
        &app,
        "/api/auth/register",
        json!({"username": "alice", "email": "alice@test.com", "password": "password123"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["user_id"].is_string());
}

#[tokio::test]
async fn register_duplicate_username() {
    let (app, _db) = test_app().await;
    register_user(&app, "alice", "alice@test.com", "password123").await;

    let (status, body) = post_json(
        &app,
        "/api/auth/register",
        json!({"username": "alice", "email": "other@test.com", "password": "password123"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body["error"].as_str().unwrap().contains("already taken"));
}

#[tokio::test]
async fn register_duplicate_email() {
    let (app, _db) = test_app().await;
    register_user(&app, "alice", "alice@test.com", "password123").await;

    let (status, _) = post_json(
        &app,
        "/api/auth/register",
        json!({"username": "bob", "email": "alice@test.com", "password": "password123"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn register_short_password() {
    let (app, _db) = test_app().await;
    let (status, body) = post_json(
        &app,
        "/api/auth/register",
        json!({"username": "alice", "email": "a@test.com", "password": "short"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().unwrap().contains("at least 8"));
}

#[tokio::test]
async fn register_invalid_username_chars() {
    let (app, _db) = test_app().await;
    let (status, _) = post_json(
        &app,
        "/api/auth/register",
        json!({"username": "bad user!", "email": "a@test.com", "password": "password123"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn register_username_too_short() {
    let (app, _db) = test_app().await;
    let (status, _) = post_json(
        &app,
        "/api/auth/register",
        json!({"username": "ab", "email": "a@test.com", "password": "password123"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn login_success() {
    let (app, _db) = test_app().await;
    register_user(&app, "alice", "alice@test.com", "password123").await;

    let (status, body) = post_json(
        &app,
        "/api/auth/login",
        json!({"username_or_email": "alice", "password": "password123"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["token"].is_string());
    assert!(body["user_id"].is_string());
    assert_eq!(body["username"], "alice");
    assert!(body["expire_time"].is_string());
}

#[tokio::test]
async fn login_by_email() {
    let (app, _db) = test_app().await;
    register_user(&app, "alice", "alice@test.com", "password123").await;

    let (status, body) = post_json(
        &app,
        "/api/auth/login",
        json!({"username_or_email": "alice@test.com", "password": "password123"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["username"], "alice");
}

#[tokio::test]
async fn login_wrong_password() {
    let (app, _db) = test_app().await;
    register_user(&app, "alice", "alice@test.com", "password123").await;

    let (status, _) = post_json(
        &app,
        "/api/auth/login",
        json!({"username_or_email": "alice", "password": "wrong"}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn login_nonexistent_user() {
    let (app, _db) = test_app().await;
    let (status, _) = post_json(
        &app,
        "/api/auth/login",
        json!({"username_or_email": "nobody", "password": "password123"}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn logout_invalidates_token() {
    let (app, _db) = test_app().await;
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;

    let (status, _) = post_json_auth(&app, "/api/auth/logout", json!(null), &token).await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = get_auth(&app, "/api/account", &token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn access_without_auth_is_unauthorized() {
    let (app, _db) = test_app().await;
    let (status, _) = get(&app, "/api/account").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn access_with_bad_token_is_unauthorized() {
    let (app, _db) = test_app().await;
    let (status, _) = get_auth(&app, "/api/account", "bogus-token").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn forgot_password_always_200() {
    let (app, _db) = test_app().await;

    let (status, _) = post_json(
        &app,
        "/api/auth/forgot-password",
        json!({"email": "nobody@test.com"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    register_user(&app, "alice", "alice@test.com", "password123").await;
    let (status, _) = post_json(
        &app,
        "/api/auth/forgot-password",
        json!({"email": "alice@test.com"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn reset_password_flow() {
    let (app, database) = test_app().await;
    register_user(&app, "alice", "alice@test.com", "password123").await;

    post_json(
        &app,
        "/api/auth/forgot-password",
        json!({"email": "alice@test.com"}),
    )
    .await;

    // Grab the token from DB directly (since we use LogEmailSender)
    let token_doc = db::password_reset_tokens(&database)
        .find_one(doc! {})
        .await
        .unwrap()
        .unwrap();
    let token = token_doc.token;

    let (status, _) = post_json(
        &app,
        "/api/auth/reset-password",
        json!({"token": token, "new_password": "newpassword456"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = post_json(
        &app,
        "/api/auth/login",
        json!({"username_or_email": "alice", "password": "password123"}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = post_json(
        &app,
        "/api/auth/login",
        json!({"username_or_email": "alice", "password": "newpassword456"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn email_confirmation_flow() {
    let (app, database) = test_app().await;
    register_user(&app, "alice", "alice@test.com", "password123").await;

    let token_doc = db::email_confirmation_tokens(&database)
        .find_one(doc! {})
        .await
        .unwrap()
        .unwrap();
    let token = token_doc.token;

    let (status, _) = post_json(&app, "/api/auth/confirm-email", json!({"token": token})).await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = post_json(&app, "/api/auth/confirm-email", json!({"token": token})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn password_change_invalidates_old_sessions() {
    let (app, _db) = test_app().await;
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;

    let (status, _) = post_json_auth(
        &app,
        "/api/account/change-password",
        json!({"current_password": "password123", "new_password": "newpassword456"}),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = get_auth(&app, "/api/account", &token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = post_json(
        &app,
        "/api/auth/login",
        json!({"username_or_email": "alice", "password": "newpassword456"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

async fn enable_2fa_for_user(app: &axum::Router, token: &str) -> Vec<String> {
    let (status, body) = post_json_auth(app, "/api/account/enable-2fa", json!(null), token).await;
    assert_eq!(status, StatusCode::OK, "enable-2fa body: {body}");
    let secret = body["secret"].as_str().unwrap();
    let code = generate_totp_code(secret);

    let (status, body) = post_json_auth(
        app,
        "/api/account/confirm-2fa",
        json!({ "code": code }),
        token,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "confirm-2fa body: {body}");

    body["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn two_factor_confirm_returns_recovery_codes() {
    let (app, _db) = test_app().await;
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;

    let codes = enable_2fa_for_user(&app, &token).await;
    assert_eq!(codes.len(), 10);
    for code in &codes {
        assert_eq!(code.len(), 11, "unexpected code format: {code}");
        assert_eq!(code.chars().nth(5), Some('-'));
    }
}

#[tokio::test]
async fn login_with_2fa_requires_code() {
    let (app, _db) = test_app().await;
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;
    enable_2fa_for_user(&app, &token).await;

    let (status, body) = post_json(
        &app,
        "/api/auth/login",
        json!({"username_or_email": "alice", "password": "password123"}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["requires_2fa"], true);
}

#[tokio::test]
async fn login_with_recovery_code() {
    let (app, _db) = test_app().await;
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;
    let codes = enable_2fa_for_user(&app, &token).await;

    let (status, body) = post_json(
        &app,
        "/api/auth/login",
        json!({
            "username_or_email": "alice",
            "password": "password123",
            "recovery_code": codes[0],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["token"].is_string());
}

#[tokio::test]
async fn recovery_code_is_single_use() {
    let (app, _db) = test_app().await;
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;
    let codes = enable_2fa_for_user(&app, &token).await;
    let code = &codes[0];

    let (status, _) = post_json(
        &app,
        "/api/auth/login",
        json!({
            "username_or_email": "alice",
            "password": "password123",
            "recovery_code": code,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = post_json(
        &app,
        "/api/auth/login",
        json!({
            "username_or_email": "alice",
            "password": "password123",
            "recovery_code": code,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn invalid_recovery_code_rejected() {
    let (app, _db) = test_app().await;
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;
    enable_2fa_for_user(&app, &token).await;

    let (status, _) = post_json(
        &app,
        "/api/auth/login",
        json!({
            "username_or_email": "alice",
            "password": "password123",
            "recovery_code": "bogus-codes",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn oauth_callback_rejects_invalid_state() {
    let (app, _db) = test_app().await;

    let (status, body) = get(
        &app,
        "/api/auth/oauth/discord/callback?code=test&state=bogus",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("invalid or expired")
    );
}
