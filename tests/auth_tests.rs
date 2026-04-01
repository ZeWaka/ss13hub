mod helpers;

use axum::http::StatusCode;
use serde_json::json;
use sqlx::PgPool;

use helpers::*;

#[sqlx::test(migrations = "./migrations")]
async fn register_success(pool: PgPool) {
    let app = test_app(pool);
    let (status, body) = post_json(
        &app,
        "/api/auth/register",
        json!({"username": "alice", "email": "alice@test.com", "password": "password123"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["user_id"].is_string());
}

#[sqlx::test(migrations = "./migrations")]
async fn register_duplicate_username(pool: PgPool) {
    let app = test_app(pool);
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

#[sqlx::test(migrations = "./migrations")]
async fn register_duplicate_email(pool: PgPool) {
    let app = test_app(pool);
    register_user(&app, "alice", "alice@test.com", "password123").await;

    let (status, _) = post_json(
        &app,
        "/api/auth/register",
        json!({"username": "bob", "email": "alice@test.com", "password": "password123"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[sqlx::test(migrations = "./migrations")]
async fn register_short_password(pool: PgPool) {
    let app = test_app(pool);
    let (status, body) = post_json(
        &app,
        "/api/auth/register",
        json!({"username": "alice", "email": "a@test.com", "password": "short"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().unwrap().contains("at least 8"));
}

#[sqlx::test(migrations = "./migrations")]
async fn register_invalid_username_chars(pool: PgPool) {
    let app = test_app(pool);
    let (status, _) = post_json(
        &app,
        "/api/auth/register",
        json!({"username": "bad user!", "email": "a@test.com", "password": "password123"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn register_username_too_short(pool: PgPool) {
    let app = test_app(pool);
    let (status, _) = post_json(
        &app,
        "/api/auth/register",
        json!({"username": "ab", "email": "a@test.com", "password": "password123"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn login_success(pool: PgPool) {
    let app = test_app(pool);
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

#[sqlx::test(migrations = "./migrations")]
async fn login_by_email(pool: PgPool) {
    let app = test_app(pool);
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

#[sqlx::test(migrations = "./migrations")]
async fn login_wrong_password(pool: PgPool) {
    let app = test_app(pool);
    register_user(&app, "alice", "alice@test.com", "password123").await;

    let (status, _) = post_json(
        &app,
        "/api/auth/login",
        json!({"username_or_email": "alice", "password": "wrong"}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "./migrations")]
async fn login_nonexistent_user(pool: PgPool) {
    let app = test_app(pool);
    let (status, _) = post_json(
        &app,
        "/api/auth/login",
        json!({"username_or_email": "nobody", "password": "password123"}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "./migrations")]
async fn logout_invalidates_token(pool: PgPool) {
    let app = test_app(pool);
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;

    let (status, _) = post_json_auth(&app, "/api/auth/logout", json!(null), &token).await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = get_auth(&app, "/api/account", &token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "./migrations")]
async fn access_without_auth_is_unauthorized(pool: PgPool) {
    let app = test_app(pool);
    let (status, _) = get(&app, "/api/account").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "./migrations")]
async fn access_with_bad_token_is_unauthorized(pool: PgPool) {
    let app = test_app(pool);
    let (status, _) = get_auth(&app, "/api/account", "bogus-token").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "./migrations")]
async fn forgot_password_always_200(pool: PgPool) {
    let app = test_app(pool);

    // Non-existent email — still 200
    let (status, _) = post_json(
        &app,
        "/api/auth/forgot-password",
        json!({"email": "nobody@test.com"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Existing email — also 200
    register_user(&app, "alice", "alice@test.com", "password123").await;
    let (status, _) = post_json(
        &app,
        "/api/auth/forgot-password",
        json!({"email": "alice@test.com"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[sqlx::test(migrations = "./migrations")]
async fn reset_password_flow(pool: PgPool) {
    let app = test_app(pool.clone());
    register_user(&app, "alice", "alice@test.com", "password123").await;

    post_json(
        &app,
        "/api/auth/forgot-password",
        json!({"email": "alice@test.com"}),
    )
    .await;

    // Grab the token from DB directly (since we use LogEmailSender)
    let token: String = sqlx::query_scalar(
        "SELECT token FROM password_reset_tokens ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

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

#[sqlx::test(migrations = "./migrations")]
async fn email_confirmation_flow(pool: PgPool) {
    let app = test_app(pool.clone());
    register_user(&app, "alice", "alice@test.com", "password123").await;

    let token: String = sqlx::query_scalar(
        "SELECT token FROM email_confirmation_tokens ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    let (status, _) = post_json(
        &app,
        "/api/auth/confirm-email",
        json!({"token": token}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = post_json(
        &app,
        "/api/auth/confirm-email",
        json!({"token": token}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn password_change_invalidates_old_sessions(pool: PgPool) {
    let app = test_app(pool);
    let (_uid, token) =
        register_and_login(&app, "alice", "alice@test.com", "password123").await;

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
