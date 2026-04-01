mod helpers;

use axum::http::StatusCode;
use serde_json::json;
use sqlx::PgPool;

use helpers::*;

#[sqlx::test(migrations = "./migrations")]
async fn get_profile(pool: PgPool) {
    let app = test_app(pool);
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;

    let (status, body) = get_auth(&app, "/api/account", &token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["username"], "alice");
    assert_eq!(body["user"]["email"], "alice@test.com");
    assert!(body["external_accounts"].is_array());
}

#[sqlx::test(migrations = "./migrations")]
async fn change_username(pool: PgPool) {
    let app = test_app(pool);
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;

    let (status, _) = post_json_auth(
        &app,
        "/api/account/change-username",
        json!({"new_username": "alice_renamed"}),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, body) = get_auth(&app, "/api/account", &token).await;
    assert_eq!(body["user"]["username"], "alice_renamed");
    assert!(body["user"]["last_username_change"].is_string());
}

#[sqlx::test(migrations = "./migrations")]
async fn change_username_to_taken(pool: PgPool) {
    let app = test_app(pool);
    register_and_login(&app, "alice", "alice@test.com", "password123").await;
    let (_uid, token) = register_and_login(&app, "bob", "bob@test.com", "password123").await;

    let (status, _) = post_json_auth(
        &app,
        "/api/account/change-username",
        json!({"new_username": "alice"}),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[sqlx::test(migrations = "./migrations")]
async fn change_password_wrong_current(pool: PgPool) {
    let app = test_app(pool);
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;

    let (status, _) = post_json_auth(
        &app,
        "/api/account/change-password",
        json!({"current_password": "wrong", "new_password": "newpassword456"}),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "./migrations")]
async fn enable_2fa_returns_secret(pool: PgPool) {
    let app = test_app(pool);
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;

    let (status, body) = post_json_auth(&app, "/api/account/enable-2fa", json!(null), &token).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["secret"].is_string());
    assert!(
        body["otpauth_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/")
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn enable_2fa_twice_fails(pool: PgPool) {
    let app = test_app(pool.clone());
    let (uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;

    sqlx::query(
        "UPDATE users SET two_factor_enabled = TRUE, two_factor_secret = 'JBSWY3DPEHPK3PXP' WHERE id = $1::uuid",
    )
    .bind(&uid)
    .execute(&pool)
    .await
    .unwrap();

    let (_, body) = post_json(
        &app,
        "/api/auth/login",
        json!({
            "username_or_email": "alice",
            "password": "password123",
            "totp_code": "000000"
        }),
    )
    .await;
    // This will likely fail with unauthorized since we used a fake TOTP code,
    // but that's fine — the point is testing the enable-twice guard.
    // Let's just test with the original token which still has two_factor_enabled=false in cache.
    let (status, _) = post_json_auth(&app, "/api/account/enable-2fa", json!(null), &token).await;
    // The extractor re-reads from DB, so it should see two_factor_enabled=true
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrations = "./migrations")]
async fn admin_lock_user(pool: PgPool) {
    let app = test_app(pool.clone());

    let (admin_uid, admin_token) =
        register_and_login(&app, "admin", "admin@test.com", "password123").await;
    grant_role(&pool, &admin_uid, "SysAdmin").await;

    let (target_uid, target_token) =
        register_and_login(&app, "target", "target@test.com", "password123").await;

    let (status, _) = post_json_auth(
        &app,
        &format!("/api/admin/users/{target_uid}/lock"),
        json!({"locked": true}),
        &admin_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = get_auth(&app, "/api/account", &target_token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = post_json(
        &app,
        "/api/auth/login",
        json!({"username_or_email": "target", "password": "password123"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrations = "./migrations")]
async fn admin_forbidden_without_role(pool: PgPool) {
    let app = test_app(pool);
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;

    let (status, _) = get_auth(&app, "/api/admin/users", &token).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrations = "./migrations")]
async fn admin_list_users(pool: PgPool) {
    let app = test_app(pool.clone());

    let (admin_uid, admin_token) =
        register_and_login(&app, "admin", "admin@test.com", "password123").await;
    grant_role(&pool, &admin_uid, "SysAdmin").await;

    register_user(&app, "alice", "alice@test.com", "password123").await;
    register_user(&app, "bob", "bob@test.com", "password123").await;

    let (status, body) = get_auth(&app, "/api/admin/users", &admin_token).await;
    assert_eq!(status, StatusCode::OK);
    // Should have 3 users (admin + alice + bob)
    assert_eq!(body.as_array().unwrap().len(), 3);
}

#[sqlx::test(migrations = "./migrations")]
async fn admin_search_users(pool: PgPool) {
    let app = test_app(pool.clone());

    let (admin_uid, admin_token) =
        register_and_login(&app, "admin", "admin@test.com", "password123").await;
    grant_role(&pool, &admin_uid, "SysAdmin").await;

    register_user(&app, "alice", "alice@test.com", "password123").await;
    register_user(&app, "bob", "bob@test.com", "password123").await;

    let (status, body) = get_auth(&app, "/api/admin/users?search=alice", &admin_token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().unwrap().len(), 1);
    assert_eq!(body[0]["username"], "alice");
}

#[sqlx::test(migrations = "./migrations")]
async fn admin_get_user_detail(pool: PgPool) {
    let app = test_app(pool.clone());

    let (admin_uid, admin_token) =
        register_and_login(&app, "admin", "admin@test.com", "password123").await;
    grant_role(&pool, &admin_uid, "SysAdmin").await;

    let target_uid = register_user(&app, "alice", "alice@test.com", "password123").await;

    let (status, body) = get_auth(
        &app,
        &format!("/api/admin/users/{target_uid}"),
        &admin_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["username"], "alice");
    assert!(body["roles"].is_array());
    assert!(body["external_accounts"].is_array());
    assert!(body["username_history"].is_array());
}

#[sqlx::test(migrations = "./migrations")]
async fn admin_set_notes(pool: PgPool) {
    let app = test_app(pool.clone());

    let (admin_uid, admin_token) =
        register_and_login(&app, "admin", "admin@test.com", "password123").await;
    grant_role(&pool, &admin_uid, "SysAdmin").await;

    let target_uid = register_user(&app, "alice", "alice@test.com", "password123").await;

    let (status, _) = post_json_auth(
        &app,
        &format!("/api/admin/users/{target_uid}/notes"),
        json!({"notes": "Suspicious activity observed"}),
        &admin_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, body) = get_auth(
        &app,
        &format!("/api/admin/users/{target_uid}"),
        &admin_token,
    )
    .await;
    assert_eq!(body["user"]["admin_notes"], "Suspicious activity observed");
}

#[sqlx::test(migrations = "./migrations")]
async fn admin_add_and_remove_role(pool: PgPool) {
    let app = test_app(pool.clone());

    let (admin_uid, admin_token) =
        register_and_login(&app, "admin", "admin@test.com", "password123").await;
    grant_role(&pool, &admin_uid, "SysAdmin").await;

    let target_uid = register_user(&app, "alice", "alice@test.com", "password123").await;

    let (status, _) = post_json_auth(
        &app,
        &format!("/api/admin/users/{target_uid}/roles"),
        json!({"action": "add", "role": "ServerHubAdmin"}),
        &admin_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, body) = get_auth(
        &app,
        &format!("/api/admin/users/{target_uid}"),
        &admin_token,
    )
    .await;
    let roles: Vec<&str> = body["roles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert!(roles.contains(&"ServerHubAdmin"));

    let (status, _) = post_json_auth(
        &app,
        &format!("/api/admin/users/{target_uid}/roles"),
        json!({"action": "remove", "role": "ServerHubAdmin"}),
        &admin_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, body) = get_auth(
        &app,
        &format!("/api/admin/users/{target_uid}"),
        &admin_token,
    )
    .await;
    assert!(body["roles"].as_array().unwrap().is_empty());
}

#[sqlx::test(migrations = "./migrations")]
async fn admin_audit_logs(pool: PgPool) {
    let app = test_app(pool.clone());

    let (admin_uid, admin_token) =
        register_and_login(&app, "admin", "admin@test.com", "password123").await;
    grant_role(&pool, &admin_uid, "SysAdmin").await;

    // Some activity has happened (register + login), so logs should exist
    let (status, body) = get_auth(&app, "/api/admin/audit-logs", &admin_token).await;
    assert_eq!(status, StatusCode::OK);
    let logs = body.as_array().unwrap();
    assert!(!logs.is_empty());

    let has_created = logs.iter().any(|l| l["action_type"] == "created");
    assert!(has_created);

    let has_login = logs.iter().any(|l| l["action_type"] == "login");
    assert!(has_login);
}

#[sqlx::test(migrations = "./migrations")]
async fn admin_audit_logs_by_user(pool: PgPool) {
    let app = test_app(pool.clone());

    let (admin_uid, admin_token) =
        register_and_login(&app, "admin", "admin@test.com", "password123").await;
    grant_role(&pool, &admin_uid, "SysAdmin").await;

    let target_uid = register_user(&app, "alice", "alice@test.com", "password123").await;

    let (status, body) = get_auth(
        &app,
        &format!("/api/admin/audit-logs?user_id={target_uid}"),
        &admin_token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let logs = body.as_array().unwrap();
    for log in logs {
        assert_eq!(log["target_user_id"], target_uid);
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn server_hub_admin_can_list_users(pool: PgPool) {
    let app = test_app(pool.clone());

    let (uid, token) = register_and_login(&app, "hubadmin", "hub@test.com", "password123").await;
    grant_role(&pool, &uid, "ServerHubAdmin").await;

    let (status, _) = get_auth(&app, "/api/admin/users", &token).await;
    assert_eq!(status, StatusCode::OK);
}

#[sqlx::test(migrations = "./migrations")]
async fn server_hub_admin_cannot_lock(pool: PgPool) {
    let app = test_app(pool.clone());

    let (uid, token) = register_and_login(&app, "hubadmin", "hub@test.com", "password123").await;
    grant_role(&pool, &uid, "ServerHubAdmin").await;

    let target_uid = register_user(&app, "alice", "alice@test.com", "password123").await;

    let (status, _) = post_json_auth(
        &app,
        &format!("/api/admin/users/{target_uid}/lock"),
        json!({"locked": true}),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}
