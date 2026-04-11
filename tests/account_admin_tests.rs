mod helpers;

use axum::http::StatusCode;
use mongodb::bson::doc;
use serde_json::json;

use helpers::*;
use ss13hub::db;

#[tokio::test]
async fn get_profile() {
    let (app, _db) = test_app().await;
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;

    let (status, body) = get_auth(&app, "/api/account", &token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"]["username"], "alice");
    assert_eq!(body["user"]["email"], "alice@test.com");
    assert!(body["external_accounts"].is_array());
}

#[tokio::test]
async fn change_password_wrong_current() {
    let (app, _db) = test_app().await;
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

#[tokio::test]
async fn enable_2fa_returns_secret() {
    let (app, _db) = test_app().await;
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

#[tokio::test]
async fn enable_2fa_twice_fails() {
    let (app, database) = test_app().await;
    let (uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;

    let user_uuid: uuid::Uuid = uid.parse().unwrap();
    db::users(&database)
        .update_one(
            doc! { "_id": user_uuid },
            doc! { "$set": {
                "two_factor_enabled": true,
                "two_factor_secret": "JBSWY3DPEHPK3PXP",
            } },
        )
        .await
        .unwrap();

    let (status, _) = post_json_auth(&app, "/api/account/enable-2fa", json!(null), &token).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn admin_lock_user() {
    let (app, database) = test_app().await;

    let (admin_uid, admin_token) =
        register_and_login(&app, "admin", "admin@test.com", "password123").await;
    grant_role(&database, &admin_uid, "SysAdmin").await;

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

#[tokio::test]
async fn admin_forbidden_without_role() {
    let (app, _db) = test_app().await;
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;

    let (status, _) = get_auth(&app, "/api/admin/users", &token).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_list_users() {
    let (app, database) = test_app().await;

    let (admin_uid, admin_token) =
        register_and_login(&app, "admin", "admin@test.com", "password123").await;
    grant_role(&database, &admin_uid, "SysAdmin").await;

    register_user(&app, "alice", "alice@test.com", "password123").await;
    register_user(&app, "bob", "bob@test.com", "password123").await;

    let (status, body) = get_auth(&app, "/api/admin/users", &admin_token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn admin_search_users() {
    let (app, database) = test_app().await;

    let (admin_uid, admin_token) =
        register_and_login(&app, "admin", "admin@test.com", "password123").await;
    grant_role(&database, &admin_uid, "SysAdmin").await;

    register_user(&app, "alice", "alice@test.com", "password123").await;
    register_user(&app, "bob", "bob@test.com", "password123").await;

    let (status, body) = get_auth(&app, "/api/admin/users?search=alice", &admin_token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().unwrap().len(), 1);
    assert_eq!(body[0]["username"], "alice");
}

#[tokio::test]
async fn admin_get_user_detail() {
    let (app, database) = test_app().await;

    let (admin_uid, admin_token) =
        register_and_login(&app, "admin", "admin@test.com", "password123").await;
    grant_role(&database, &admin_uid, "SysAdmin").await;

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

#[tokio::test]
async fn admin_set_notes() {
    let (app, database) = test_app().await;

    let (admin_uid, admin_token) =
        register_and_login(&app, "admin", "admin@test.com", "password123").await;
    grant_role(&database, &admin_uid, "SysAdmin").await;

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

#[tokio::test]
async fn admin_add_and_remove_role() {
    let (app, database) = test_app().await;

    let (admin_uid, admin_token) =
        register_and_login(&app, "admin", "admin@test.com", "password123").await;
    grant_role(&database, &admin_uid, "SysAdmin").await;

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

#[tokio::test]
async fn admin_audit_logs() {
    let (app, database) = test_app().await;

    let (admin_uid, admin_token) =
        register_and_login(&app, "admin", "admin@test.com", "password123").await;
    grant_role(&database, &admin_uid, "SysAdmin").await;

    let (status, body) = get_auth(&app, "/api/admin/audit-logs", &admin_token).await;
    assert_eq!(status, StatusCode::OK);
    let logs = body.as_array().unwrap();
    assert!(!logs.is_empty());

    let has_created = logs.iter().any(|l| l["action_type"] == "created");
    assert!(has_created);

    let has_login = logs.iter().any(|l| l["action_type"] == "login");
    assert!(has_login);
}

#[tokio::test]
async fn admin_audit_logs_by_user() {
    let (app, database) = test_app().await;

    let (admin_uid, admin_token) =
        register_and_login(&app, "admin", "admin@test.com", "password123").await;
    grant_role(&database, &admin_uid, "SysAdmin").await;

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

#[tokio::test]
async fn server_hub_admin_can_list_users() {
    let (app, database) = test_app().await;

    let (uid, token) = register_and_login(&app, "hubadmin", "hub@test.com", "password123").await;
    grant_role(&database, &uid, "ServerHubAdmin").await;

    let (status, _) = get_auth(&app, "/api/admin/users", &token).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn server_hub_admin_cannot_lock() {
    let (app, database) = test_app().await;

    let (uid, token) = register_and_login(&app, "hubadmin", "hub@test.com", "password123").await;
    grant_role(&database, &uid, "ServerHubAdmin").await;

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
