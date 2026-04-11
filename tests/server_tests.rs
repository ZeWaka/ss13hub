mod helpers;

use axum::http::StatusCode;
use chrono::Utc;
use mongodb::bson::doc;
use serde_json::json;

use helpers::*;
use ss13hub::db::{self, ExternalAccountDoc};

#[tokio::test]
async fn join_and_authenticate() {
    let (app, database) = test_app().await;
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;

    let server_id = insert_test_server(&database, 1337).await;

    let (status, body) = post_json_auth(
        &app,
        "/api/session/join",
        json!({"server_id": server_id}),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let auth_ticket = body["auth_ticket"].as_str().unwrap();

    let (status, body) = post_json(
        &app,
        "/api/server/authenticate",
        json!({"auth_ticket": auth_ticket, "server_id": server_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["username"], "alice");
}

#[tokio::test]
async fn ticket_reuse_rejected() {
    let (app, database) = test_app().await;
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;
    let server_id = insert_test_server(&database, 1337).await;

    let (_, body) = post_json_auth(
        &app,
        "/api/session/join",
        json!({"server_id": server_id}),
        &token,
    )
    .await;
    let ticket = body["auth_ticket"].as_str().unwrap();

    let (status, _) = post_json(
        &app,
        "/api/server/authenticate",
        json!({"auth_ticket": ticket, "server_id": server_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = post_json(
        &app,
        "/api/server/authenticate",
        json!({"auth_ticket": ticket, "server_id": server_id}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn ticket_wrong_server_id() {
    let (app, database) = test_app().await;
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;
    let server_id = insert_test_server(&database, 1337).await;

    let (_, body) = post_json_auth(
        &app,
        "/api/session/join",
        json!({"server_id": server_id}),
        &token,
    )
    .await;
    let ticket = body["auth_ticket"].as_str().unwrap();

    let (status, _) = post_json(
        &app,
        "/api/server/authenticate",
        json!({
            "auth_ticket": ticket,
            "server_id": "00000000-0000-0000-0000-000000000000"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn ticket_bogus_rejected() {
    let (app, database) = test_app().await;
    let server_id = insert_test_server(&database, 1337).await;

    let (status, _) = post_json(
        &app,
        "/api/server/authenticate",
        json!({"auth_ticket": "totally-fake-ticket", "server_id": server_id}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn join_nonexistent_server() {
    let (app, _db) = test_app().await;
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;

    let (status, _) = post_json_auth(
        &app,
        "/api/session/join",
        json!({"server_id": "00000000-0000-0000-0000-000000000000"}),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn authenticate_with_linked_byond_account() {
    let (app, database) = test_app().await;
    let (uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;
    let server_id = insert_test_server(&database, 1337).await;

    let user_uuid: uuid::Uuid = uid.parse().unwrap();
    db::external_accounts(&database)
        .insert_one(ExternalAccountDoc {
            id: None,
            user_id: user_uuid,
            provider: "bab".into(),
            provider_user_id: "aliceckey".into(),
            provider_username: Some("AliceCkey".into()),
            linked_at: Utc::now(),
        })
        .await
        .unwrap();

    let (_, body) = post_json_auth(
        &app,
        "/api/session/join",
        json!({"server_id": server_id}),
        &token,
    )
    .await;
    let ticket = body["auth_ticket"].as_str().unwrap();

    let (status, body) = post_json(
        &app,
        "/api/server/authenticate",
        json!({"auth_ticket": ticket, "server_id": server_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ckey"], "aliceckey");
    assert_eq!(body["username"], "alice");
}

#[tokio::test]
async fn join_with_hwid() {
    let (app, database) = test_app().await;
    let (_uid, token) = register_and_login(&app, "alice", "alice@test.com", "password123").await;
    let server_id = insert_test_server(&database, 1337).await;

    let hwid_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        b"test-hardware-id-data-1234567890",
    );
    let (status, body) = post_json_auth(
        &app,
        "/api/session/join",
        json!({"server_id": server_id, "hwid": hwid_b64}),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["auth_ticket"].is_string());

    let hwid = db::hwids(&database)
        .find_one(doc! {})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hwid.users.len(), 1);
}
