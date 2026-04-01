mod helpers;

use axum::http::StatusCode;
use serde_json::json;
use sqlx::PgPool;

use helpers::*;

#[sqlx::test(migrations = "./migrations")]
async fn join_and_authenticate(pool: PgPool) {
    let app = test_app(pool.clone());
    let (_uid, token) =
        register_and_login(&app, "alice", "alice@test.com", "password123").await;

    // Insert a test server directly in DB (handshake needs ConnectInfo)
    let server_id = insert_test_server(&pool, 1337).await;

    let (status, body) = post_json_auth(
        &app,
        "/api/session/join",
        json!({"server_ip": "127.0.0.1", "server_port": 1337}),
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
    // No linked BYOND account, so ckey falls back to {username}_ss13hub
    assert_eq!(body["ckey_to_use"], "alice_ss13hub");
}

#[sqlx::test(migrations = "./migrations")]
async fn ticket_reuse_rejected(pool: PgPool) {
    let app = test_app(pool.clone());
    let (_uid, token) =
        register_and_login(&app, "alice", "alice@test.com", "password123").await;
    let server_id = insert_test_server(&pool, 1337).await;

    let (_, body) = post_json_auth(
        &app,
        "/api/session/join",
        json!({"server_ip": "127.0.0.1", "server_port": 1337}),
        &token,
    )
    .await;
    let ticket = body["auth_ticket"].as_str().unwrap();

    // First use — should succeed
    let (status, _) = post_json(
        &app,
        "/api/server/authenticate",
        json!({"auth_ticket": ticket, "server_id": server_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Second use — should fail
    let (status, _) = post_json(
        &app,
        "/api/server/authenticate",
        json!({"auth_ticket": ticket, "server_id": server_id}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrations = "./migrations")]
async fn ticket_wrong_server_id(pool: PgPool) {
    let app = test_app(pool.clone());
    let (_uid, token) =
        register_and_login(&app, "alice", "alice@test.com", "password123").await;
    let _server_id = insert_test_server(&pool, 1337).await;

    let (_, body) = post_json_auth(
        &app,
        "/api/session/join",
        json!({"server_ip": "127.0.0.1", "server_port": 1337}),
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

#[sqlx::test(migrations = "./migrations")]
async fn ticket_bogus_rejected(pool: PgPool) {
    let app = test_app(pool.clone());
    let server_id = insert_test_server(&pool, 1337).await;

    let (status, _) = post_json(
        &app,
        "/api/server/authenticate",
        json!({"auth_ticket": "totally-fake-ticket", "server_id": server_id}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrations = "./migrations")]
async fn join_nonexistent_server(pool: PgPool) {
    let app = test_app(pool);
    let (_uid, token) =
        register_and_login(&app, "alice", "alice@test.com", "password123").await;

    let (status, _) = post_json_auth(
        &app,
        "/api/session/join",
        json!({"server_ip": "10.0.0.1", "server_port": 9999}),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrations = "./migrations")]
async fn authenticate_with_linked_byond_account(pool: PgPool) {
    let app = test_app(pool.clone());
    let (uid, token) =
        register_and_login(&app, "alice", "alice@test.com", "password123").await;
    let server_id = insert_test_server(&pool, 1337).await;

    sqlx::query(
        r#"
        INSERT INTO external_accounts (user_id, provider, provider_user_id, provider_username)
        VALUES ($1::uuid, 'bab', 'aliceckey', 'AliceCkey')
        "#,
    )
    .bind(&uid)
    .execute(&pool)
    .await
    .unwrap();

    let (_, body) = post_json_auth(
        &app,
        "/api/session/join",
        json!({"server_ip": "127.0.0.1", "server_port": 1337}),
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
    // Should use the linked BYOND ckey, not the fallback
    assert_eq!(body["ckey_to_use"], "aliceckey");
    assert_eq!(body["username"], "alice");
}

#[sqlx::test(migrations = "./migrations")]
async fn join_with_hwid(pool: PgPool) {
    let app = test_app(pool.clone());
    let (_uid, token) =
        register_and_login(&app, "alice", "alice@test.com", "password123").await;
    let server_id = insert_test_server(&pool, 1337).await;

    let hwid_b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        b"test-hardware-id-data-1234567890",
    );
    let (status, body) = post_json_auth(
        &app,
        "/api/session/join",
        json!({"server_ip": "127.0.0.1", "server_port": 1337, "hwid": hwid_b64}),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["auth_ticket"].is_string());

    let hwid_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM hwid_users")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(hwid_count, 1);
}

use base64::Engine as _;
