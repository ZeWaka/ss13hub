mod helpers;

use axum::http::StatusCode;
use chrono::Utc;
use mongodb::bson::doc;
use serde_json::json;
use std::sync::Arc;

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

fn make_test_keypair() -> (ed25519_dalek::SigningKey, ed25519_dalek::VerifyingKey) {
    let signing_key = ed25519_dalek::SigningKey::generate(&mut rand::thread_rng());
    let verifying_key = signing_key.verifying_key();
    (signing_key, verifying_key)
}

fn sign_attestation(
    signing_key: &ed25519_dalek::SigningKey,
    server_id: &str,
    nonce: &str,
    timestamp: i64,
) -> String {
    use ed25519_dalek::Signer;
    let message = format!("{server_id}:{nonce}:{timestamp}");
    let sig = signing_key.sign(message.as_bytes());
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sig.to_bytes())
}

fn pubkey_txt_record(verifying_key: &ed25519_dalek::VerifyingKey) -> String {
    let b64 = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        verifying_key.to_bytes(),
    );
    format!("ss13hub-ed25519={b64}")
}

async fn insert_server_with_nonce(database: &mongodb::Database, port: i32) -> (String, String) {
    let server_id = insert_test_server(database, port).await;
    let nonce = ss13hub::server::attestation::create_nonce(database, server_id.parse().unwrap())
        .await
        .unwrap();
    (server_id, nonce)
}

#[tokio::test]
async fn attest_verify_happy_path() {
    let (signing_key, verifying_key) = make_test_keypair();
    let dns = Arc::new(MockDnsResolver::new(vec![pubkey_txt_record(
        &verifying_key,
    )]));
    let (app, database) = test_app_with_dns(dns).await;

    let (server_id, nonce) = insert_server_with_nonce(&database, 9999).await;

    let timestamp = Utc::now().timestamp();
    let signature = sign_attestation(&signing_key, &server_id, &nonce, timestamp);

    let (status, body) = post_json_with_ip(
        &app,
        "/api/server/attest",
        json!({
            "server_id": server_id,
            "domain": "play.example.com",

            "timestamp": timestamp,
            "signature": signature,
        }),
        "127.0.0.1",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "attest failed: {body}");
    assert_eq!(body["verified_domain"], "play.example.com");
}

#[tokio::test]
async fn attest_verify_wrong_signature() {
    let (_signing_key, verifying_key) = make_test_keypair();
    let (other_key, _) = make_test_keypair();
    let dns = Arc::new(MockDnsResolver::new(vec![pubkey_txt_record(
        &verifying_key,
    )]));
    let (app, database) = test_app_with_dns(dns).await;

    let (server_id, nonce) = insert_server_with_nonce(&database, 9999).await;

    let timestamp = Utc::now().timestamp();
    let signature = sign_attestation(&other_key, &server_id, &nonce, timestamp);

    let (status, _) = post_json_with_ip(
        &app,
        "/api/server/attest",
        json!({
            "server_id": server_id,
            "domain": "play.example.com",

            "timestamp": timestamp,
            "signature": signature,
        }),
        "127.0.0.1",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn attest_verify_no_dns_record() {
    let (signing_key, _) = make_test_keypair();
    let dns = Arc::new(MockDnsResolver::new(vec![]));
    let (app, database) = test_app_with_dns(dns).await;

    let (server_id, nonce) = insert_server_with_nonce(&database, 9999).await;

    let timestamp = Utc::now().timestamp();
    let signature = sign_attestation(&signing_key, &server_id, &nonce, timestamp);

    let (status, _) = post_json_with_ip(
        &app,
        "/api/server/attest",
        json!({
            "server_id": server_id,
            "domain": "play.example.com",

            "timestamp": timestamp,
            "signature": signature,
        }),
        "127.0.0.1",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn attest_nonce_reuse_rejected() {
    let (signing_key, verifying_key) = make_test_keypair();
    let dns = Arc::new(MockDnsResolver::new(vec![pubkey_txt_record(
        &verifying_key,
    )]));
    let (app, database) = test_app_with_dns(dns).await;

    let (server_id, nonce) = insert_server_with_nonce(&database, 9999).await;

    let timestamp = Utc::now().timestamp();
    let signature = sign_attestation(&signing_key, &server_id, &nonce, timestamp);

    let payload = json!({
        "server_id": server_id,
        "domain": "play.example.com",
        "timestamp": timestamp,
        "signature": signature,
    });

    let (status, _) = post_json_with_ip(
        &app,
        "/api/server/attest",
        payload.clone(),
        "127.0.0.1",
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) =
        post_json_with_ip(&app, "/api/server/attest", payload, "127.0.0.1").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn handshake_clears_verified_domain() {
    let (signing_key, verifying_key) = make_test_keypair();
    let dns = Arc::new(MockDnsResolver::new(vec![pubkey_txt_record(
        &verifying_key,
    )]));
    let (app, database) = test_app_with_dns(dns).await;

    let (server_id, nonce) = insert_server_with_nonce(&database, 9999).await;

    let timestamp = Utc::now().timestamp();
    let signature = sign_attestation(&signing_key, &server_id, &nonce, timestamp);

    let (status, _) = post_json_with_ip(
        &app,
        "/api/server/attest",
        json!({
            "server_id": server_id,
            "domain": "play.example.com",

            "timestamp": timestamp,
            "signature": signature,
        }),
        "127.0.0.1",
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let server_uuid: uuid::Uuid = server_id.parse().unwrap();
    let doc = db::servers(&database)
        .find_one(doc! { "_id": server_uuid })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(doc.verified_domain.as_deref(), Some("play.example.com"));

    ss13hub::server::queries::register_or_get_server(
        &database,
        "127.0.0.1".parse().unwrap(),
        9999,
        None,
    )
    .await
    .unwrap();

    let doc = db::servers(&database)
        .find_one(doc! { "_id": server_uuid })
        .await
        .unwrap()
        .unwrap();
    assert!(doc.verified_domain.is_none());
}

#[tokio::test]
async fn attest_invalid_domain() {
    let (signing_key, verifying_key) = make_test_keypair();
    let dns = Arc::new(MockDnsResolver::new(vec![pubkey_txt_record(
        &verifying_key,
    )]));
    let (app, database) = test_app_with_dns(dns).await;

    let (server_id, nonce) = insert_server_with_nonce(&database, 9999).await;

    let timestamp = Utc::now().timestamp();
    let signature = sign_attestation(&signing_key, &server_id, &nonce, timestamp);

    let (status, _) = post_json_with_ip(
        &app,
        "/api/server/attest",
        json!({
            "server_id": server_id,
            "domain": "127.0.0.1",

            "timestamp": timestamp,
            "signature": signature,
        }),
        "127.0.0.1",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
