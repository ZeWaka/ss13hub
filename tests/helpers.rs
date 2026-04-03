use axum::Router;
use axum::body::Body;
use axum::http::{self, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::PgPool;
use tower::ServiceExt;

use ss13hub::config::{AuthConfig, Config, DatabaseConfig, EmailConfig, ServerConfig};

/// Build a test app with a fresh database pool (provided by #[sqlx::test]).
pub fn test_app(pool: PgPool) -> Router {
    let config = Config {
        server: ServerConfig {
            host: "127.0.0.1".into(),
            port: 3000,
            public_url: "http://localhost:3000".into(),
        },
        database: DatabaseConfig {
            url: String::new(), // not used, pool is already connected
        },
        auth: AuthConfig {
            require_email_confirmation: false,
            ..Default::default()
        },
        email: EmailConfig::default(),
        oauth: Default::default(),
        topic: Default::default(),
        background: Default::default(),
        scraper: None,
        hcaptcha: None,
    };

    let state = ss13hub::build_state(pool, config);
    ss13hub::build_router(state)
}

/// Send a JSON POST request and return (status, body).
pub async fn post_json(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_string(&body).unwrap()))
        .unwrap();

    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, body)
}

/// Send a JSON POST request with auth header.
pub async fn post_json_auth(
    app: &Router,
    uri: &str,
    body: Value,
    token: &str,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header("content-type", "application/json")
        .header("authorization", format!("SS13Auth {token}"))
        .body(Body::from(serde_json::to_string(&body).unwrap()))
        .unwrap();

    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, body)
}

/// Send a GET request with auth header.
pub async fn get_auth(app: &Router, uri: &str, token: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(http::Method::GET)
        .uri(uri)
        .header("authorization", format!("SS13Auth {token}"))
        .body(Body::empty())
        .unwrap();

    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, body)
}

/// Send a GET request without auth.
pub async fn get(app: &Router, uri: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(http::Method::GET)
        .uri(uri)
        .body(Body::empty())
        .unwrap();

    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, body)
}

/// Send a DELETE request with auth header.
pub async fn delete_auth(app: &Router, uri: &str, token: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(http::Method::DELETE)
        .uri(uri)
        .header("authorization", format!("SS13Auth {token}"))
        .body(Body::empty())
        .unwrap();

    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, body)
}

/// Register a user and return the user_id.
pub async fn register_user(app: &Router, username: &str, email: &str, password: &str) -> String {
    let (status, body) = post_json(
        app,
        "/api/auth/register",
        serde_json::json!({
            "username": username,
            "email": email,
            "password": password,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "register failed: {body}");
    body["user_id"].as_str().unwrap().to_owned()
}

/// Register a user and log in, returning (user_id, token).
pub async fn register_and_login(
    app: &Router,
    username: &str,
    email: &str,
    password: &str,
) -> (String, String) {
    let user_id = register_user(app, username, email, password).await;

    let (status, body) = post_json(
        app,
        "/api/auth/login",
        serde_json::json!({
            "username_or_email": username,
            "password": password,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login failed: {body}");

    let token = body["token"].as_str().unwrap().to_owned();
    (user_id, token)
}

/// Register a server via direct DB insert (since handshake needs ConnectInfo).
/// Returns the server_id UUID string.
pub async fn insert_test_server(pool: &PgPool, port: i32) -> String {
    let id = sqlx::query_scalar::<_, uuid::Uuid>(
        r#"
        INSERT INTO servers (address, port, version, active)
        VALUES ('127.0.0.1'::inet, $1, '0.0.1', TRUE)
        ON CONFLICT (address, port) DO UPDATE SET active = TRUE
        RETURNING id
        "#,
    )
    .bind(port)
    .fetch_one(pool)
    .await
    .unwrap();
    id.to_string()
}

/// Grant a role to a user directly via DB.
pub async fn grant_role(pool: &PgPool, user_id: &str, role: &str) {
    sqlx::query(
        "INSERT INTO user_roles (user_id, role_id) SELECT $1::uuid, id FROM roles WHERE name = $2",
    )
    .bind(user_id)
    .bind(role)
    .execute(pool)
    .await
    .unwrap();
}
