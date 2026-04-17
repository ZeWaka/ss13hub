#![allow(dead_code)]

use axum::Router;
use axum::body::Body;
use axum::http::{self, Request, StatusCode};
use chrono::Utc;
use http_body_util::BodyExt;
use mongodb::bson::doc;
use mongodb::{Client, Database};
use serde_json::Value;
use testcontainers::{ImageExt, ReuseDirective};
use testcontainers_modules::mongo::Mongo;
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use tokio::sync::OnceCell;
use tower::ServiceExt;

use ss13hub::config::{AuthConfig, Config, CorsConfig, DatabaseConfig, EmailConfig, ServerConfig};
use ss13hub::db::{self, ServerDoc};
use ss13hub::server::attestation::DnsResolver;

/// A single Mongo container is shared across every `cargo test` invocation.
/// Tear it down manually with: `docker rm -f ss13hub-tests-mongo`.
const CONTAINER_NAME: &str = "ss13hub-tests-mongo";

static MONGO_URL: OnceCell<String> = OnceCell::const_new();

async fn shared_url() -> &'static str {
    MONGO_URL
        .get_or_init(|| async {
            let container = Mongo::default()
                .with_container_name(CONTAINER_NAME)
                .with_reuse(ReuseDirective::Always)
                .start()
                .await
                .expect("start mongo container");
            let port = container
                .get_host_port_ipv4(27017)
                .await
                .expect("mongo host port");
            format!("mongodb://127.0.0.1:{port}/?directConnection=true")
        })
        .await
}

/// Spin up a fresh database for this test and return the handle.
pub async fn fresh_db() -> Database {
    let url = shared_url().await;
    let client = Client::with_uri_str(url).await.expect("connect to mongo");
    let name = format!("test_{}", uuid::Uuid::new_v4().simple());
    let database = client.database(&name);
    db::init_indexes(&database).await.expect("init indexes");
    database
}

pub async fn test_app() -> (Router, Database) {
    let database = fresh_db().await;
    let config = Config {
        server: ServerConfig {
            host: "127.0.0.1".into(),
            port: 3000,
            public_url: "http://localhost:3000".into(),
        },
        database: DatabaseConfig {
            url: String::new(),
            name: String::new(),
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
        cors: CorsConfig::default(),
        steam: None,
    };

    let state = ss13hub::build_state_with_dns(database.clone(), config, None);
    (ss13hub::build_router(state), database)
}

pub struct MockDnsResolver {
    records: std::sync::Mutex<Vec<String>>,
}

impl MockDnsResolver {
    pub fn new(records: Vec<String>) -> Self {
        Self {
            records: std::sync::Mutex::new(records),
        }
    }
}

#[async_trait::async_trait]
impl DnsResolver for MockDnsResolver {
    async fn lookup_txt(&self, _name: &str) -> ss13hub::error::AppResult<Vec<String>> {
        Ok(self.records.lock().unwrap().clone())
    }
}

pub async fn test_app_with_dns(dns: std::sync::Arc<dyn DnsResolver + 'static>) -> (Router, Database) {
    let database = fresh_db().await;
    let config = Config {
        server: ServerConfig {
            host: "127.0.0.1".into(),
            port: 3000,
            public_url: "http://localhost:3000".into(),
        },
        database: DatabaseConfig {
            url: String::new(),
            name: String::new(),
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
        cors: CorsConfig::default(),
        steam: None,
    };

    let state = ss13hub::build_state_with_dns(database.clone(), config, Some(dns));
    (ss13hub::build_router(state), database)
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

pub async fn post_json_with_ip(
    app: &Router,
    uri: &str,
    body: Value,
    ip: &str,
) -> (StatusCode, Value) {
    use axum::extract::connect_info::ConnectInfo;
    use std::net::SocketAddr;

    let addr: SocketAddr = format!("{ip}:0").parse().unwrap();
    let mut req = Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header("content-type", "application/json")
        .header("x-forwarded-for", ip)
        .body(Body::from(serde_json::to_string(&body).unwrap()))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(addr));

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

pub async fn insert_test_server(db: &Database, port: i32) -> String {
    let id = uuid::Uuid::new_v4();
    let server = ServerDoc {
        id,
        address: "127.0.0.1".into(),
        port,
        version: Some("0.0.1".into()),
        last_heartbeat: Utc::now(),
        active: true,
        source: "ss13lib".into(),
        status: None,
        last_status_update: None,
        consecutive_poll_failures: 0,
        created_at: Utc::now(),
        verified_domain: None,
        domain_verified_at: None,
    };
    db::servers(db).insert_one(server).await.unwrap();
    id.to_string()
}

pub async fn grant_role(db: &Database, user_id: &str, role: &str) {
    let uid: uuid::Uuid = user_id.parse().unwrap();
    db::users(db)
        .update_one(doc! { "_id": uid }, doc! { "$addToSet": { "roles": role } })
        .await
        .unwrap();
}
