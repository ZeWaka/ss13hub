use chrono::{DateTime, Utc};
use mongodb::bson::{Binary, doc, oid::ObjectId, spec::BinarySubtype};
use mongodb::options::{ClientOptions, IndexOptions};
use mongodb::{Client, Collection, Database, IndexModel};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use uuid::Uuid;

/// Custom serde helper for `Option<uuid::Uuid>` — bson 2 provides
/// `uuid_1_as_binary` for the non-Option case but not the Option case.
mod uuid_opt_as_binary {
    use mongodb::bson::Binary;
    use mongodb::bson::spec::BinarySubtype;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use uuid::Uuid;

    pub fn serialize<S: Serializer>(
        value: &Option<Uuid>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(uuid) => Binary {
                subtype: BinarySubtype::Uuid,
                bytes: uuid.as_bytes().to_vec(),
            }
            .serialize(serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Uuid>, D::Error> {
        let opt: Option<Binary> = Option::deserialize(deserializer)?;
        match opt {
            Some(bin) => {
                let bytes: [u8; 16] = bin
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| serde::de::Error::custom("expected 16-byte UUID binary"))?;
                Ok(Some(Uuid::from_bytes(bytes)))
            }
            None => Ok(None),
        }
    }
}

pub const USERS: &str = "users";
pub const SESSIONS: &str = "sessions";
pub const AUTH_TICKETS: &str = "auth_tickets";
pub const EXTERNAL_ACCOUNTS: &str = "external_accounts";
pub const SERVERS: &str = "servers";
pub const AUDIT_LOGS: &str = "audit_logs";
pub const HWIDS: &str = "hwids";
pub const OAUTH_STATES: &str = "oauth_states";
pub const PASSWORD_RESET_TOKENS: &str = "password_reset_tokens";
pub const EMAIL_CONFIRMATION_TOKENS: &str = "email_confirmation_tokens";
pub const ATTESTATION_NONCES: &str = "attestation_nonces";
pub const SCHEMA_VERSIONS: &str = "schema_versions";

pub const INDEX_VERSION: i32 = 2;

pub async fn connect(url: &str, db_name: &str) -> mongodb::error::Result<Database> {
    let mut options = ClientOptions::parse(url).await?;
    if options.max_pool_size.is_none() {
        options.max_pool_size = Some(10);
    }
    if options.min_pool_size.is_none() {
        options.min_pool_size = Some(0);
    }
    let client = Client::with_options(options)?;
    Ok(client.database(db_name))
}

/// Wrap raw bytes as a BSON Binary (Generic subtype).
pub fn binary(bytes: impl Into<Vec<u8>>) -> Binary {
    Binary {
        subtype: BinarySubtype::Generic,
        bytes: bytes.into(),
    }
}

pub fn users(db: &Database) -> Collection<UserDoc> {
    db.collection(USERS)
}
pub fn sessions(db: &Database) -> Collection<SessionDoc> {
    db.collection(SESSIONS)
}
pub fn auth_tickets(db: &Database) -> Collection<AuthTicketDoc> {
    db.collection(AUTH_TICKETS)
}
pub fn external_accounts(db: &Database) -> Collection<ExternalAccountDoc> {
    db.collection(EXTERNAL_ACCOUNTS)
}
pub fn servers(db: &Database) -> Collection<ServerDoc> {
    db.collection(SERVERS)
}
pub fn audit_logs(db: &Database) -> Collection<AuditLogDoc> {
    db.collection(AUDIT_LOGS)
}
pub fn hwids(db: &Database) -> Collection<HwidDoc> {
    db.collection(HWIDS)
}
pub fn oauth_states(db: &Database) -> Collection<OAuthStateDoc> {
    db.collection(OAUTH_STATES)
}
pub fn password_reset_tokens(db: &Database) -> Collection<PasswordResetTokenDoc> {
    db.collection(PASSWORD_RESET_TOKENS)
}
pub fn email_confirmation_tokens(db: &Database) -> Collection<EmailConfirmationTokenDoc> {
    db.collection(EMAIL_CONFIRMATION_TOKENS)
}
pub fn attestation_nonces(db: &Database) -> Collection<AttestationNonceDoc> {
    db.collection(ATTESTATION_NONCES)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserDoc {
    #[serde(rename = "_id", with = "bson::serde_helpers::uuid_1_as_binary")]
    pub id: Uuid,
    pub username: String,
    pub email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,
    #[serde(default)]
    pub email_confirmed: bool,
    #[serde(default)]
    pub two_factor_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub two_factor_secret: Option<String>,
    #[serde(with = "bson::serde_helpers::uuid_1_as_binary")]
    pub security_stamp: Uuid,
    #[serde(default)]
    pub admin_locked: bool,
    #[serde(default)]
    pub admin_notes: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "bson::serde_helpers::chrono_datetime_as_bson_datetime_optional"
    )]
    pub last_username_change: Option<DateTime<Utc>>,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub recovery_codes: Vec<RecoveryCodeEntry>,
    #[serde(default)]
    pub username_history: Vec<UsernameHistoryEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryCodeEntry {
    pub code_hash: String,
    #[serde(default)]
    pub used: bool,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsernameHistoryEntry {
    pub past_name: String,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub changed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionDoc {
    #[serde(rename = "_id", default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    #[serde(with = "bson::serde_helpers::uuid_1_as_binary")]
    pub user_id: Uuid,
    pub token: Binary,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub expires_at: DateTime<Utc>,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthTicketDoc {
    #[serde(rename = "_id", default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    #[serde(with = "bson::serde_helpers::uuid_1_as_binary")]
    pub user_id: Uuid,
    pub ticket: String,
    #[serde(with = "bson::serde_helpers::uuid_1_as_binary")]
    pub server_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hwid_id: Option<ObjectId>,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub consumed: bool,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalAccountDoc {
    #[serde(rename = "_id", default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    #[serde(with = "bson::serde_helpers::uuid_1_as_binary")]
    pub user_id: Uuid,
    pub provider: String,
    pub provider_user_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_username: Option<String>,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub linked_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerDoc {
    #[serde(rename = "_id", with = "bson::serde_helpers::uuid_1_as_binary")]
    pub id: Uuid,
    /// IP address (stored as string, e.g. "127.0.0.1" or "::1")
    pub address: String,
    pub port: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub last_heartbeat: DateTime<Utc>,
    #[serde(default = "default_true")]
    pub active: bool,
    #[serde(default = "default_source")]
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<serde_json::Value>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "bson::serde_helpers::chrono_datetime_as_bson_datetime_optional"
    )]
    pub last_status_update: Option<DateTime<Utc>>,
    #[serde(default)]
    pub consecutive_poll_failures: i32,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_domain: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "bson::serde_helpers::chrono_datetime_as_bson_datetime_optional"
    )]
    pub domain_verified_at: Option<DateTime<Utc>>,
}

fn default_true() -> bool {
    true
}
fn default_source() -> String {
    "ss13lib".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogDoc {
    #[serde(rename = "_id", default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "uuid_opt_as_binary"
    )]
    pub target_user_id: Option<Uuid>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "uuid_opt_as_binary"
    )]
    pub actor_user_id: Option<Uuid>,
    pub action_type: String,
    #[serde(default)]
    pub data: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_ip: Option<String>,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HwidDoc {
    #[serde(rename = "_id", default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    #[serde(default = "default_type_code")]
    pub type_code: i32,
    pub client_data: Binary,
    pub value: Binary,
    #[serde(default)]
    pub users: Vec<HwidUserEntry>,
}

fn default_type_code() -> i32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HwidUserEntry {
    #[serde(with = "bson::serde_helpers::uuid_1_as_binary")]
    pub user_id: Uuid,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub first_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthStateDoc {
    #[serde(rename = "_id", default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    pub state: String,
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_after: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "uuid_opt_as_binary"
    )]
    pub link_user_id: Option<Uuid>,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub expires_at: DateTime<Utc>,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordResetTokenDoc {
    #[serde(rename = "_id", default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    #[serde(with = "bson::serde_helpers::uuid_1_as_binary")]
    pub user_id: Uuid,
    pub token: String,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub consumed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailConfirmationTokenDoc {
    #[serde(rename = "_id", default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    #[serde(with = "bson::serde_helpers::uuid_1_as_binary")]
    pub user_id: Uuid,
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_email: Option<String>,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub consumed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationNonceDoc {
    #[serde(rename = "_id", default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ObjectId>,
    #[serde(with = "bson::serde_helpers::uuid_1_as_binary")]
    pub server_id: Uuid,
    pub nonce: String,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub expires_at: DateTime<Utc>,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub created_at: DateTime<Utc>,
}

pub async fn init_indexes(db: &Database) -> mongodb::error::Result<()> {
    let versions: Collection<mongodb::bson::Document> = db.collection(SCHEMA_VERSIONS);
    if let Ok(Some(current)) = versions.find_one(doc! { "_id": "indexes" }).await
        && current.get_i32("version").ok() == Some(INDEX_VERSION)
    {
        return Ok(());
    }

    tracing::info!(
        version = INDEX_VERSION,
        "index version mismatch — running full index sweep"
    );

    users(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "username": 1 })
                .options(IndexOptions::builder().unique(true).build())
                .build(),
        )
        .await?;
    users(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "email": 1 })
                .options(IndexOptions::builder().unique(true).build())
                .build(),
        )
        .await?;

    // sessions: unique token, TTL on expires_at, index on user_id
    sessions(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "token": 1 })
                .options(IndexOptions::builder().unique(true).build())
                .build(),
        )
        .await?;
    sessions(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "expires_at": 1 })
                .options(
                    IndexOptions::builder()
                        .expire_after(Duration::from_secs(0))
                        .build(),
                )
                .build(),
        )
        .await?;
    sessions(db)
        .create_index(IndexModel::builder().keys(doc! { "user_id": 1 }).build())
        .await?;

    // auth_tickets: unique ticket, TTL on expires_at
    auth_tickets(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "ticket": 1 })
                .options(IndexOptions::builder().unique(true).build())
                .build(),
        )
        .await?;
    auth_tickets(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "expires_at": 1 })
                .options(
                    IndexOptions::builder()
                        .expire_after(Duration::from_secs(0))
                        .build(),
                )
                .build(),
        )
        .await?;

    // external_accounts: unique (provider, provider_user_id); index on user_id
    external_accounts(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "provider": 1, "provider_user_id": 1 })
                .options(IndexOptions::builder().unique(true).build())
                .build(),
        )
        .await?;
    external_accounts(db)
        .create_index(IndexModel::builder().keys(doc! { "user_id": 1 }).build())
        .await?;

    // servers: unique (address, port)
    servers(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "address": 1, "port": 1 })
                .options(IndexOptions::builder().unique(true).build())
                .build(),
        )
        .await?;

    // audit_logs: target_user_id, created_at
    audit_logs(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "target_user_id": 1 })
                .build(),
        )
        .await?;
    audit_logs(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "created_at": -1 })
                .build(),
        )
        .await?;

    // hwids: unique client_data, index on users.user_id
    hwids(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "client_data": 1 })
                .options(IndexOptions::builder().unique(true).build())
                .build(),
        )
        .await?;
    hwids(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "users.user_id": 1 })
                .build(),
        )
        .await?;

    // oauth_states: unique state, TTL on expires_at
    oauth_states(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "state": 1 })
                .options(IndexOptions::builder().unique(true).build())
                .build(),
        )
        .await?;
    oauth_states(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "expires_at": 1 })
                .options(
                    IndexOptions::builder()
                        .expire_after(Duration::from_secs(0))
                        .build(),
                )
                .build(),
        )
        .await?;

    // password_reset_tokens: unique token, TTL on expires_at
    password_reset_tokens(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "token": 1 })
                .options(IndexOptions::builder().unique(true).build())
                .build(),
        )
        .await?;
    password_reset_tokens(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "expires_at": 1 })
                .options(
                    IndexOptions::builder()
                        .expire_after(Duration::from_secs(0))
                        .build(),
                )
                .build(),
        )
        .await?;

    // email_confirmation_tokens: unique token, TTL on expires_at
    email_confirmation_tokens(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "token": 1 })
                .options(IndexOptions::builder().unique(true).build())
                .build(),
        )
        .await?;
    email_confirmation_tokens(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "expires_at": 1 })
                .options(
                    IndexOptions::builder()
                        .expire_after(Duration::from_secs(0))
                        .build(),
                )
                .build(),
        )
        .await?;

    // attestation_nonces: TTL on expires_at
    attestation_nonces(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "expires_at": 1 })
                .options(
                    IndexOptions::builder()
                        .expire_after(Duration::from_secs(0))
                        .build(),
                )
                .build(),
        )
        .await?;
    attestation_nonces(db)
        .create_index(
            IndexModel::builder()
                .keys(doc! { "server_id": 1, "nonce": 1 })
                .build(),
        )
        .await?;

    versions
        .update_one(
            doc! { "_id": "indexes" },
            doc! { "$set": { "version": INDEX_VERSION } },
        )
        .upsert(true)
        .await?;

    Ok(())
}
