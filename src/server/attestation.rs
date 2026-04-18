use chrono::{Duration, Utc};
use mongodb::Database;
use rand::RngCore;
use uuid::Uuid;

use crate::db;
use crate::error::AppResult;

const NONCE_TTL_SECS: i64 = 300;

pub async fn create_nonce(db: &Database, server_id: Uuid) -> AppResult<String> {
    let mut nonce_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        nonce_bytes,
    );

    db::attestation_nonces(db)
        .insert_one(db::AttestationNonceDoc {
            id: None,
            server_id,
            nonce: nonce.clone(),
            expires_at: Utc::now() + Duration::seconds(NONCE_TTL_SECS),
            created_at: Utc::now(),
        })
        .await?;

    Ok(nonce)
}

#[cfg(feature = "api")]
pub fn validate_domain(domain: &str) -> AppResult<()> {
    use crate::error::AppError;

    if domain.is_empty() || domain.len() > 32 {
        return Err(AppError::BadRequest("domain must be between 1 and 32 characters".into()));
    }
    if domain.contains("://") || domain.contains('/') || domain.contains(' ') {
        return Err(AppError::BadRequest(
            "domain must not contain scheme or path".into(),
        ));
    }
    if domain.parse::<std::net::IpAddr>().is_ok() {
        return Err(AppError::BadRequest(
            "domain must be a hostname, not an IP address".into(),
        ));
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(AppError::BadRequest("invalid domain label".into()));
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(AppError::BadRequest(
                "domain labels must be alphanumeric or hyphen".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(feature = "api")]
pub async fn resolve_pubkey(
    resolver: &dyn DnsResolver,
    domain: &str,
) -> AppResult<ed25519_dalek::VerifyingKey> {
    use crate::error::AppError;

    let lookup_name = format!("_ss13hub.{domain}");
    let txt_records = resolver.lookup_txt(&lookup_name).await?;

    for record in &txt_records {
        if let Some(key_b64) = record.strip_prefix("ss13hub-ed25519=") {
            let key_bytes =
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, key_b64.trim())
                    .map_err(|_| {
                        AppError::BadRequest("malformed public key in DNS TXT record".into())
                    })?;

            let key_array: [u8; 32] = key_bytes
                .try_into()
                .map_err(|_| AppError::BadRequest("public key must be 32 bytes".into()))?;

            return ed25519_dalek::VerifyingKey::from_bytes(&key_array)
                .map_err(|_| AppError::BadRequest("invalid ed25519 public key".into()));
        }
    }

    Err(AppError::BadRequest(
        "no ss13hub-ed25519 TXT record found".into(),
    ))
}

#[cfg(feature = "api")]
pub fn verify_signature(
    pubkey: &ed25519_dalek::VerifyingKey,
    server_id: Uuid,
    nonce: &str,
    timestamp: i64,
    signature_bytes: &[u8],
) -> bool {
    use ed25519_dalek::Verifier;

    let sig = match ed25519_dalek::Signature::from_slice(signature_bytes) {
        Ok(s) => s,
        Err(_) => return false,
    };

    let message = format!("{server_id}:{nonce}:{timestamp}");
    pubkey.verify(message.as_bytes(), &sig).is_ok()
}

#[async_trait::async_trait]
pub trait DnsResolver: Send + Sync {
    async fn lookup_txt(&self, name: &str) -> AppResult<Vec<String>>;
}

#[cfg(feature = "api")]
pub struct HickoryDnsResolver {
    resolver: hickory_resolver::TokioResolver,
}

#[cfg(feature = "api")]
impl HickoryDnsResolver {
    pub fn new() -> AppResult<Self> {
        use crate::error::AppError;

        let resolver = hickory_resolver::TokioResolver::builder_tokio()
            .map_err(|e| AppError::Internal(anyhow::anyhow!("DNS resolver init failed: {e}")))?
            .build()
            .map_err(|e| AppError::Internal(anyhow::anyhow!("DNS resolver build failed: {e}")))?;
        Ok(Self { resolver })
    }
}

#[cfg(feature = "api")]
#[async_trait::async_trait]
impl DnsResolver for HickoryDnsResolver {
    async fn lookup_txt(&self, name: &str) -> AppResult<Vec<String>> {
        use crate::error::AppError;

        use hickory_resolver::proto::rr::RData;

        let lookup = self.resolver.txt_lookup(name).await.map_err(|e| {
            tracing::debug!(name = %name, error = %e, "DNS TXT lookup failed");
            AppError::BadRequest(format!("DNS lookup failed for {name}"))
        })?;

        Ok(lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                RData::TXT(txt) => Some(txt.to_string()),
                _ => None,
            })
            .collect())
    }
}
