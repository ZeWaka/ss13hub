use crate::config::Config;
use crate::email::EmailSender;
use crate::server::ServerStatus;
use crate::server::attestation::DnsResolver;
use mongodb::Database;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub config: Arc<Config>,
    pub server_status_cache: Arc<RwLock<HashMap<Uuid, ServerStatus>>>,
    pub email_sender: Arc<dyn EmailSender>,
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,
}
