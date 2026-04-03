use crate::config::Config;
use crate::email::{EmailQueue, EmailSender};
use crate::server::ServerStatus;
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub config: Arc<Config>,
    pub server_status_cache: Arc<RwLock<HashMap<Uuid, ServerStatus>>>,
    pub email_sender: Arc<dyn EmailSender>,
    pub email_queue: EmailQueue,
}
