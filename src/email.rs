use std::sync::Arc;

use crate::config::{EmailConfig, EmailProvider};
use anyhow::Result;

#[async_trait::async_trait]
pub trait EmailSender: Send + Sync {
    async fn send_email(&self, to: &str, subject: &str, html_body: &str) -> Result<()>;
}

/// Logs emails to stdout instead of sending. Used for development.
pub struct LogEmailSender;

#[async_trait::async_trait]
impl EmailSender for LogEmailSender {
    async fn send_email(&self, to: &str, subject: &str, html_body: &str) -> Result<()> {
        tracing::info!(to, subject, "email (log sender):\n{html_body}");
        Ok(())
    }
}

/// Sends emails via the Resend API.
pub struct ResendEmailSender {
    api_key: String,
    from: String,
    client: reqwest::Client,
}

impl ResendEmailSender {
    pub fn new(api_key: String, from: String) -> Self {
        Self {
            api_key,
            from,
            client: reqwest::Client::new(),
        }
    }
}

#[async_trait::async_trait]
impl EmailSender for ResendEmailSender {
    async fn send_email(&self, to: &str, subject: &str, html_body: &str) -> Result<()> {
        self.client
            .post("https://api.resend.com/emails")
            .bearer_auth(&self.api_key)
            .json(&serde_json::json!({
                "from": self.from,
                "to": [to],
                "subject": subject,
                "html": html_body,
            }))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }
}

pub fn create_email_sender(config: &EmailConfig) -> Arc<dyn EmailSender> {
    let from = if config.from_name.is_empty() {
        config.from_address.clone()
    } else {
        format!("{} <{}>", config.from_name, config.from_address)
    };

    match config.provider {
        EmailProvider::Resend => {
            Arc::new(ResendEmailSender::new(config.api_key.clone(), from))
        }
        EmailProvider::Log => Arc::new(LogEmailSender),
    }
}
