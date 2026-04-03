use std::sync::Arc;

use crate::config::{EmailConfig, EmailProvider};
use anyhow::Result;
use tokio::sync::mpsc;

#[async_trait::async_trait]
pub trait EmailSender: Send + Sync {
    async fn send_email(&self, to: &str, subject: &str, html_body: &str) -> Result<()>;
}

pub struct EmailJob {
    pub to: String,
    pub subject: String,
    pub html_body: String,
}

#[derive(Clone)]
pub struct EmailQueue {
    tx: mpsc::Sender<EmailJob>,
}

impl EmailQueue {
    pub fn send(&self, to: String, subject: String, html_body: String) {
        if let Err(e) = self.tx.try_send(EmailJob {
            to,
            subject,
            html_body,
        }) {
            tracing::error!(error = %e, "email queue full or closed, dropping email");
        }
    }
}

pub fn spawn_email_worker(sender: Arc<dyn EmailSender>) -> EmailQueue {
    let (tx, mut rx) = mpsc::channel::<EmailJob>(64);

    tokio::spawn(async move {
        while let Some(job) = rx.recv().await {
            if let Err(e) = sender
                .send_email(&job.to, &job.subject, &job.html_body)
                .await
            {
                tracing::error!(to = %job.to, error = %e, "failed to send email");
            }
        }
    });

    EmailQueue { tx }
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
        EmailProvider::Resend => Arc::new(ResendEmailSender::new(config.api_key.clone(), from)),
        EmailProvider::Log => Arc::new(LogEmailSender),
    }
}
