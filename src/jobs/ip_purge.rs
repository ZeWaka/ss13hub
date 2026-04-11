use std::time::Duration;

use crate::audit;
use crate::state::AppState;

pub async fn run_once(state: &AppState) -> anyhow::Result<()> {
    let count =
        audit::purge_old_ips(&state.db, state.config.background.ip_retention_days as i64).await?;
    if count > 0 {
        tracing::info!(count, "purged old IP addresses from audit logs");
    }
    Ok(())
}

pub async fn run_loop(state: AppState) {
    let mut interval = tokio::time::interval(Duration::from_secs(
        state.config.background.cleanup_interval_secs,
    ));

    loop {
        interval.tick().await;
        if let Err(e) = run_once(&state).await {
            tracing::error!(error = %e, "IP purge failed");
        }
    }
}
