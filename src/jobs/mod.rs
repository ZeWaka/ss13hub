//! Background jobs — each exposes a one-shot `run_once(&AppState)` entry point
//! for Azure Function timer triggers, plus a `run_loop(AppState)` wrapper used
//! when the API binary spawns jobs in-process for local dev.

pub mod azure_handler;

#[cfg(feature = "job-ip-purge")]
pub mod ip_purge;

#[cfg(feature = "job-topic-poll")]
pub mod topic_poll;

#[cfg(feature = "job-scraper-sync")]
pub mod scraper_sync;

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use tokio::task::JoinSet;

use crate::state::AppState;

type LoopFactory = Box<dyn Fn(AppState) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

/// Spawn every enabled background loop under a supervisor that restarts them on panic.
/// Used by the API binary for local development — production deploys each job as a
/// standalone Azure Function instead.
// Each push is cfg-gated per job feature, so a vec![] literal won't express it.
#[allow(clippy::vec_init_then_push)]
pub fn spawn_all(state: &AppState) {
    let mut tasks: Vec<(&str, LoopFactory)> = Vec::new();

    #[cfg(feature = "job-ip-purge")]
    tasks.push(("ip_purge", Box::new(|s| Box::pin(ip_purge::run_loop(s)))));

    #[cfg(feature = "job-topic-poll")]
    tasks.push((
        "topic_poll",
        Box::new(|s| Box::pin(topic_poll::run_loop(s))),
    ));

    #[cfg(feature = "job-scraper-sync")]
    if state.config.scraper.is_some() {
        tasks.push((
            "scraper_sync",
            Box::new(|s| Box::pin(scraper_sync::run_loop(s))),
        ));
    }

    if tasks.is_empty() {
        return;
    }

    tokio::spawn(supervise(state.clone(), tasks));
}

async fn supervise(state: AppState, tasks: Vec<(&'static str, LoopFactory)>) {
    let mut set = JoinSet::new();
    let names: Vec<&'static str> = tasks.iter().map(|(n, _)| *n).collect();
    let factories: Vec<LoopFactory> = tasks.into_iter().map(|(_, f)| f).collect();

    let mut handles: Vec<tokio::task::AbortHandle> = factories
        .iter()
        .map(|f| set.spawn(f(state.clone())))
        .collect();

    loop {
        let Some(result) = set.join_next_with_id().await else {
            break;
        };

        let (finished_id, err, is_panic) = match result {
            Ok((id, _)) => (id, None, false),
            Err(e) => {
                let id = e.id();
                (id, Some(e.to_string()), true)
            }
        };

        let idx = handles
            .iter()
            .position(|h| h.id() == finished_id)
            .expect("unknown task id");

        if is_panic {
            tracing::error!(task = %names[idx], error = %err.unwrap(), "background task panicked — restarting");
        } else {
            tracing::warn!(task = %names[idx], "background task exited cleanly — restarting");
        }

        tokio::time::sleep(Duration::from_secs(1)).await;
        handles[idx] = set.spawn(factories[idx](state.clone()));
    }
}
