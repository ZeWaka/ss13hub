use ss13hub::job_fn;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    ss13hub::jobs::azure_handler::bootstrap_and_serve(job_fn!(ss13hub::jobs::topic_poll::run_once))
        .await
}
