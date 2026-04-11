use ss13hub::job_fn;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    ss13hub::jobs::azure_handler::bootstrap_and_serve(job_fn!(ss13hub::jobs::ip_purge::run_once))
        .await
}
