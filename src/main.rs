use std::net::SocketAddr;

use sqlx::postgres::PgPoolOptions;

use ss13hub::config;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = dotenvy::dotenv();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ss13hub=info,tower_http=info".parse().unwrap()),
        )
        .init();

    let config_path =
        std::env::var("SS13HUB_CONFIG").unwrap_or_else(|_| "config.toml".into());
    let config = config::Config::load(&config_path)?;
    tracing::info!(
        host = %config.server.host,
        port = config.server.port,
        "loaded configuration"
    );

    let pool = PgPoolOptions::new()
        .max_connections(20)
        .connect(&config.database.url)
        .await?;
    tracing::info!("connected to database");

    sqlx::migrate!("./migrations").run(&pool).await?;
    tracing::info!("migrations applied");

    let state = ss13hub::build_state(pool, config.clone());

    ss13hub::tasks::spawn_all(&state);

    let app = ss13hub::build_router(state);

    let addr: SocketAddr =
        format!("{}:{}", config.server.host, config.server.port).parse()?;
    tracing::info!(%addr, "starting server");

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}
