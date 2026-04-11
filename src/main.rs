use std::net::SocketAddr;

use ss13hub::{config, db};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = dotenvy::dotenv();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ss13hub=info,tower_http=info".parse().unwrap()),
        )
        .init();

    let config_path = std::env::var("SS13HUB_CONFIG").unwrap_or_else(|_| "config.toml".into());
    let config = config::Config::load(&config_path)?;
    tracing::info!(
        host = %config.server.host,
        port = config.server.port,
        "loaded configuration"
    );

    let database = db::connect(&config.database.url, &config.database.name).await?;
    tracing::info!(name = %config.database.name, "connected to mongodb");

    db::init_indexes(&database).await?;
    tracing::info!("indexes initialized");

    let state = ss13hub::build_state(database, config.clone());

    #[cfg(feature = "jobs")]
    ss13hub::jobs::spawn_all(&state);

    let app = ss13hub::build_router(state);

    let addr: SocketAddr = match std::env::var("FUNCTIONS_CUSTOMHANDLER_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
    {
        Some(port) => ([127, 0, 0, 1], port).into(),
        None => format!("{}:{}", config.server.host, config.server.port).parse()?,
    };
    tracing::info!(%addr, "starting server");

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}
