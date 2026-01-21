use axum::{
    routing::{get, post},
    Extension, Router,
};
use std::sync::Arc;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use tracing_subscriber;

mod config;
mod error;
mod state;
mod models;
mod routes;
mod services;
mod db;
mod middleware;
mod utils;

use config::Config;
use state::AppState;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize tracing
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("backend=debug".parse()?),
        )
        .init();

    // Load configuration
    let config = Config::from_env()?;
    tracing::info!("Config loaded: {:?}", config);

    // Initialize database connection pool
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .connect(&config.database_url)
        .await?;

    tracing::info!("Database connection established");

    // Run migrations
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await?;

    tracing::info!("Migrations completed");

    // Initialize app state
    let app_state = Arc::new(AppState::new(config.clone(), pool).await?);

    // Build router
    let app = Router::new()
        // Health check
        .route("/health", get(routes::health::health_check))

        // Auth routes
        .route("/auth/register", post(routes::auth::register))
        .route("/auth/login", post(routes::auth::login))
        .route("/auth/me", get(routes::auth::me))
        .route("/auth/logout", post(routes::auth::logout))

        // Add config as extension for auth middleware to access JWT secret
        .layer(Extension(config))
        .layer(TraceLayer::new_for_http())
        .layer(CorsLayer::permissive())
        .with_state(app_state);

    // Start server
    let addr = format!("{}:{}",
        std::env::var("SERVER_HOST").unwrap_or_else(|_| "0.0.0.0".to_string()),
        std::env::var("SERVER_PORT").unwrap_or_else(|_| "8000".to_string())
    );

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("Server listening on {}", addr);

    axum::serve(listener, app).await?;

    Ok(())
}
