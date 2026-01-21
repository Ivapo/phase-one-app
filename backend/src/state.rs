use crate::config::Config;
use sqlx::PgPool;

pub struct AppState {
    pub config: Config,
    pub db: PgPool,
}

impl AppState {
    pub async fn new(config: Config, db: PgPool) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(AppState { config, db })
    }
}
