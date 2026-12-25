//! The record's gate, as a service. Settings come from the environment:
//!
//! - `GATE_NAME`: the gate's name, URL-like (`gate.dulybound.org/g`). Required.
//! - `GATE_LOG`: the log it signs for: `<origin> <verifier key>`. Required.
//! - `GATE_LOG_URL`: the log's address (`https://record.dulybound.org`). Required.
//! - `GATE_LOG_TOKEN`: lets the gate hand the log its stamped lines.
//! - `GATE_DATA`: a directory for the key, the copy of the log and the
//!   stamps (default `./data`).
//! - `GATE_BIND`: where to listen (default `127.0.0.1:7897`; `PORT` alone
//!   means `0.0.0.0:$PORT`).
//! - `GATE_GRACE_SECS`: how long the log has to include a stamped line
//!   (default 60).
//! - `GATE_STAMPS_PER_MINUTE`: default 60.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use rand::RngExt;
use record_gate::{router, Gate, Settings, GRACE};

fn seed(path: &std::path::Path) -> anyhow::Result<[u8; 32]> {
    if let Ok(hex) = std::fs::read_to_string(path) {
        return hex::decode(hex.trim()).ok().and_then(|b| b.try_into().ok()).with_context(|| format!("{} is not 32 bytes of hex", path.display()));
    }
    let seed: [u8; 32] = rand::rng().random();
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
        f.write_all(hex::encode(seed).as_bytes())?;
    }
    #[cfg(not(unix))]
    std::fs::write(path, hex::encode(seed))?;
    Ok(seed)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().init();
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    let data = PathBuf::from(env("GATE_DATA").unwrap_or_else(|| "data".into()));
    std::fs::create_dir_all(&data)?;
    let _alone = record_log::alone::alone(&data, Duration::from_secs(30))?;
    let log = env("GATE_LOG").context("GATE_LOG is not set")?;
    let (log_origin, log_vkey) = log.trim().split_once(char::is_whitespace).context("GATE_LOG is \"<origin> <verifier key>\"")?;
    let settings = Settings {
        name: env("GATE_NAME").context("GATE_NAME is not set")?,
        seed: seed(&data.join("gate.key"))?,
        log_origin: log_origin.to_owned(),
        log_vkey: log_vkey.trim().to_owned(),
        log_url: env("GATE_LOG_URL").context("GATE_LOG_URL is not set")?.trim_end_matches('/').to_owned(),
        log_token: env("GATE_LOG_TOKEN").unwrap_or_default(),
        grace: env("GATE_GRACE_SECS").and_then(|v| v.parse().ok()).map_or(GRACE, Duration::from_secs),
        stamps_per_minute: env("GATE_STAMPS_PER_MINUTE").and_then(|v| v.parse().ok()).unwrap_or(60),
    };
    let bind = env("GATE_BIND").or_else(|| env("PORT").map(|p| format!("0.0.0.0:{p}"))).unwrap_or_else(|| "127.0.0.1:7897".into());
    let gate = Arc::new(Gate::open(&data, settings)?);
    tracing::info!("verifier key: {}", gate.verifier_key());

    let handing = gate.clone();
    tokio::spawn(async move {
        let mut every = tokio::time::interval(Duration::from_secs(3));
        loop {
            every.tick().await;
            handing.hand_over().await;
        }
    });
    let listener = tokio::net::TcpListener::bind(&bind).await.with_context(|| format!("listening on {bind}"))?;
    tracing::info!("listening on {bind}");
    axum::serve(listener, router(gate)).with_graceful_shutdown(async { let _ = tokio::signal::ctrl_c().await; }).await?;
    Ok(())
}
