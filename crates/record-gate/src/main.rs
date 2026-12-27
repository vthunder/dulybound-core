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
//! - `GATE_LIMITS`: how many stamps, as [`record_gate::limits`] has it
//!   (default `120/10000,10/100,30/2000,5/50`).
//! - `GATE_AUDIENCE`: the log's address as sign-ins name it (default
//!   `GATE_LOG_URL`), and `GATE_ACCEPTED_FALLBACKS`: fallback issuers
//!   accepted, separated by commas (default `browserid.me`).
//! - `GATE_LOST_STAMPS_BELOW`: only for a gate whose data is older than what
//!   it signed (restored from a backup, or gone). The log then holds stamped
//!   lines the gate no longer knows, and it would never sign again. Set it to
//!   the log's size, look at those lines, and take it away after.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use rand::RngExt;
use record_gate::{router, Gate, Settings, GRACE};
use record_log::signed::Verify;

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
        pause_over: Duration::from_millis(record_core::line::PAUSE_OVER_MS),
        limits: env("GATE_LIMITS").map(|v| v.parse()).transpose().map_err(|e| anyhow::anyhow!("GATE_LIMITS: {e}"))?.unwrap_or_default(),
        sign_in: Some(Verify::new(&record_log::signed::Settings {
            audience: env("GATE_AUDIENCE").or_else(|| env("GATE_LOG_URL")).unwrap_or_default().trim_end_matches('/').to_owned(),
            accepted_fallbacks: env("GATE_ACCEPTED_FALLBACKS").unwrap_or_else(|| "browserid.me".into()).split(',').map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect(),
            trust_issuers: Vec::new(),
            dev: false,
        })?),
        lost_stamps_below: env("GATE_LOST_STAMPS_BELOW").map(|v| v.parse()).transpose().context("GATE_LOST_STAMPS_BELOW is a number")?.unwrap_or(0),
    };
    let bind = env("GATE_BIND").or_else(|| env("PORT").map(|p| format!("0.0.0.0:{p}"))).unwrap_or_else(|| "127.0.0.1:7897".into());
    let gate = Arc::new(Gate::open(&data, settings)?);
    tracing::info!("verifier key: {}", gate.verifier_key());

    let handing = gate.clone();
    tokio::spawn(async move { handing.keep_handing_over().await });
    let listener = tokio::net::TcpListener::bind(&bind).await.with_context(|| format!("listening on {bind}"))?;
    tracing::info!("listening on {bind}");
    axum::serve(listener, router(gate)).with_graceful_shutdown(record_log::alone::told_to_stop()).await?;
    Ok(())
}
