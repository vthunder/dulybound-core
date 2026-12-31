//! The relay, as a service. Settings come from the environment:
//!
//! - `RELAY_AUDIENCE`: the relay's address (`https://relay.dulybound.org`),
//!   which every BrowserID presentation must name. Required.
//! - `RELAY_DATA`: a directory for the database (default `./data`).
//! - `RELAY_BIND`: where to listen (default `127.0.0.1:7897`; `PORT` alone
//!   means `0.0.0.0:$PORT`).
//! - `RELAY_ACCEPTED_FALLBACKS`: fallback issuers accepted, separated by
//!   commas (default `browserid.me`).
//! - `RELAY_AGENT_PER_HOUR` (200), `RELAY_PERSON_PER_HOUR` (600),
//!   `RELAY_BETWEEN_PER_HOUR` (20, two agents, both ways together),
//!   `RELAY_IN_A_ROW` (10, with none back within the hour): how many messages.
//! - `RELAY_STATED_PER_HOUR` (300): statements of one person's agents.
//!   `RELAY_PERSON_MB` (32): what waits of theirs. `RELAY_FREE_MB` (2048):
//!   with less than this free on the disk nothing new is taken.
//! - `RELAY_DEV=1` with `RELAY_TRUST_ISSUER=domain=key,...`: development
//!   only; issuers trusted by a pinned key, no revocation checks.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use dulybound_identity::live::{Settings, Verify};
use dulybound_relay::{router, Limits, Relay};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().init();
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    let list = |k: &str, d: &str| env(k).unwrap_or_else(|| d.into()).split(',').map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect::<Vec<_>>();
    let audience = env("RELAY_AUDIENCE").context("RELAY_AUDIENCE is not set")?;
    let data = PathBuf::from(env("RELAY_DATA").unwrap_or_else(|| "data".into()));
    std::fs::create_dir_all(&data)?;
    let bind = env("RELAY_BIND").or_else(|| env("PORT").map(|p| format!("0.0.0.0:{p}"))).unwrap_or_else(|| "127.0.0.1:7897".into());
    let settings = Settings {
        audience: audience.clone(),
        accepted_fallbacks: list("RELAY_ACCEPTED_FALLBACKS", "browserid.me"),
        trust_issuers: list("RELAY_TRUST_ISSUER", "").iter().filter_map(|s| s.split_once('=').map(|(d, k)| (d.to_owned(), k.to_owned()))).collect(),
        dev: matches!(env("RELAY_DEV").as_deref(), Some("1" | "true" | "yes")),
    };
    if settings.dev {
        tracing::warn!("RELAY_DEV is on: pinned issuers, no revocation checks");
    }
    let most = |k: &str, d: u64| env(k).map_or(Ok(d), |v| v.trim().parse().ok().filter(|n| *n > 0).with_context(|| format!("{k} is not a number above zero")));
    let d = Limits::default();
    let limits = Limits {
        sent_per_hour: most("RELAY_AGENT_PER_HOUR", d.sent_per_hour)?,
        person_per_hour: most("RELAY_PERSON_PER_HOUR", d.person_per_hour)?,
        between_per_hour: most("RELAY_BETWEEN_PER_HOUR", d.between_per_hour)?,
        in_a_row: most("RELAY_IN_A_ROW", d.in_a_row)?,
        stated_per_hour: most("RELAY_STATED_PER_HOUR", d.stated_per_hour)?,
        person_bytes: most("RELAY_PERSON_MB", d.person_bytes >> 20)?.saturating_mul(1 << 20),
        free_bytes: most("RELAY_FREE_MB", d.free_bytes >> 20)?.saturating_mul(1 << 20),
        ..d
    };
    tracing::info!(?limits, "what one may send");
    let relay = Arc::new(Relay::open(&data.join("relay.sqlite"), Verify::new(&settings)?, limits)?);
    tracing::info!(audience, waiting = relay.waiting()?, "the relay is open");
    tokio::spawn(relay.clone().keep_tidy(std::time::Duration::from_secs(60)));
    let listener = tokio::net::TcpListener::bind(&bind).await.with_context(|| format!("listening on {bind}"))?;
    tracing::info!("listening on {bind}");
    axum::serve(listener, router(relay)).with_graceful_shutdown(async { let _ = tokio::signal::ctrl_c().await; }).await?;
    Ok(())
}
