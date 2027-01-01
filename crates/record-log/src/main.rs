//! The record's log, as a service. Settings come from the environment:
//!
//! - `RECORD_ORIGIN`: the log's name, URL-like with no scheme
//!   (`record.dulybound.org/log`). Required.
//! - `RECORD_DATA`: a directory for the database, the key and the public
//!   files (default `./data`).
//! - `RECORD_BIND`: where to listen (default `127.0.0.1:7896`; `PORT` alone
//!   means `0.0.0.0:$PORT`).
//! - `RECORD_WITNESSES`: the countersigners every state needs, one per line
//!   or separated by `;`: `<submission url> <verifier key>`. The gate last:
//!   what it signed is then what was published, and it judges pauses by that.
//! - `RECORD_GATHER_MS`: how long to gather lines before signing a state
//!   (default 250).
//! - `RECORD_ADMIN_TOKEN`: lets operators place a line as given. Unset: off.
//! - `RECORD_RETIRE_TOKEN`: lets operators retire an identity. Unset: off.
//! - `RECORD_DELETE`: whether the private data of a deal that is over goes
//!   once its time has come (`Deal::kept_until_ms`): `yes`; `say` (the usual)
//!   only writes in the log which deals it would be; `no`. Each
//!   hour at most `RECORD_DELETE_MOST` (200) go, the longest due first. An
//!   error in the log says if one is still here a day after its time.
//! - `RECORD_GATE_TOKEN`: lets a gate hand in the lines it stamped. Each
//!   must carry the signature of one of `RECORD_WITNESSES`.
//! - `RECORD_AUDIENCE`: the record's address (`https://record.dulybound.org`),
//!   which every BrowserID presentation must name. Unset: the log takes no
//!   entries and serves no deals.
//! - `RECORD_ACCEPTED_FALLBACKS`: fallback issuers accepted, separated by
//!   commas (default `browserid.me`).
//! - What one person may use up (see `Limits`; the usual in brackets):
//!   `RECORD_OFFERS_PER_DAY` (500), `RECORD_OFFERS_STANDING` (100),
//!   `RECORD_OFFERS_TO_ONE` (20), `RECORD_DEAL_MB` (32, content in one deal),
//!   `RECORD_PERSON_MB` (1024, content in all). `RECORD_FREE_MB` (2048): with
//!   less than this free on the disk, no new offers, and content only for
//!   deals under way.
//! - `RECORD_DEV=1` with `RECORD_TRUST_ISSUER=domain=key,...`: development
//!   only; issuers trusted by a pinned key, no revocation checks.
//!
//! The log's key is 32 random bytes kept in `<data>/log.key`, made on first
//! start. Whoever has it can sign states as this log.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context};
use rand::RngExt;
use record_core::keys::key;
use record_log::alone::alone;
use record_log::deals::{Deals, Limits};
use record_log::http::{router, App};
use record_log::signed::{Settings, Verify};
use record_log::store::Store;
use record_log::log::Log;
use record_log::sequencer::{Options, Sequencer};
use record_log::witness::Witness;

fn seed(path: &Path) -> anyhow::Result<[u8; 32]> {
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
    let origin = env("RECORD_ORIGIN").context("RECORD_ORIGIN is not set")?;
    let data = PathBuf::from(env("RECORD_DATA").unwrap_or_else(|| "data".into()));
    std::fs::create_dir_all(&data)?;
    let bind = env("RECORD_BIND").or_else(|| env("PORT").map(|p| format!("0.0.0.0:{p}"))).unwrap_or_else(|| "127.0.0.1:7896".into());

    // `record-log take-back <a gate's copy.sqlite>`: docs/restore.md.
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !args.is_empty() {
        let [command, copy] = args.as_slice() else { bail!("record-log take-back <copy.sqlite>") };
        anyhow::ensure!(command == "take-back", "the one command is take-back");
        let _alone = alone(&data, Duration::from_secs(30))?;
        // A new key would make another log of it.
        anyhow::ensure!(data.join("log.key").exists(), "{} holds no log.key", data.display());
        let key = key(&origin, &seed(&data.join("log.key"))?).map_err(|e| anyhow::anyhow!("RECORD_ORIGIN: {e}"))?;
        let (had, has) = Log::open(&data.join("log.sqlite"), &data.join("public"), key)?.take_back(Path::new(copy))?;
        println!("the log had {had} lines and has {has}");
        return Ok(());
    }

    let mut witnesses = Vec::new();
    for w in env("RECORD_WITNESSES").unwrap_or_default().split([';', '\n']).map(str::trim).filter(|w| !w.is_empty()) {
        let Some((url, vkey)) = w.split_once(char::is_whitespace) else { bail!("RECORD_WITNESSES: each is \"<url> <verifier key>\"") };
        witnesses.push(Witness::new(url, vkey.trim()).map_err(|e| anyhow::anyhow!("RECORD_WITNESSES: {url}: {e}"))?);
    }
    let countersigners: Vec<String> = env("RECORD_WITNESSES")
        .unwrap_or_default()
        .split([';', '\n'])
        .filter_map(|w| w.trim().split_once(char::is_whitespace).map(|(_, k)| k.trim().to_owned()))
        .collect();

    let _alone = alone(&data, Duration::from_secs(30))?;
    let key = key(&origin, &seed(&data.join("log.key"))?).map_err(|e| anyhow::anyhow!("RECORD_ORIGIN: {e}"))?;
    let public = data.join("public");
    let log = Log::open(&data.join("log.sqlite"), &public, key)?;
    log.only_grows()?;
    tracing::info!(origin, size = log.size()?, witnesses = witnesses.len(), "the log is open");
    tracing::info!("verifier key: {}", log.verifier_key());
    if witnesses.is_empty() {
        tracing::warn!("no countersigners: states are published on the log's signature alone");
    }

    let gather = Duration::from_millis(env("RECORD_GATHER_MS").and_then(|v| v.parse().ok()).unwrap_or(250));
    let sequencer = Sequencer::start(log, Options { gather, witnesses, gate_token: env("RECORD_GATE_TOKEN").unwrap_or_default(), ..Options::default() });
    let deals = match env("RECORD_AUDIENCE") {
        Some(audience) => {
            let list = |k: &str, d: &str| env(k).unwrap_or_else(|| d.into()).split(',').map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect::<Vec<_>>();
            let settings = Settings {
                audience: audience.clone(),
                accepted_fallbacks: list("RECORD_ACCEPTED_FALLBACKS", "browserid.me"),
                trust_issuers: list("RECORD_TRUST_ISSUER", "").iter().filter_map(|s| s.split_once('=').map(|(d, k)| (d.to_owned(), k.to_owned()))).collect(),
                dev: matches!(env("RECORD_DEV").as_deref(), Some("1" | "true" | "yes")),
            };
            if settings.dev {
                tracing::warn!("RECORD_DEV is on: pinned issuers, no revocation checks");
            }
            let deals = Deals::new(sequencer.clone(), Store::open(&data.join("store.sqlite"))?, Verify::new(&settings)?).with_retiring(env("RECORD_RETIRE_TOKEN").unwrap_or_default());
            let most = |k: &str, d: u64| env(k).map_or(Ok(d), |v| v.trim().parse().ok().filter(|n| *n > 0).with_context(|| format!("{k} is not a number above zero")));
            let (d, mib) = (Limits::default(), 1024 * 1024);
            let limits = Limits {
                offers_per_day: most("RECORD_OFFERS_PER_DAY", d.offers_per_day)?,
                offers_standing: most("RECORD_OFFERS_STANDING", d.offers_standing)?,
                offers_to_one: most("RECORD_OFFERS_TO_ONE", d.offers_to_one)?,
                deal_bytes: most("RECORD_DEAL_MB", d.deal_bytes / mib)?.saturating_mul(mib),
                person_bytes: most("RECORD_PERSON_MB", d.person_bytes / mib)?.saturating_mul(mib),
                free_bytes: most("RECORD_FREE_MB", d.free_bytes / mib)?.saturating_mul(mib),
                ..d
            };
            tracing::info!(?limits, free = serving::free_bytes(&data), "what one person may use up");
            let deals = deals.with_limits(limits, &data);
            let deals = if env("RECORD_GATE_TOKEN").is_some() { deals.with_gate() } else { deals };
            deals.repair()?;
            tracing::info!(audience, "taking entries");
            let deals = std::sync::Arc::new(deals);
            let at_once = usize::try_from(most("RECORD_DELETE_MOST", 200)?)?;
            match env("RECORD_DELETE").as_deref() {
                None | Some("say") => drop(tokio::spawn(deals.clone().keep_letting_go(Duration::from_secs(3600), at_once, true))),
                Some("yes") => drop(tokio::spawn(deals.clone().keep_letting_go(Duration::from_secs(3600), at_once, false))),
                Some("no") => {}
                Some(other) => bail!("RECORD_DELETE is yes, say or no, not {other}"),
            }
            Some(deals)
        }
        None => {
            tracing::warn!("RECORD_AUDIENCE is not set: the log takes no entries");
            None
        }
    };
    let app = App { sequencer, countersigners, admin_token: env("RECORD_ADMIN_TOKEN").unwrap_or_default(), gate_token: env("RECORD_GATE_TOKEN").unwrap_or_default() };
    let listener = tokio::net::TcpListener::bind(&bind).await.with_context(|| format!("listening on {bind}"))?;
    tracing::info!("listening on {bind}");
    let running = app.sequencer.clone();
    let serve = axum::serve(listener, router(app, deals, public)).with_graceful_shutdown(record_log::alone::told_to_stop());
    tokio::select! {
        served = async { serve.await } => Ok(served?),
        // Better to be started again than to answer and take nothing.
        // Long reads would keep it from ending for up to a minute.
        () = async { record_log::alone::told_to_stop().await; tokio::time::sleep(Duration::from_secs(2)).await } => Ok(()),
        () = running.stopped() => bail!("the task that places lines has ended"),
    }
}
