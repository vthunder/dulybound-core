//! FOR TESTS ONLY: see the library.

use serde_json::json;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let port: u16 = std::env::args().nth(1).and_then(|p| p.parse().ok()).unwrap_or(0);
    let r = record_dev::start(port).await?;
    println!("{}", json!({ "url": r.url, "audience": r.url, "log": r.log, "issuer": r.issuer, "issuer_key": r.issuer_key, "relay": { "url": r.relay_url, "audience": r.relay_url } }));
    std::future::pending::<()>().await;
    Ok(())
}
