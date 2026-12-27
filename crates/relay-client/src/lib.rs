//! The relay over HTTP (docs/relay.md). The caller brings its BrowserID
//! presentation for the relay's address and, to sign, the access key's seed
//! that made it. Use a fresh presentation to read with: the relay takes none
//! that signed something.

use dulybound_identity::{Issuers, Signer};
use relay_core::seal::SealingKey;
use relay_core::{Delivered, Message, Signed, Statement, StatementKind};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The relay refused, under this name.
    #[error("{rule}: {detail}")]
    Refused { rule: String, detail: String },
    #[error("no answer from the relay: {0}")]
    Unreachable(String),
    /// What came does not check.
    #[error("{0}")]
    Unchecked(String),
}

impl Error {
    #[must_use]
    pub fn rule(&self) -> Option<&str> {
        match self {
            Self::Refused { rule, .. } => Some(rule),
            _ => None,
        }
    }
}

impl From<relay_core::Error> for Error {
    fn from(e: relay_core::Error) -> Self {
        match e {
            relay_core::Error::Lookup(e) => Self::Unreachable(e),
            relay_core::Error::Invalid(e) => Self::Unchecked(e),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// A page of the caller's messages, not yet checked: [`Delivered::check`].
#[derive(Debug, Clone, Deserialize)]
pub struct Page {
    pub messages: Vec<Delivered>,
    pub next: u64,
    pub time_ms: u64,
}

#[derive(Clone)]
pub struct Client {
    url: String,
    audience: String,
    http: reqwest::Client,
    issuers: Issuers,
}

impl Client {
    /// `issuers` is where signers of what comes back are looked up.
    #[must_use]
    pub fn new(url: &str, audience: &str, issuers: Issuers) -> Self {
        Self { url: url.trim_end_matches('/').to_owned(), audience: audience.to_owned(), http: reqwest::Client::builder().connect_timeout(std::time::Duration::from_secs(10)).timeout(std::time::Duration::from_secs(30)).build().unwrap_or_default(), issuers }
    }

    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    async fn answer<T: DeserializeOwned>(req: reqwest::RequestBuilder) -> Result<T> {
        let res = req.send().await.map_err(|e| Error::Unreachable(e.to_string()))?;
        let status = res.status();
        let body: Value = res.json().await.map_err(|e| Error::Unreachable(e.to_string()))?;
        if !status.is_success() {
            let text = |k: &str| body.get(k).and_then(Value::as_str).unwrap_or_default().to_owned();
            return Err(Error::Refused { rule: if text("error").is_empty() { format!("http_{}", status.as_u16()) } else { text("error") }, detail: text("detail") });
        }
        serde_json::from_value(body).map_err(|e| Error::Unchecked(e.to_string()))
    }

    /// Sends a signed message.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] names the rule.
    pub async fn send(&self, message: &Signed) -> Result<()> {
        Self::answer::<Value>(self.http.post(format!("{}/v1/messages", self.url)).json(message)).await.map(|_| ())
    }

    /// The caller's messages after `after`, waiting up to `wait_secs`.
    ///
    /// # Errors
    ///
    /// If the relay refuses or does not answer.
    pub async fn read(&self, presentation: &str, after: u64, wait_secs: u64) -> Result<Page> {
        let req = self.http.get(format!("{}/v1/messages", self.url)).query(&[("after", after), ("wait", wait_secs)]).timeout(std::time::Duration::from_secs(wait_secs + 30));
        Self::answer(req.header("authorization", format!("BrowserID {presentation}"))).await
    }

    /// Who sent a message to `me`, and the message, checked back to the
    /// sender's issuer. It is still sealed: [`Message::unseal`].
    ///
    /// # Errors
    ///
    /// [`Error::Unreachable`] if an issuer could not be looked up for now;
    /// [`Error::Unchecked`] if it does not check, and never will.
    pub async fn open(&self, me: &str, d: &Delivered) -> Result<(Message, Signer)> {
        Ok(d.check(me, &self.audience, &self.issuers).await?)
    }

    /// Tells the relay a message was read: it forgets it.
    ///
    /// # Errors
    ///
    /// If the relay refuses or does not answer.
    pub async fn done(&self, presentation: &str, place: u64) -> Result<()> {
        let req = self.http.delete(format!("{}/v1/messages/{place}", self.url)).header("authorization", format!("BrowserID {presentation}"));
        Self::answer::<Value>(req).await.map(|_| ())
    }

    /// Leaves a signed statement.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] names the rule.
    pub async fn state(&self, statement: &Signed) -> Result<()> {
        Self::answer::<Value>(self.http.post(format!("{}/v1/statements", self.url)).json(statement)).await.map(|_| ())
    }

    /// What `identity` has said of `kind`, newest first, each checked back to
    /// its issuer. Ones that do not check are left out: the relay may hold
    /// back a statement, and cannot make one up.
    ///
    /// # Errors
    ///
    /// If the relay does not answer, or an issuer could not be looked up.
    pub async fn statements(&self, identity: &str, kind: StatementKind) -> Result<Vec<(Statement, Signer)>> {
        #[derive(Deserialize)]
        struct Left {
            signed: Signed,
        }
        #[derive(Deserialize)]
        struct All {
            statements: Vec<Left>,
        }
        let mut url = reqwest::Url::parse(&self.url).map_err(|e| Error::Unreachable(e.to_string()))?;
        url.path_segments_mut().map_err(|()| Error::Unreachable("the relay's address has no path".into()))?.pop_if_empty().extend(["v1", "statements", identity]);
        let all: All = Self::answer(self.http.get(url).query(&[("kind", kind)])).await?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mut out = Vec::new();
        for left in all.statements {
            match left.signed.check_relayed::<Statement>(&self.audience, &self.issuers).await {
                Ok((s, who, _)) if s.by == identity && s.kind == kind && s.expires_at > now => out.push((s, who)),
                Ok(_) | Err(relay_core::Error::Invalid(_)) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(out)
    }

    /// The keys to seal a message for `identity` to.
    ///
    /// # Errors
    ///
    /// As [`Self::statements`].
    pub async fn keys(&self, identity: &str) -> Result<Vec<SealingKey>> {
        Ok(self.statements(identity, StatementKind::SealingKey).await?.iter().filter_map(|(s, _)| s.key().ok()).collect())
    }
}
