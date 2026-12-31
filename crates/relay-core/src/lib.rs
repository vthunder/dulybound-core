//! What goes through the Dulybound relay (docs/relay.md): messages, signed by
//! their sender and sealed to their reader, and the statements an identity
//! leaves at the relay for anyone to fetch: the keys to seal to, a service's
//! card.

pub mod seal;

use base64::prelude::*;
use browserid_core::KeyPair;
use dulybound_identity::{made_at_ms, Issuers, Signer};
use record_core::deal::canonical;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;

use seal::{SealingKey, Wrapped};

/// The scope a grant must carry to send, to read, and to leave statements.
pub const SCOPE: &str = "message";
/// The most a message's text may weigh before sealing.
pub const TEXT_MAX: usize = 64 * 1024;
/// The longest the relay keeps a message.
pub const KEEP_SECS: u64 = 7 * 24 * 3600;
/// The longest a statement may stand.
pub const STATEMENT_SECS: u64 = 366 * 24 * 3600;
/// How far from the time the relay took a message its signature may be.
const SLACK_MS: u64 = 10 * 60 * 1000;

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// Whether something signed at `at_ms` to stand until `expires_at` (seconds)
/// stands now, and for no longer than `most` seconds in all. The relay holds
/// to this; a reader does not have to believe that it did.
fn stands(at_ms: u64, expires_at: u64, most: u64) -> Result<(), Error> {
    let until = expires_at.saturating_mul(1000);
    if until.saturating_add(SLACK_MS) < now_ms() {
        return Err(invalid("it has run out"));
    }
    if until > at_ms.saturating_add(most * 1000 + SLACK_MS) {
        return Err(invalid("it says it stands for longer than may be"));
    }
    Ok(())
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    /// An issuer's key could not be found for now. Worth trying again.
    #[error("looking up an issuer: {0}")]
    Lookup(String),
    #[error("{0}")]
    Invalid(String),
}

fn invalid(why: impl Into<String>) -> Error {
    Error::Invalid(why.into())
}

/// What an object is signed as. Each has its own label, so that a signature
/// over one can never pass for another.
pub trait Object: Serialize + DeserializeOwned {
    const LABEL: &'static str;
    /// The identity that signs it.
    fn by(&self) -> &str;
}

/// An object, signed as entries are: its canonical JSON, a BrowserID
/// presentation for the relay's address, and the access key's signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed {
    /// Canonical JSON, base64url.
    pub object: String,
    pub presentation: String,
    /// Over the object's label, a newline, and its bytes; base64url.
    pub signature: String,
}

impl Signed {
    /// Signs `object` with the access key whose seed made `presentation`.
    ///
    /// # Errors
    ///
    /// If the seed is not a key.
    pub fn new<T: Object>(object: &T, presentation: &str, access_seed: &[u8; 32]) -> Result<Self, Error> {
        let key = KeyPair::from_seed(access_seed).map_err(|e| invalid(e.to_string()))?;
        let bytes = canonical(&serde_json::to_value(object).expect("an object is JSON")).into_bytes();
        Ok(Self { signature: BASE64_URL_SAFE_NO_PAD.encode(key.sign(&labelled::<T>(&bytes))), object: BASE64_URL_SAFE_NO_PAD.encode(bytes), presentation: presentation.to_owned() })
    }

    /// The object, which must be in canonical form. Checks no signature.
    ///
    /// # Errors
    ///
    /// If it is not one.
    pub fn open<T: Object>(&self) -> Result<T, Error> {
        let bytes = self.bytes()?;
        let value: Value = serde_json::from_slice(&bytes).map_err(|e| invalid(e.to_string()))?;
        if canonical(&value).as_bytes() != bytes {
            return Err(invalid("not in canonical JSON"));
        }
        serde_json::from_value(value).map_err(|e| invalid(e.to_string()))
    }

    fn bytes(&self) -> Result<Vec<u8>, Error> {
        BASE64_URL_SAFE_NO_PAD.decode(&self.object).map_err(|_| invalid("object is not base64url"))
    }

    /// Checks that `who`, whose presentation this carries, signed the object
    /// and may.
    ///
    /// # Errors
    ///
    /// Says what does not check.
    pub fn check<T: Object>(&self, who: &Signer) -> Result<T, Error> {
        let object: T = self.open()?;
        if object.by() != who.actor {
            return Err(invalid(format!("{} did not sign this", object.by())));
        }
        if !who.may(SCOPE) {
            return Err(invalid(format!("the grant does not carry {SCOPE}")));
        }
        let signature = BASE64_URL_SAFE_NO_PAD.decode(&self.signature).map_err(|_| invalid("signature is not base64url"))?;
        who.access_key.verify(&labelled::<T>(&self.bytes()?), &signature).map_err(|_| invalid("the signature is not over this object"))?;
        Ok(object)
    }

    /// Checks an object that came through the relay, back to its signer's
    /// issuer, as of when it was signed. `audience` is the relay's address.
    ///
    /// # Errors
    ///
    /// As [`Error`].
    pub async fn check_relayed<T: Object>(&self, audience: &str, issuers: &Issuers) -> Result<(T, Signer, u64), Error> {
        let at = made_at_ms(&self.presentation).ok_or_else(|| invalid("the presentation does not say when it was made"))?;
        let who = issuers.signer_at(&self.presentation, audience, at).await.map_err(|e| match e {
            dulybound_identity::Error::Lookup(e) => Error::Lookup(e),
            dulybound_identity::Error::Invalid(e) => invalid(e),
        })?;
        Ok((self.check(&who)?, who, at))
    }
}

fn labelled<T: Object>(bytes: &[u8]) -> Vec<u8> {
    [T::LABEL.as_bytes(), b"\n", bytes].concat()
}

/// A message as it travels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub v: u32,
    pub from: String,
    pub to: String,
    /// 16 random bytes, base64url: what a reply names.
    pub id: String,
    /// UNIX seconds. The relay drops it then.
    pub expires_at: u64,
    /// The text's key, sealed to each of the reader's keys.
    pub keys: Vec<Wrapped>,
    /// The text, encrypted, base64url.
    pub body: String,
}

impl Object for Message {
    const LABEL: &'static str = "dulybound-relay/v1/message";
    fn by(&self) -> &str {
        &self.from
    }
}

/// What a message says, once opened.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Text {
    /// What kind of thing it says. `text` is for people and models; services
    /// name their own.
    #[serde(rename = "type")]
    pub kind: String,
    /// The id of the message it answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub re: Option<String>,
    #[serde(default)]
    pub body: Value,
}

/// The parts of a message its encryption is bound to.
fn header(m: &Message) -> Vec<u8> {
    canonical(&serde_json::json!({ "v": m.v, "from": m.from, "to": m.to, "id": m.id, "expires_at": m.expires_at })).into_bytes()
}

impl Message {
    /// Whether it is sealed to the key with this id.
    #[must_use]
    pub fn is_for(&self, key: &str) -> bool {
        self.keys.iter().any(|w| w.key == key)
    }

    /// Seals `text` to every one of `keys`, the reader's.
    ///
    /// # Errors
    ///
    /// If there is no key, or the text is too long.
    pub fn seal(from: &str, to: &str, keys: &[SealingKey], text: &Text, expires_at: u64) -> Result<Self, Error> {
        if keys.is_empty() {
            return Err(invalid(format!("{to} has left no key to seal to")));
        }
        let plain = canonical(&serde_json::to_value(text).expect("a text is JSON")).into_bytes();
        if plain.len() > TEXT_MAX {
            return Err(invalid(format!("a message is at most {TEXT_MAX} bytes; put more in the deal's store")));
        }
        let id: [u8; 16] = rand::random();
        let mut m = Self { v: 1, from: from.to_owned(), to: to.to_owned(), id: BASE64_URL_SAFE_NO_PAD.encode(id), expires_at, keys: Vec::new(), body: String::new() };
        let (aad, content) = (header(&m), rand::random::<[u8; 32]>());
        m.body = BASE64_URL_SAFE_NO_PAD.encode(seal::encrypt(&content, &aad, &plain));
        m.keys = keys.iter().map(|k| k.wrap(&content, &aad)).collect();
        Ok(m)
    }

    /// Opens a message with the reader's key.
    ///
    /// # Errors
    ///
    /// If it is not sealed to that key, or was altered.
    pub fn unseal(&self, key: &seal::SecretKey) -> Result<Text, Error> {
        let aad = header(self);
        let wrapped = self.keys.iter().find(|w| w.key == key.id()).ok_or_else(|| invalid("the message is not sealed to this key"))?;
        let content = key.unwrap(wrapped, &aad).ok_or_else(|| invalid("the message's key does not open"))?;
        let body = BASE64_URL_SAFE_NO_PAD.decode(&self.body).map_err(|_| invalid("body is not base64url"))?;
        let plain = seal::decrypt(&content, &aad, &body).ok_or_else(|| invalid("the message does not open"))?;
        serde_json::from_slice(&plain).map_err(|e| invalid(e.to_string()))
    }
}

/// A message with the time the relay took it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Delivered {
    /// Its place in the reader's mailbox.
    pub place: u64,
    pub time_ms: u64,
    pub signed: Signed,
}

impl Delivered {
    /// Checks who sent it. `me` must be whom it is to.
    ///
    /// # Errors
    ///
    /// As [`Error`].
    pub async fn check(&self, me: &str, audience: &str, issuers: &Issuers) -> Result<(Message, Signer), Error> {
        let (message, who, at) = self.signed.check_relayed::<Message>(audience, issuers).await?;
        if message.to != me {
            return Err(invalid("the message is to someone else"));
        }
        if at.abs_diff(self.time_ms) > SLACK_MS {
            return Err(invalid("the message was not signed when the relay says it came"));
        }
        stands(at, message.expires_at, KEEP_SECS)?;
        Ok((message, who))
    }
}

/// Something an identity says to anyone who asks, until it expires.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    pub v: u32,
    pub by: String,
    pub kind: StatementKind,
    pub body: Value,
    /// UNIX seconds.
    pub expires_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatementKind {
    /// "Seal to this key": `{"key": "mlkem768:…"}`. One for each device.
    SealingKey,
    /// What a service offers and charges. One for each identity.
    Card,
}

impl Object for Statement {
    const LABEL: &'static str = "dulybound-relay/v1/statement";
    fn by(&self) -> &str {
        &self.by
    }
}

impl Statement {
    /// Checks a statement that came from the relay, back to its signer's
    /// issuer, and that it stands.
    ///
    /// # Errors
    ///
    /// As [`Error`].
    pub async fn check(signed: &Signed, audience: &str, issuers: &Issuers) -> Result<(Self, Signer), Error> {
        let (s, who, at) = signed.check_relayed::<Self>(audience, issuers).await?;
        stands(at, s.expires_at, STATEMENT_SECS)?;
        Ok((s, who))
    }

    /// "Seal to this key."
    #[must_use]
    pub fn sealing_key(by: &str, key: &SealingKey, expires_at: u64) -> Self {
        Self { v: 1, by: by.to_owned(), kind: StatementKind::SealingKey, body: serde_json::json!({ "key": key.to_string() }), expires_at }
    }

    /// What tells one of an identity's statements of a kind from another: a
    /// new one takes the place of the one with the same name.
    ///
    /// # Errors
    ///
    /// If its body is not what its kind has.
    pub fn name(&self) -> Result<String, Error> {
        match self.kind {
            StatementKind::SealingKey => Ok(self.key()?.id()),
            StatementKind::Card if self.body.is_object() => Ok(String::new()),
            StatementKind::Card => Err(invalid("a card's body is an object")),
        }
    }

    /// The key in a sealing-key statement.
    ///
    /// # Errors
    ///
    /// If there is none.
    pub fn key(&self) -> Result<SealingKey, Error> {
        self.body.get("key").and_then(Value::as_str).and_then(SealingKey::parse).ok_or_else(|| invalid("the statement holds no ML-KEM-768 key"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use seal::SecretKey;
    use serde_json::json;

    fn text() -> Text {
        Text { kind: "text".into(), re: None, body: json!({ "text": "ten pages by Friday?" }) }
    }

    #[test]
    fn a_message_opens_with_any_of_its_readers_keys_and_no_other() {
        let (phone, laptop, other) = (SecretKey::generate(), SecretKey::generate(), SecretKey::generate());
        let m = Message::seal("a@x.test", "b@y.test", &[phone.public(), laptop.public()], &text(), 9).unwrap();
        assert_eq!(m.unseal(&phone).unwrap(), text());
        assert_eq!(m.unseal(&laptop).unwrap(), text());
        assert!(m.unseal(&other).is_err());
        assert!(!serde_json::to_string(&m).unwrap().contains("Friday"));
        assert!(Message::seal("a@x.test", "b@y.test", &[], &text(), 9).is_err());
    }

    #[test]
    fn a_message_moved_to_another_envelope_does_not_open() {
        let key = SecretKey::generate();
        let m = Message::seal("a@x.test", "b@y.test", &[key.public()], &text(), 9).unwrap();
        for moved in [
            Message { from: "mallory@x.test".into(), ..m.clone() },
            Message { to: "c@y.test".into(), ..m.clone() },
            Message { expires_at: 10, ..m.clone() },
            Message { id: "AAAAAAAAAAAAAAAAAAAAAA".into(), ..m.clone() },
        ] {
            assert!(moved.unseal(&key).is_err());
        }
        // Another message's text under this one's key.
        let n = Message::seal("a@x.test", "b@y.test", &[key.public()], &text(), 9).unwrap();
        assert!(Message { body: n.body, ..m }.unseal(&key).is_err());
    }

    #[test]
    fn a_text_is_of_limited_size() {
        let long = Text { body: json!("x".repeat(TEXT_MAX)), ..text() };
        assert!(Message::seal("a@x.test", "b@y.test", &[SecretKey::generate().public()], &long, 9).is_err());
    }

    #[test]
    fn a_statements_name_is_its_keys_id() {
        let (one, two) = (SecretKey::generate(), SecretKey::generate());
        let name = |k: &SecretKey| Statement::sealing_key("a@x.test", &k.public(), 9).name().unwrap();
        assert_eq!(name(&one), one.id());
        assert_ne!(name(&one), name(&two));
        let bad = Statement { body: json!({ "key": "mlkem768:AAAA" }), ..Statement::sealing_key("a@x.test", &one.public(), 9) };
        assert!(bad.name().is_err());
    }
}
