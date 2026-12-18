//! A signed entry with its private half: what the log applies the rules to
//! (docs/entries.md, "Public entries, and two halves").

use base64::prelude::*;
use serde_json::{json, Map, Value};

use crate::deal::{canonical, Entry, Kind, Refusal};
use crate::signed::{content_hash, Signed};

impl Kind {
    /// Whether the record serves entries of this kind to anyone.
    #[must_use]
    pub fn is_public(self) -> bool {
        matches!(self, Self::Approved | Self::Ended | Self::Paid | Self::Unpaid | Self::Settled | Self::Refunded | Self::Adjudicator | Self::Opened | Self::Ruling)
    }

    /// Whether the body has a public and a private half.
    #[must_use]
    pub fn has_halves(self) -> bool {
        matches!(self, Self::Proposal | Self::Approved | Self::Opened | Self::Ruling)
    }

    /// The members a body (or its public half) may have, for the kinds an
    /// outsider gets to read.
    fn plain_members(self) -> Option<&'static [&'static str]> {
        Some(match self {
            Self::Proposal => &["parties", "roles", "adjudicator", "paymaster"],
            Self::Acceptance | Self::Approved | Self::Opened | Self::Settled | Self::Refunded => &[],
            Self::Dispute => &["note"],
            Self::Ended => &["reason"],
            Self::Paid => &["accepted", "late", "value_band", "currency"],
            Self::Unpaid => &["debtor", "creditor", "value_band", "currency", "ruled"],
            Self::Adjudicator => &["from", "to"],
            Self::Ruling => &["outcome"],
            _ => return None,
        })
    }
}

/// A body of two halves, from a public half and the private fields: the
/// body to sign, and the private half (salted) to send with the entry.
/// `salt` is 32 random bytes.
#[must_use]
pub fn halves(public: Value, private: Value, salt: &[u8; 32]) -> (Value, Value) {
    let mut half = match private {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    half.insert("salt".into(), Value::String(BASE64_URL_SAFE_NO_PAD.encode(salt)));
    let half = Value::Object(half);
    (json!({ "public": public, "private": private_hash(&half) }), half)
}

/// The hash of a private half, as the entry carries it.
#[must_use]
pub fn private_hash(half: &Value) -> String {
    content_hash(canonical(half).as_bytes())
}

/// A signed entry, opened, with its private half if it has one.
#[derive(Debug, Clone, PartialEq)]
pub struct Full {
    pub entry: Entry,
    pub private: Option<Value>,
    /// The SHA-256 of the signed entry, `sha256:` and hex.
    pub hash: String,
}

impl Full {
    /// Opens a signed entry. `private` is its private half.
    ///
    /// # Errors
    ///
    /// If it is not an entry, or the private half is missing, not expected,
    /// unsalted, or not the one the entry carries the hash of.
    pub fn open(signed: &Signed, private: Option<Value>) -> Result<Self, Refusal> {
        let entry = signed.entry()?;
        let bad = |detail: &str| Refusal { rule: "bad_private", detail: detail.into() };
        match (entry.kind.has_halves(), &private) {
            (false, None) => {}
            (false, Some(_)) => return Err(bad("this kind of entry has no private half")),
            (true, None) => return Err(bad("the entry's private half must come with it")),
            (true, Some(half)) => {
                let salted = half.get("salt").and_then(Value::as_str).and_then(|s| BASE64_URL_SAFE_NO_PAD.decode(s).ok()).is_some_and(|s| s.len() == 32);
                if !salted {
                    return Err(bad("a private half is an object with a salt of 32 bytes, base64url"));
                }
                if entry.body.get("private").and_then(Value::as_str) != Some(private_hash(half).as_str()) {
                    return Err(bad("the private half is not the one the entry carries the hash of"));
                }
            }
        }
        check_plain(&entry)?;
        Ok(Self { entry, private, hash: content_hash(&signed.bytes()) })
    }

    /// A member of the body, or of its public half.
    #[must_use]
    pub fn plain(&self, path: &str) -> Option<&Value> {
        plain(&self.entry, path)
    }

    /// A member of the private half.
    #[must_use]
    pub fn private(&self, path: &str) -> Option<&Value> {
        self.private.as_ref()?.pointer(path)
    }

    pub(crate) fn str(&self, path: &str) -> Option<&str> {
        self.plain(path).and_then(Value::as_str).filter(|s| !s.is_empty())
    }

    pub(crate) fn private_str(&self, path: &str) -> Option<&str> {
        self.private(path).and_then(Value::as_str).filter(|s| !s.is_empty())
    }
}

/// A member of an entry's body, or of its public half if it has two.
#[must_use]
pub fn plain<'a>(entry: &'a Entry, path: &str) -> Option<&'a Value> {
    let half = if entry.kind.has_halves() { entry.body.get("public")? } else { &entry.body };
    half.pointer(path)
}

/// What an outsider may come to read of an entry holds the members its kind
/// has and no others, so nothing private can slip in. Also the body's shape.
pub(crate) fn check_plain(entry: &Entry) -> Result<(), Refusal> {
    let bad = |detail: String| Refusal { rule: "bad_entry", detail };
    let half = if entry.kind.has_halves() {
        let body = entry.body.as_object().ok_or_else(|| bad("the body is not an object".into()))?;
        if body.len() != 2 || !body.contains_key("public") || !body.get("private").is_some_and(Value::is_string) {
            return Err(bad("the body has a public half and the hash of a private one, and nothing else".into()));
        }
        &body["public"]
    } else {
        &entry.body
    };
    let Some(half) = half.as_object() else { return Err(bad("the body is not an object".into())) };
    let Some(known) = entry.kind.plain_members() else { return Ok(()) };
    if let Some(other) = half.keys().find(|k| !known.contains(&k.as_str())) {
        return Err(bad(format!("{other:?} has no place in what the public can read of this entry")));
    }
    for (group, members) in [("parties", ["proposer", "acceptor"]), ("roles", ["payer", "payee"])] {
        if let Some(Value::Object(g)) = half.get(group) {
            if let Some(other) = g.keys().find(|k| !members.contains(&k.as_str())) {
                return Err(bad(format!("{group} has no {other:?}")));
            }
        }
    }
    Ok(())
}
