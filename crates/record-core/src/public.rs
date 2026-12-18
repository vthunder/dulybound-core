//! Public entries, checked from public data alone (docs/entries.md, "Public
//! entries, and two halves"): the log's receipt, the entry, and the party
//! entries it carries. Who signed them is checked against their issuers by
//! `record-client`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::deal::{deal_id, Entry, Kind};
use crate::full::{check_plain, plain};
use crate::receipt::{Receipt, ReceiptError, Trust};
use crate::signed::Signed;
use crate::line;

/// A public entry as the record serves it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Item {
    /// The entry's place in the log.
    pub index: u64,
    pub time_ms: u64,
    pub signed: Signed,
    pub receipt: Receipt,
}

/// What a public entry establishes.
#[derive(Debug, Clone, PartialEq)]
pub struct Public {
    pub index: u64,
    pub time_ms: u64,
    pub deal: String,
    pub entry: Entry,
    /// The entries it carries, opened: for `approved` the proposal and the
    /// acceptance, for `opened` the dispute.
    pub carries: Vec<Entry>,
}

#[derive(Debug, thiserror::Error)]
pub enum PublicError {
    #[error(transparent)]
    Receipt(#[from] ReceiptError),
    #[error("{0}")]
    Not(String),
}

/// The plain hash a public entry's line holds.
#[must_use]
pub fn line_hash(signed: &Signed) -> [u8; 32] {
    Sha256::digest(signed.bytes()).into()
}

impl Public {
    /// A string in the entry's body, or its public half.
    #[must_use]
    pub fn str(&self, path: &str) -> Option<&str> {
        plain(&self.entry, path).and_then(serde_json::Value::as_str)
    }
}

/// Checks a public entry against the log and against itself. It does not
/// check the signatures on the entries.
///
/// # Errors
///
/// Says what does not check.
pub fn check(trust: &Trust, item: &Item) -> Result<Public, PublicError> {
    let not = |why: &str| PublicError::Not(why.to_owned());
    let checked = trust.verify(&item.receipt)?;
    if checked.index != item.index || checked.line.time_ms != item.time_ms {
        return Err(not("the receipt is for another line"));
    }
    if checked.line.kind != line::Kind::Public || checked.line.hash != line_hash(&item.signed) {
        return Err(not("the line is not this public entry's"));
    }
    let open = |signed: &Signed| -> Result<Entry, PublicError> {
        let entry = signed.entry().map_err(|r| PublicError::Not(r.to_string()))?;
        check_plain(&entry).map_err(|r| PublicError::Not(r.to_string()))?;
        Ok(entry)
    };
    let entry = open(&item.signed)?;
    if !entry.kind.is_public() {
        return Err(not("that kind of entry is not public"));
    }
    let deal = entry.deal.clone().ok_or_else(|| not("the entry names no deal"))?;
    let carries = entry.carries.iter().map(open).collect::<Result<Vec<_>, _>>()?;
    let kinds: Vec<Kind> = carries.iter().map(|e| e.kind).collect();
    let expected: &[Kind] = match entry.kind {
        Kind::Approved => &[Kind::Proposal, Kind::Acceptance],
        Kind::Opened => &[Kind::Dispute],
        _ => &[],
    };
    if kinds != expected {
        return Err(not("the entry does not carry the party entries it should"));
    }
    for carried in &carries {
        let of = if carried.kind == Kind::Proposal { Some(deal_id(&carried.digest())) } else { carried.deal.clone() };
        if of.as_ref() != Some(&deal) {
            return Err(not("the entry carries one of another deal"));
        }
    }
    if let [proposal, acceptance] = carries.as_slice() {
        let named = |path: &str| plain(proposal, path).and_then(serde_json::Value::as_str);
        if named("/parties/proposer") != Some(proposal.by.as_str()) || named("/parties/acceptor") != Some(acceptance.by.as_str()) {
            return Err(not("the proposal and the acceptance are not by the deal's two parties"));
        }
        if named("/paymaster") != Some(entry.by.as_str()) {
            return Err(not("the approval is not by the deal's paymaster"));
        }
    }
    Ok(Public { index: item.index, time_ms: item.time_ms, deal, entry, carries })
}
