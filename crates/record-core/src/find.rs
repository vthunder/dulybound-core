//! What a gate answers when asked which lines carry some tags
//! (docs/design.md, "Reading a deal"). Whoever holds a deal's key can work
//! out the tags its next entry and its stamped disputes would have. The gate
//! keeps the log's lines, so it can say that there are none, which the record
//! cannot be believed on. The answer is signed: it counts whoever passes it on.

use base64::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::line::Line;

/// What the gate's key signs: this, then the answer.
pub const FOUND: &[u8] = b"dulybound-gate/v1/found\n";
/// The most tags one question may name.
pub const TAGS: usize = 32;

/// A line that carries a tag asked for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Line64 {
    /// The line's place. `None` for one the gate stamped that is not in a
    /// state it signed yet.
    pub index: Option<u64>,
    /// When the line reached the gate's copy, by the gate's clock.
    pub placed_ms: u64,
    /// The line, base64.
    pub line: String,
}

/// The gate's answer, as of the last state it signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Found {
    /// What was asked: [`asked`].
    pub asked: String,
    /// The gate's time.
    pub time_ms: u64,
    /// The size of the last state the gate signed.
    pub size: u64,
    /// How many of the lines in it are pauses.
    pub pauses: u64,
    pub lines: Vec<Line64>,
}

/// An answer and the gate's signature on it, base64. The answer is text, so
/// that what is signed is what was sent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedAnswer {
    pub answer: String,
    pub signature: String,
}

/// A question by its hash: a nonce, so that an older answer is no answer, and
/// the tags in their order.
#[must_use]
pub fn asked(nonce: &[u8; 32], tags: &[[u8; 32]]) -> String {
    let mut h = Sha256::new();
    h.update(nonce);
    for t in tags {
        h.update(t);
    }
    BASE64_STANDARD.encode(h.finalize())
}

/// The message a gate signs for an answer.
#[must_use]
pub fn message(answer: &str) -> Vec<u8> {
    [FOUND, answer.as_bytes()].concat()
}

impl Line64 {
    #[must_use]
    pub fn new(index: Option<u64>, placed_ms: u64, line: &Line) -> Self {
        Self { index, placed_ms, line: BASE64_STANDARD.encode(line.to_bytes()) }
    }

    #[must_use]
    pub fn line(&self) -> Option<Line> {
        Line::from_bytes(&BASE64_STANDARD.decode(&self.line).ok()?)
    }
}
