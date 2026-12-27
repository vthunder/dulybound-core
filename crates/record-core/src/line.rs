//! One line of the log: 73 bytes.
//!
//! ```text
//! kind    1 byte    1 = an entry, 2 = a stamped dispute,
//!                   3 = a public entry, 4 = a pause
//! time    8 bytes   UNIX milliseconds, big-endian
//! tag    32 bytes   HMAC under the deal's key (see `tags`)
//! hash   32 bytes   HMAC under the deal's key of the signed entry; for a
//!                   public entry, its plain SHA-256
//! ```
//!
//! An entry's time is set by the log. A stamped dispute's time is set by the
//! gate that stamped it: the gate signs a state only if its stamped lines are
//! in it as it stamped them.
//!
//! A pause says that no state was countersigned for a while. Its time is the
//! end of that while, its tag the start (8 bytes, as a time) and zeros, its
//! hash zeros. The gate signs it only if it signed nothing itself meanwhile.

use tlog_core::{record_hash, Hash};

pub const LINE_LEN: usize = 73;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// An entry the log accepted. Its time is the log's.
    Entry = 1,
    /// A dispute handed to the gate because the log would not take it. Its
    /// time is the gate's.
    Stamped = 2,
    /// An entry the log accepted that the record serves to anyone: its hash
    /// is the plain SHA-256 of the signed entry. Its time is the log's.
    Public = 3,
    /// No state was countersigned from the time in its tag to its own time.
    Pause = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Line {
    pub kind: Kind,
    pub time_ms: u64,
    pub tag: [u8; 32],
    pub hash: [u8; 32],
}

/// A while in which no state was countersigned: whoever was to act could not
/// see that it had, so deadlines wait for it ([`crate::deal::Deal`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Pause {
    pub start_ms: u64,
    pub end_ms: u64,
}

/// A shorter while without a countersigned state is no pause.
pub const PAUSE_OVER_MS: u64 = 5 * 60_000;

impl Line {
    #[must_use]
    pub fn of_pause(p: Pause) -> Self {
        let mut tag = [0u8; 32];
        tag[..8].copy_from_slice(&p.start_ms.to_be_bytes());
        Self { kind: Kind::Pause, time_ms: p.end_ms, tag, hash: [0; 32] }
    }

    /// The pause this line says, if it is such a line.
    #[must_use]
    pub fn pause(&self) -> Option<Pause> {
        (self.kind == Kind::Pause).then(|| Pause { start_ms: u64::from_be_bytes(self.tag[..8].try_into().expect("8 bytes")), end_ms: self.time_ms })
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; LINE_LEN] {
        let mut b = [0u8; LINE_LEN];
        b[0] = self.kind as u8;
        b[1..9].copy_from_slice(&self.time_ms.to_be_bytes());
        b[9..41].copy_from_slice(&self.tag);
        b[41..73].copy_from_slice(&self.hash);
        b
    }

    /// `None` unless `b` is exactly one line of a known kind.
    #[must_use]
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != LINE_LEN {
            return None;
        }
        let kind = match b[0] {
            1 => Kind::Entry,
            2 => Kind::Stamped,
            3 => Kind::Public,
            4 if b[17..73].iter().all(|b| *b == 0) => Kind::Pause,
            _ => return None,
        };
        Some(Self {
            kind,
            time_ms: u64::from_be_bytes(b[1..9].try_into().ok()?),
            tag: b[9..41].try_into().ok()?,
            hash: b[41..73].try_into().ok()?,
        })
    }

    /// The line's leaf hash in the tree.
    #[must_use]
    pub fn leaf_hash(&self) -> Hash {
        record_hash(&self.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_is_73_bytes_and_reads_back() {
        let l = Line { kind: Kind::Stamped, time_ms: 1_797_541_860_123, tag: [7; 32], hash: [9; 32] };
        let b = l.to_bytes();
        assert_eq!(b.len(), 73);
        assert_eq!(Line::from_bytes(&b), Some(l));
    }

    #[test]
    fn an_unknown_kind_or_a_wrong_length_is_not_a_line() {
        let mut b = Line { kind: Kind::Entry, time_ms: 1, tag: [0; 32], hash: [0; 32] }.to_bytes();
        assert!(Line::from_bytes(&b[..72]).is_none());
        for kind in [0, 4, 5] {
            b[0] = kind;
            assert_eq!(Line::from_bytes(&b).is_none(), kind != 4, "{kind}");
        }
    }

    #[test]
    fn a_pause_reads_back_and_carries_nothing_else() {
        let p = Pause { start_ms: 1_797_541_860_123, end_ms: 1_797_541_990_456 };
        let mut b = Line::of_pause(p).to_bytes();
        assert_eq!(Line::from_bytes(&b).unwrap().pause(), Some(p));
        b[40] = 1;
        assert!(Line::from_bytes(&b).is_none());
    }
}
