//! The Dulybound record's formats, and how to check them (docs/design.md).
//!
//! The record is an append-only Merkle tree (RFC 9162, SHA-256) of fixed-size
//! [`Line`]s. A line says when, and carries a tag and a hash that mean
//! something only to someone holding the deal's key ([`tags`]). The log signs
//! each state of the tree and independent countersigners sign it too
//! ([`keys`]); a [`Receipt`] proves one line is in a signed state.

pub mod deal;
pub mod find;
pub mod full;
pub mod keys;
pub mod line;
pub mod money;
pub mod public;
pub mod receipt;
pub mod signed;
pub mod stamp;
pub mod tags;

pub use line::{Kind, Line, LINE_LEN};
pub use receipt::{Receipt, ReceiptError, Trust, Verified};
pub use tlog_core::Hash;
