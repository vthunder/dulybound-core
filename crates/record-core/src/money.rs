//! Amounts and the ranges they are published in (docs/data.md, "Price
//! ranges").

use serde::{Deserialize, Serialize};

/// A price as an entry carries it: `{"amount": "12.50", "currency": "USD"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Price {
    pub amount: String,
    pub currency: String,
}

impl Price {
    /// The amount in hundredths. `None` unless it is above zero and the
    /// currency is three capital letters.
    #[must_use]
    pub fn minor(&self) -> Option<u64> {
        let currency = self.currency.len() == 3 && self.currency.bytes().all(|b| b.is_ascii_uppercase());
        parse(&self.amount).filter(|m| currency && *m > 0)
    }
}

/// An amount as text, in hundredths: digits, and at most two decimals.
#[must_use]
pub fn parse(amount: &str) -> Option<u64> {
    let (whole, part) = amount.split_once('.').unwrap_or((amount, ""));
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty() || whole.len() > 12 || !digits(whole) || !digits(part) || part.len() > 2 || (part.is_empty() && amount.contains('.')) {
        return None;
    }
    let cents: u64 = format!("{part:0<2}").parse().ok()?;
    Some(whole.parse::<u64>().ok()? * 100 + cents)
}

/// Hundredths as text, always with two decimals.
#[must_use]
pub fn format(minor: u64) -> String {
    format!("{}.{:02}", minor / 100, minor % 100)
}

/// The range an amount falls in. A lower edge is inside its range.
#[must_use]
pub fn value_band(minor: u64) -> &'static str {
    match minor {
        0..100 => "lt1",
        100..1_000 => "1-10",
        1_000..10_000 => "10-100",
        10_000..100_000 => "100-1k",
        100_000..1_000_000 => "1k-10k",
        _ => "gte10k",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_are_read_exactly() {
        for (text, minor) in [("12.50", Some(1250)), ("0.01", Some(1)), ("7", Some(700)), ("7.5", Some(750)), ("7.", None), ("", None), (".5", None), ("1.005", None), ("-1", None), ("1e3", None), ("+1", None)] {
            assert_eq!(parse(text), minor, "{text}");
        }
        assert_eq!(format(1205), "12.05");
        let price = |amount: &str, currency: &str| Price { amount: amount.into(), currency: currency.into() }.minor();
        assert_eq!(price("5.00", "USD"), Some(500));
        assert_eq!(price("0.00", "USD"), None);
        assert_eq!(price("5.00", "usd"), None);
    }

    #[test]
    fn a_lower_edge_is_inside_its_range() {
        for (minor, band) in [(1, "lt1"), (99, "lt1"), (100, "1-10"), (999, "1-10"), (1_000, "10-100"), (10_000, "100-1k"), (100_000, "1k-10k"), (999_999, "1k-10k"), (1_000_000, "gte10k")] {
            assert_eq!(value_band(minor), band, "{minor}");
        }
    }
}
