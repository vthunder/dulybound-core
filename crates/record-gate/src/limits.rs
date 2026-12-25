//! Who may have how many lines stamped.
//!
//! Two pools that do not draw on each other. One is for whoever signs in,
//! with a share for each person: a party to a deal can always sign in, so a
//! crowd of strangers takes nothing from it. The other is open to anyone,
//! with a share for each address, for when signing in does not work.

use std::collections::{HashMap, VecDeque};

const MINUTE: u64 = 60_000;
const DAY: u64 = 24 * 60 * MINUTE;
/// The most addresses whose sign-ins are counted at once. Beyond, the asker
/// counts as not signed in: checking costs lookups.
const ADDRESSES: usize = 10_000;

/// How many in a minute, and in a day.
#[derive(Debug, Clone, Copy)]
pub struct Rate(pub usize, pub usize);

#[derive(Debug, Clone)]
pub struct Limits {
    /// Everyone who signs in, together.
    pub signed: Rate,
    pub person: Rate,
    /// Everyone who does not, together.
    pub open: Rate,
    pub address: Rate,
    /// How many sign-ins from one address are checked in a minute.
    pub checks: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { signed: Rate(120, 10_000), person: Rate(10, 100), open: Rate(30, 2_000), address: Rate(5, 50), checks: 20 }
    }
}

impl std::str::FromStr for Limits {
    type Err = String;

    /// Four rates, each "a minute/a day": for all who sign in, for each such
    /// person, for all who do not, for each address. "120/10000,10/100,30/2000,5/50".
    fn from_str(s: &str) -> Result<Self, String> {
        let rate = |r: &str| r.split_once('/').and_then(|(m, d)| Some(Rate(m.trim().parse().ok()?, d.trim().parse().ok()?)));
        let rates: Vec<Rate> = s.split(',').map(rate).collect::<Option<_>>().ok_or("a rate is \"a minute/a day\"")?;
        let [signed, person, open, address] = rates[..] else { return Err("four rates, separated by commas".into()) };
        Ok(Self { signed, person, open, address, ..Self::default() })
    }
}

/// Who asks for a stamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asker {
    /// Signed in, for this person.
    Person(String),
    /// Anyone, from this address.
    Address(String),
}

#[derive(Default)]
struct Counts(HashMap<String, VecDeque<u64>>);

impl Counts {
    fn room(&mut self, who: &str, rate: Rate, now: u64) -> bool {
        let Some(times) = self.0.get_mut(who) else { return rate.0 > 0 && rate.1 > 0 };
        while times.front().is_some_and(|t| now.saturating_sub(*t) >= DAY) {
            times.pop_front();
        }
        times.len() < rate.1 && times.iter().rev().take_while(|t| now.saturating_sub(**t) < MINUTE).count() < rate.0
    }

    fn add(&mut self, who: &str, now: u64) {
        self.0.entry(who.to_owned()).or_default().push_back(now);
    }

    /// Forgets those of whom nothing counts any more.
    fn forget(&mut self, now: u64, after: u64) {
        self.0.retain(|_, t| t.back().is_some_and(|t| now.saturating_sub(*t) < after));
    }
}

/// What was stamped for whom in the last day.
#[derive(Default)]
pub struct Used {
    stamps: Counts,
    checks: Counts,
}

impl Used {
    /// Takes one stamp from the asker's share, if there is one left.
    pub fn take(&mut self, by: &Asker, limits: &Limits, now: u64) -> bool {
        let (all, everyone, own, each) = match by {
            Asker::Person(p) => ("signed", limits.signed, format!("person {p}"), limits.person),
            Asker::Address(a) => ("open", limits.open, format!("address {a}"), limits.address),
        };
        if !self.stamps.room(all, everyone, now) || !self.stamps.room(&own, each, now) {
            return false;
        }
        self.stamps.forget(now, DAY);
        self.stamps.add(all, now);
        self.stamps.add(&own, now);
        true
    }

    /// Whether to look at a sign-in from this address at all.
    pub fn may_check(&mut self, address: &str, limits: &Limits, now: u64) -> bool {
        if self.checks.0.len() >= ADDRESSES {
            self.checks.forget(now, MINUTE);
        }
        if self.checks.0.len() >= ADDRESSES || !self.checks.room(address, Rate(limits.checks, usize::MAX), now) {
            return false;
        }
        self.checks.add(address, now);
        if let Some(t) = self.checks.0.get_mut(address) {
            t.retain(|t| now.saturating_sub(*t) < MINUTE);
        }
        true
    }
}

/// The address to count by, from what the proxy says of the caller: its last
/// word, as anything before that is the caller's own. An IPv6 caller has a
/// whole /64 to choose from.
#[must_use]
pub fn address(forwarded: Option<&str>) -> String {
    let last = forwarded.and_then(|f| f.rsplit(',').next()).map(str::trim).unwrap_or_default();
    match last.parse() {
        Ok(std::net::IpAddr::V4(a)) => a.to_string(),
        Ok(std::net::IpAddr::V6(a)) => a.to_ipv4_mapped().map_or_else(|| { let s = a.segments(); format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3]) }, |v4| v4.to_string()),
        Err(_) => "unknown".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strangers_leave_room_for_who_signs_in() {
        let (mut used, limits) = (Used::default(), Limits::default());
        let from = |n: usize| Asker::Address(n.to_string());
        assert_eq!((0..9).filter(|_| used.take(&from(0), &limits, 1000)).count(), 5);
        assert_eq!((1..100).filter(|n| used.take(&from(*n), &limits, 1000)).count(), 25);
        let ada = Asker::Person("ada@a.test".into());
        assert_eq!((0..50).filter(|_| used.take(&ada, &limits, 1000)).count(), 10);
        assert!(used.take(&Asker::Person("bob@b.test".into()), &limits, 1000));
        // A minute later there is more, until the day's are used.
        assert_eq!((1..60).map(|m| (0..50).filter(|_| used.take(&ada, &limits, 1000 + m * MINUTE)).count()).sum::<usize>(), 90);
        assert!(used.take(&ada, &limits, 1000 + DAY + MINUTE));
    }

    #[test]
    fn sign_ins_are_not_checked_without_end() {
        let (mut used, limits) = (Used::default(), Limits::default());
        assert_eq!((0..100).filter(|_| used.may_check("1.2.3.4", &limits, 1000)).count(), 20);
        assert!(used.may_check("1.2.3.4", &limits, 1000 + MINUTE));
        assert_eq!((0..2 * ADDRESSES).filter(|n| used.may_check(&format!("x{n}"), &limits, 1000 + MINUTE)).count(), ADDRESSES - 1);
    }

    #[test]
    fn limits_are_read_whole_or_not_at_all() {
        let l: Limits = "9/90, 8/80,7/70,6/60".parse().unwrap();
        assert_eq!((l.signed.0, l.person.1, l.open.0, l.address.1), (9, 80, 7, 60));
        assert!("9/90,8/80".parse::<Limits>().is_err() && "9,8,7,6".parse::<Limits>().is_err());
    }

    #[test]
    fn an_address_is_the_proxys_last_word() {
        assert_eq!(address(Some("9.9.9.9, 1.2.3.4")), "1.2.3.4");
        assert_eq!(address(Some("2001:db8:1:2:3:4:5:6")), "2001:db8:1:2::/64");
        assert_eq!(address(Some("::ffff:1.2.3.4")), "1.2.3.4");
        assert_eq!((address(None), address(Some("x"))), ("unknown".into(), "unknown".into()));
    }
}
