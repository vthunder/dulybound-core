//! A deal: its entries, its state, and what may be written next
//! (docs/entries.md).
//!
//! A deal is the list of its entries in the log's order, each with the time
//! of its line. [`Deal`] is the state those entries leave, [`Deal::admit`]
//! says whether one more entry fits at a given time, and [`Deal::apply`]
//! takes it. The log refuses what `admit` refuses, so every entry in a deal
//! counts and anyone can replay a deal and get the same state.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::full::Full;
use crate::line::Pause;
use crate::money::{value_band, Price};
use crate::signed::Signed;

/// How long after an acceptance the paymaster may still approve it. Past
/// that the deal is over.
pub const APPROVAL_WINDOW_MS: u64 = 3600 * 1000;
/// How long past a review deadline the log waits before it takes `silence`,
/// for a stamped dispute to reach it.
pub const SILENCE_GRACE_MS: u64 = 5 * 60 * 1000;
/// How long a stamped dispute's place is held for the dispute itself, from
/// when the stamped line reached the log: while the log is away nobody can
/// hand the dispute in.
pub const HOLD_MS: u64 = 48 * 3600 * 1000;
/// The most that pauses move one deadline.
pub const MOST_PAUSE_MS: u64 = 48 * 3_600_000;
/// How long after a failed charge a debt may be declared.
pub const UNPAID_AFTER_MS: u64 = 7 * 24 * 3600 * 1000;

/// How long a dispute may go without a ruling, from the dispute or from the
/// last change of adjudicator. After that the deal can be ended unpaid.
pub const UNRULED_AFTER_MS: u64 = 30 * 24 * 3600 * 1000;
/// How long a deal's private data is kept once it is over, with nothing
/// charged for it.
pub const KEPT_UNCHARGED_MS: u64 = 30 * DAY_MS;
/// … and once it was charged: card holders have 120 days to take a payment
/// back, and it takes some more to hear of it.
pub const KEPT_CHARGED_MS: u64 = 130 * DAY_MS;
/// … and of a debt nobody paid, or a deal whose services went silent.
pub const KEPT_OPEN_MS: u64 = 3 * 365 * DAY_MS;
const DAY_MS: u64 = 24 * 3600 * 1000;

/// The longest a deal may give for a delivery, or for a review: a year.
pub const MAX_WINDOW_SECS: u64 = 365 * 24 * 3600;

/// The longest an adjudicator may give for an answer to a dispute.
pub const MAX_HEARING_SECS: u64 = 14 * 24 * 3600;

/// The least a deal's contribution may be.
pub const MIN_CONTRIBUTION_AMOUNT: f64 = 0.01;
pub const MIN_CONTRIBUTION_PERCENTAGE: f64 = 0.01;
/// The most of the price a contribution may be, in percent.
pub const MAX_CONTRIBUTION_PERCENTAGE: f64 = 100.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Proposal,
    Acceptance,
    Withdrawal,
    Delivery,
    Acknowledgement,
    Changes,
    Dispute,
    Response,
    ReplaceAdjudicator,
    Handoff,
    Receipt,
    Approved,
    Declined,
    Ended,
    Silence,
    Paid,
    Failed,
    Unpaid,
    Settled,
    Refunded,
    Adjudicator,
    Opened,
    Ruling,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub v: u32,
    /// Absent on a proposal: the deal's id is the hash of the proposal's body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deal: Option<String>,
    pub kind: Kind,
    /// The identity that signs.
    pub by: String,
    #[serde(default)]
    pub body: Value,
    /// On an `approved` the signed proposal and acceptance, on an `opened`
    /// the signed dispute; nothing else carries any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub carries: Vec<Signed>,
}

/// Why an entry does not fit. `rule` is stable; `detail` is for people.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{rule}: {detail}")]
pub struct Refusal {
    pub rule: &'static str,
    pub detail: String,
}

fn refuse<T>(rule: &'static str, detail: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal { rule, detail: detail.into() })
}

/// Canonical JSON (RFC 8785): names sorted by their UTF-16 units, no
/// whitespace, numbers as ECMAScript writes them. A reader in JavaScript must
/// come to the same bytes.
#[must_use]
pub fn canonical(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<_> = m.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            let parts: Vec<String> = keys.iter().map(|k| format!("{}:{}", serde_json::to_string(k).expect("a string"), canonical(&m[*k]))).collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(canonical).collect::<Vec<_>>().join(",")),
        Value::Number(n) => match (n.as_i64(), n.as_f64()) {
            // Whole numbers a double holds exactly.
            (Some(i), _) if i.unsigned_abs() <= 1 << 53 => i.to_string(),
            (_, Some(f)) if f.is_finite() => ryu_js::Buffer::new().format_finite(f).to_owned(),
            _ => n.to_string(),
        },
        other => serde_json::to_string(other).expect("a JSON value"),
    }
}

impl Entry {
    /// The entry's bytes: canonical JSON. These are what is signed.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        canonical(&serde_json::to_value(self).expect("an entry is JSON")).into_bytes()
    }

    /// For a proposal: the hash of its body in canonical JSON, which is its
    /// deal's id as 32 bytes. The body names the proposer, so the id binds
    /// who proposed as well as what.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(canonical(&self.body).as_bytes()).into()
    }
}

/// A deal's id as text: `agr_` and the base64url of the proposal's hash.
#[must_use]
pub fn deal_id(digest: &[u8; 32]) -> String {
    use base64::prelude::*;
    format!("agr_{}", BASE64_URL_SAFE_NO_PAD.encode(digest))
}

/// The 32 bytes of a deal id as text.
#[must_use]
pub fn deal_digest(id: &str) -> Option<[u8; 32]> {
    use base64::prelude::*;
    BASE64_URL_SAFE_NO_PAD.decode(id.strip_prefix("agr_")?).ok()?.try_into().ok()
}

/// Whether `s` is a content's hash as entries carry it: `sha256:` and 64
/// lower-case hex digits.
#[must_use]
pub fn is_hash(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// Whether `s` can be an identity: `name@domain`, at most 254 characters,
/// with nothing in it that could be markup or another field.
#[must_use]
pub fn is_identity(s: &str) -> bool {
    let plain = |b: u8| b.is_ascii_graphic() && !b"<>\"\\,;:()[]".contains(&b);
    s.len() <= 254 && s.bytes().all(plain) && s.split_once('@').is_some_and(|(name, domain)| !name.is_empty() && !domain.is_empty() && !domain.contains('@'))
}

/// What the proposal fixes for the life of the deal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Terms {
    pub proposer: String,
    pub acceptor: String,
    pub payer: String,
    pub payee: String,
    pub paymaster: String,
    pub price: Price,
    pub deliver_secs: u64,
    pub review_secs: u64,
    pub max_revisions: u64,
    /// UNIX seconds.
    pub expires_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Accepted {
    Acknowledged,
    Silence,
    Ruled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Payee,
    Payer,
    Split,
}

/// Where a deal stands, from its entries alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum Phase {
    Proposed,
    Accepted {
        at_ms: u64,
    },
    /// The proposer took the offer back before it was accepted.
    Withdrawn,
    /// The paymaster would not approve it.
    Declined,
    /// Awaiting a delivery, since `since_ms` (the approval, or the latest
    /// request for changes).
    Awaiting { since_ms: u64 },
    /// A delivery is under review.
    Review { delivered_ms: u64 },
    /// The payer acknowledged the delivery.
    Acknowledged,
    /// The review deadline passed, and the paymaster wrote `silence`.
    AcceptedBySilence,
    Disputed { at_ms: u64, by: String, opened: bool },
    Ruled { outcome: Outcome },
    Ended,
}

/// A place a gate's stamped line holds in the deal for a dispute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hold {
    pub time_ms: u64,
    /// The stamped line's hash: the dispute that fills the hold has it.
    pub hash: [u8; 32],
    pub filled: bool,
    /// When the stamped line reached the log, by the log's clock. 0 in what
    /// was written before this was kept: then the stamp's time stands for it.
    #[serde(default)]
    pub placed_ms: u64,
}

impl Hold {
    /// The last moment the dispute may still be handed in.
    #[must_use]
    pub fn until_ms(&self) -> u64 {
        self.time_ms.max(self.placed_ms).saturating_add(HOLD_MS)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deal {
    pub terms: Terms,
    /// The adjudicator the deal currently names.
    pub adjudicator: String,
    pub phase: Phase,
    /// How many times changes were asked for.
    pub revisions: u64,
    /// How many entries the deal has.
    pub entries: u64,
    pub paid: Option<Accepted>,
    pub failed_ms: Option<u64>,
    pub unpaid: bool,
    pub settled: bool,
    pub refunded: bool,
    /// The numbers of handoffs, with who made each.
    pub handoffs: Vec<(u64, String)>,
    /// Each party's latest nomination of another adjudicator.
    pub nominations: Vec<(String, String)>,
    pub holds: Vec<Hold>,
    /// The log's pauses: deadlines that were running then are later by them.
    /// Not of the deal's own entries, so whoever works a deal out sets them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pauses: Vec<Pause>,
    /// The hashes of the signed entries a public entry must carry.
    pub proposal: String,
    pub acceptance: Option<String>,
    pub dispute: Option<String>,
    /// What a ruling charges the payer for the work, in hundredths: the
    /// payee's share of a split, nothing when it is for the payer.
    pub ruled_minor: Option<u64>,
    /// When the adjudicator the deal names now came to the dispute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_since_ms: Option<u64>,
    /// When the case was opened, and how long the other party then has to
    /// answer, in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hearing: Option<(u64, u64)>,
    /// The other party has answered the dispute.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub answered: bool,
    /// When the latest entry that ended the deal, or left it a debt, was
    /// placed. Not known of deals from before this was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_ms: Option<u64>,
}

/// A deal as it stands at a moment, for whoever acts next.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Status {
    Proposed { expires_ms: u64 },
    Expired,
    /// Taken back by its proposer before it was accepted: the deal is over.
    Withdrawn,
    Accepted { approve_by_ms: u64 },
    /// Accepted, but not approved within the hour: the deal is over.
    Lapsed,
    Declined,
    Awaiting { deliver_by_ms: u64 },
    /// The delivery deadline passed with no delivery; `ended` is due.
    Missed,
    Review { review_by_ms: u64 },
    /// The review deadline passed in silence; `silence` is due once
    /// `silence_ms` has come and no stamped dispute is held.
    Silent { silence_ms: u64 },
    /// The deadline passed, and a stamped dispute from before it holds the
    /// deal until `until_ms`.
    Held { until_ms: u64 },
    Acknowledged,
    AcceptedBySilence,
    Disputed { opened: bool },
    Ruled { outcome: Outcome },
    Paid { accepted: Accepted },
    Ended,
}

impl Status {
    /// Whether the deal is still under way: what is in its store may yet
    /// have to be shown to an adjudicator.
    #[must_use]
    pub fn under_way(&self) -> bool {
        matches!(
            self,
            Self::Proposed { .. } | Self::Accepted { .. } | Self::Awaiting { .. } | Self::Missed | Self::Review { .. } | Self::Silent { .. } | Self::Held { .. } | Self::Disputed { .. }
        )
    }
}

impl Deal {
    /// Opens a deal from its proposal, placed at `now_ms`.
    ///
    /// # Errors
    ///
    /// If the entry is not a proposal the rules allow.
    pub fn open(full: &Full, now_ms: u64) -> Result<Self, Refusal> {
        let e = &full.entry;
        if e.kind != Kind::Proposal {
            return refuse("no_deal", "a deal starts with a proposal");
        }
        if e.v != 1 {
            return refuse("bad_entry", "v must be 1");
        }
        if e.deal.is_some() {
            return refuse("bad_entry", "a proposal has no deal member: its hash is the deal's id");
        }
        if !e.carries.is_empty() {
            return refuse("bad_carries", "a proposal carries no other entry");
        }
        let missing = |path: &str| Refusal { rule: "bad_proposal", detail: format!("the proposal has no {}", path.trim_start_matches('/').replace('/', ".")) };
        let need = |path: &str| full.str(path).map(str::to_owned).ok_or_else(|| missing(path));
        let (proposer, acceptor) = (need("/parties/proposer")?, need("/parties/acceptor")?);
        let (payer, payee) = (need("/roles/payer")?, need("/roles/payee")?);
        let (adjudicator, paymaster) = (need("/adjudicator")?, need("/paymaster")?);
        if ![&proposer, &acceptor, &adjudicator, &paymaster].iter().all(|w| is_identity(w)) {
            return refuse("bad_proposal", "the parties, the adjudicator and the paymaster are identities: name@domain, at most 254 characters");
        }
        full.private_str("/payment").ok_or_else(|| missing("/payment"))?;
        let price = full.private("/price").and_then(|p| serde_json::from_value::<Price>(p.clone()).ok()).filter(|p| p.minor().is_some());
        let Some(price) = price else { return refuse("bad_price", "the price is an amount above zero, with at most two decimals, and a currency of three letters") };
        // Every deal contributes: at least a cent, or a hundredth of a percent
        // point, whichever is more.
        let amount = match full.private("/contribution/amount") {
            Some(Value::String(a)) => crate::money::parse(a).map(|minor| minor as f64 / 100.0),
            _ => None,
        };
        let percentage = full.private("/contribution/percentage").and_then(Value::as_f64);
        if full.private_str("/contribution/fn") != Some("max") || !amount.is_some_and(|a| a >= MIN_CONTRIBUTION_AMOUNT) || !percentage.is_some_and(|p| (MIN_CONTRIBUTION_PERCENTAGE..=MAX_CONTRIBUTION_PERCENTAGE).contains(&p)) {
            return refuse("bad_contribution", "the contribution is the larger (fn \"max\") of an amount of at least 0.01, as text, and a percentage from 0.01 to 100");
        }
        if proposer == acceptor {
            return refuse("bad_proposal", "the proposer and the acceptor are the same");
        }
        if payer == payee || ![&proposer, &acceptor].contains(&&payer) || ![&proposer, &acceptor].contains(&&payee) {
            return refuse("bad_proposal", "the payer and the payee must be the two parties");
        }
        if [&payer, &payee].contains(&&adjudicator) || [&payer, &payee].contains(&&paymaster) {
            return refuse("bad_proposal", "a party cannot be its own deal's paymaster or adjudicator");
        }
        if e.by != proposer {
            return refuse("wrong_writer", "a proposal is written by its proposer");
        }
        match full.private_str("/mode") {
            Some("commitment") if full.private_str("/commitment").is_some_and(is_hash) => {}
            Some("public") if full.private("/terms").is_some_and(Value::is_object) => {}
            _ => return refuse("bad_proposal", "mode is \"commitment\" with a commitment (a hash), or \"public\" with the terms"),
        }
        let num = |path: &str| full.private(path).and_then(Value::as_u64).ok_or_else(|| missing(path));
        let (deliver_secs, review_secs, max_revisions) = (num("/schedule/deliver_secs")?, num("/schedule/review_secs")?, num("/schedule/max_revisions")?);
        if !(1..=MAX_WINDOW_SECS).contains(&deliver_secs) || !(1..=MAX_WINDOW_SECS).contains(&review_secs) || max_revisions > 10 {
            return refuse("bad_schedule", "deliver_secs and review_secs are above 0 and at most a year; max_revisions is 0 to 10");
        }
        let expires_at = num("/expires_at")?;
        if now_ms > expires_at.saturating_mul(1000) {
            return refuse("expired", "the proposal had already expired");
        }
        Ok(Self {
            terms: Terms { proposer, acceptor, payer, payee, paymaster, price, deliver_secs, review_secs, max_revisions, expires_at },
            adjudicator,
            phase: Phase::Proposed,
            revisions: 0,
            entries: 1,
            paid: None,
            failed_ms: None,
            unpaid: false,
            settled: false,
            refunded: false,
            handoffs: Vec::new(),
            nominations: Vec::new(),
            holds: Vec::new(),
            pauses: Vec::new(),
            proposal: full.hash.clone(),
            acceptance: None,
            dispute: None,
            ruled_minor: None,
            judge_since_ms: None,
            hearing: None,
            answered: false,
            ended_ms: None,
        })
    }

    fn is_party(&self, who: &str) -> bool {
        who == self.terms.payer || who == self.terms.payee
    }

    /// Whether `who` may write to the deal at all: a party, or a service it
    /// names now.
    #[must_use]
    pub fn has_part(&self, who: &str) -> bool {
        self.is_party(who) || who == self.terms.paymaster || who == self.adjudicator
    }

    fn other(&self, who: &str) -> &str {
        if who == self.terms.payer { &self.terms.payee } else { &self.terms.payer }
    }

    /// The deadline of the phase the deal is in, if it has one.
    #[must_use]
    pub fn deadline_ms(&self) -> Option<u64> {
        match self.phase {
            Phase::Proposed => Some(self.terms.expires_at.saturating_mul(1000)),
            Phase::Accepted { at_ms } => Some(self.over_ms(at_ms, APPROVAL_WINDOW_MS)),
            Phase::Awaiting { since_ms } => Some(self.over_ms(since_ms, self.terms.deliver_secs.saturating_mul(1000))),
            Phase::Review { delivered_ms } => Some(self.over_ms(delivered_ms, self.terms.review_secs.saturating_mul(1000))),
            _ => None,
        }
    }

    /// Until when the deal's private data is kept, as it stands now: whoever
    /// holds a copy deletes it then. `last_ms` is the time of its last entry.
    #[must_use]
    pub fn kept_until_ms(&self, last_ms: u64) -> u64 {
        let ended = self.ended_ms.unwrap_or(last_ms);
        if self.paid.is_some() || self.settled || self.refunded {
            return ended.saturating_add(KEPT_CHARGED_MS);
        }
        if self.unpaid {
            return ended.saturating_add(KEPT_OPEN_MS);
        }
        match self.phase {
            Phase::Withdrawn | Phase::Declined | Phase::Ended => ended.saturating_add(KEPT_UNCHARGED_MS),
            // Nothing is paid for the work, but perhaps for the ruling.
            Phase::Ruled { outcome: Outcome::Payer } => last_ms.saturating_add(KEPT_CHARGED_MS),
            // Over by itself when nobody goes on with it in time.
            Phase::Proposed | Phase::Accepted { .. } => self.deadline_ms().unwrap_or(last_ms).max(last_ms).saturating_add(KEPT_UNCHARGED_MS),
            // Somebody has a next step to take, and should.
            _ => self.deadline_ms().unwrap_or(last_ms).max(last_ms).saturating_add(KEPT_OPEN_MS),
        }
    }

    /// When a window of `length_ms` that opened at `from_ms` is over: later
    /// by what the log's pauses took of it, 48 hours at most. (An offer's
    /// expiry is a date, and does not move.)
    #[must_use]
    pub fn over_ms(&self, from_ms: u64, length_ms: u64) -> u64 {
        let mut pauses = self.pauses.clone();
        pauses.sort_unstable_by_key(|p| p.start_ms);
        let (mut over, mut moved, mut from) = (from_ms.saturating_add(length_ms), 0, from_ms);
        for p in pauses {
            if p.start_ms > over {
                break;
            }
            let lost = p.end_ms.saturating_sub(p.start_ms.max(from)).min(MOST_PAUSE_MS - moved);
            over = over.saturating_add(lost);
            moved += lost;
            from = from.max(p.end_ms);
        }
        over
    }

    /// While disputed: the last moment the deal waits for a ruling. After it
    /// the paymaster may end the deal, and nothing is charged.
    #[must_use]
    pub fn rule_by_ms(&self) -> Option<u64> {
        let Phase::Disputed { at_ms, .. } = self.phase else { return None };
        Some(self.over_ms(self.judge_since_ms.unwrap_or(at_ms), UNRULED_AFTER_MS))
    }

    /// While disputed and opened: the last moment the other party may take to
    /// answer before the adjudicator rules without.
    #[must_use]
    pub fn answer_by_ms(&self) -> Option<u64> {
        self.hearing.map(|(at, length)| self.over_ms(at, length))
    }

    /// The first moment a charge that failed may be declared a debt.
    #[must_use]
    pub fn unpaid_at_ms(&self) -> Option<u64> {
        self.failed_ms.map(|f| self.over_ms(f, UNPAID_AFTER_MS))
    }

    /// The stamped dispute from before the current deadline that holds the
    /// deal at `now_ms`, if any does: of several the one that stands longest.
    fn held(&self, now_ms: u64) -> Option<&Hold> {
        let deadline = self.deadline_ms().unwrap_or(u64::MAX);
        self.holds.iter().filter(|h| !h.filled && h.time_ms <= deadline && now_ms <= h.until_ms()).max_by_key(|h| h.until_ms())
    }

    /// Whether `e` fits the deal as it stands, at `now_ms`.
    ///
    /// # Errors
    ///
    /// Says which rule it breaks.
    pub fn admit(&self, full: &Full, now_ms: u64) -> Result<(), Refusal> {
        let e = &full.entry;
        if e.v != 1 {
            return refuse("bad_entry", "v must be 1");
        }
        self.fits(full, now_ms)?;
        // Whoever reads only public entries learns from these two that both
        // parties agreed, and that a party disputes.
        let carried: Vec<String> = e.carries.iter().map(|s| crate::signed::content_hash(&s.bytes())).collect();
        let expected: Vec<String> = match e.kind {
            Kind::Approved => [Some(self.proposal.clone()), self.acceptance.clone()].into_iter().flatten().collect(),
            Kind::Opened => self.dispute.clone().into_iter().collect(),
            _ => Vec::new(),
        };
        if carried != expected {
            return refuse("bad_carries", "an approval carries the deal's signed proposal and acceptance, an opening its signed dispute, as the deal holds them; other entries carry none");
        }
        Ok(())
    }

    /// What the payer is charged for the work as the deal stands, in
    /// hundredths, before anyone's fees.
    #[must_use]
    pub fn charge_minor(&self) -> u64 {
        self.ruled_minor.unwrap_or_else(|| self.terms.price.minor().unwrap_or(0))
    }

    /// Whether `full` says the range and the currency of the charge rightly.
    fn banded(&self, full: &Full) -> Result<(), Refusal> {
        if full.str("/currency") != Some(&self.terms.price.currency) || full.str("/value_band") != Some(value_band(self.charge_minor())) {
            return refuse("wrong_band", "value_band is the range the amount charged falls in, and currency the deal's");
        }
        Ok(())
    }

    fn fits(&self, full: &Full, now_ms: u64) -> Result<(), Refusal> {
        use Kind::{Acceptance, Acknowledgement, Adjudicator, Approved, Changes, Declined, Delivery, Dispute, Ended, Failed, Handoff, Opened, Paid, Proposal, Receipt, Refunded, ReplaceAdjudicator, Response, Ruling, Settled, Silence, Unpaid, Withdrawal};
        let e = &full.entry;
        let by = |who: &str, what: &str| if e.by == who { Ok(()) } else { refuse("wrong_writer", format!("{what} is written by {who}")) };
        let party = |what: &str| if self.is_party(&e.by) { Ok(()) } else { refuse("wrong_writer", format!("{what} is written by a party to the deal")) };
        let in_time = |what: &str| match self.deadline_ms() {
            Some(d) if now_ms > d => refuse("too_late", format!("{what} came after the deadline")),
            _ => Ok(()),
        };
        let phase = |ok: bool, what: &str| if ok { Ok(()) } else { refuse("wrong_state", format!("{what} does not fit the deal as it stands")) };
        let hash = |path: &str, what: &str| match full.plain(path) {
            Some(h) if h.as_str().is_some_and(is_hash) => Ok(()),
            _ => refuse("bad_entry", format!("{what} (\"sha256:\" and 64 hex digits)")),
        };
        let settled_up = self.paid.is_some() || matches!(self.phase, Phase::Ended | Phase::Declined | Phase::Withdrawn);

        match e.kind {
            Proposal => refuse("wrong_state", "the deal already has its proposal"),
            Acceptance => {
                by(&self.terms.acceptor, "the acceptance")?;
                phase(self.phase == Phase::Proposed, "an acceptance")?;
                if now_ms > self.terms.expires_at.saturating_mul(1000) {
                    return refuse("expired", "the proposal had expired");
                }
                Ok(())
            }
            // Whichever of an acceptance and a withdrawal is placed first stands.
            Withdrawal => {
                by(&self.terms.proposer, "a withdrawal")?;
                phase(self.phase == Phase::Proposed, "a withdrawal")?;
                in_time("the withdrawal")
            }
            Approved => {
                by(&self.terms.paymaster, "the approval")?;
                phase(matches!(self.phase, Phase::Accepted { .. }), "an approval")?;
                in_time("the approval")?;
                if full.private("/held").and_then(Value::as_bool).is_none() {
                    return refuse("bad_entry", "an approval says whether money is held");
                }
                Ok(())
            }
            Declined => {
                by(&self.terms.paymaster, "a refusal to approve")?;
                phase(matches!(self.phase, Phase::Accepted { .. }), "a refusal to approve")?;
                in_time("the refusal to approve")?;
                full.str("/reason").map(|_| ()).ok_or(Refusal { rule: "bad_entry", detail: "a refusal to approve says why".into() })
            }
            Delivery => {
                by(&self.terms.payee, "a delivery")?;
                phase(matches!(self.phase, Phase::Awaiting { .. }), "a delivery")?;
                in_time("the delivery")?;
                hash("/commitment", "a delivery carries the hash of its content")
            }
            Acknowledgement => {
                by(&self.terms.payer, "an acknowledgement")?;
                phase(matches!(self.phase, Phase::Review { .. }), "an acknowledgement")?;
                in_time("the acknowledgement")
            }
            Changes => {
                by(&self.terms.payer, "a request for changes")?;
                phase(matches!(self.phase, Phase::Review { .. }), "a request for changes")?;
                in_time("the request for changes")?;
                if self.revisions >= self.terms.max_revisions {
                    return refuse("no_revisions_left", "the deal allows no more requests for changes");
                }
                hash("/note", "a request for changes carries the hash of a note that says what to change")
            }
            Dispute => {
                party("a dispute")?;
                phase(matches!(self.phase, Phase::Awaiting { .. } | Phase::Review { .. }), "a dispute")?;
                in_time("the dispute")?;
                full.plain("/note").map_or(Ok(()), |_| hash("/note", "a dispute's note is the hash of its text"))
            }
            Response => {
                let Phase::Disputed { by: disputer, .. } = &self.phase else { return refuse("wrong_state", "a response answers a dispute") };
                by(self.other(disputer), "the response")?;
                full.plain("/note").map_or(Ok(()), |_| hash("/note", "a response's note is the hash of its text"))
            }
            ReplaceAdjudicator => {
                party("a nomination")?;
                phase(matches!(self.phase, Phase::Disputed { .. }), "a nomination of another adjudicator")?;
                match full.str("/adjudicator") {
                    Some(a) if is_identity(a) && !self.is_party(a) && a != self.terms.paymaster => Ok(()),
                    _ => refuse("bad_entry", "a nomination names an adjudicator who is not a party or the paymaster"),
                }
            }
            Handoff => {
                party("a handoff")?;
                phase(matches!(self.phase, Phase::Awaiting { .. } | Phase::Review { .. } | Phase::Disputed { .. }), "a handoff")?;
                hash("/commitment", "a handoff carries the hash of what was handed over")
            }
            Receipt => {
                party("a receipt")?;
                phase(matches!(self.phase, Phase::Awaiting { .. } | Phase::Review { .. } | Phase::Disputed { .. }), "a receipt")?;
                let n = e.body.get("handoff").and_then(Value::as_u64);
                if e.body.get("ok").and_then(Value::as_bool).is_none() {
                    return refuse("bad_entry", "a receipt says whether what was handed over is in order");
                }
                match self.handoffs.iter().find(|(i, _)| Some(*i) == n) {
                    Some((_, from)) if *from != e.by => Ok(()),
                    _ => refuse("bad_entry", "a receipt names a handoff the other party made"),
                }
            }
            Ended => {
                by(&self.terms.paymaster, "the end of a deal")?;
                if let Some(d) = self.rule_by_ms() {
                    return match full.str("/reason") {
                        Some("unruled") if now_ms > d => Ok(()),
                        _ => refuse("too_early", "a disputed deal ends without a ruling only after 30 days, with reason \"unruled\""),
                    };
                }
                if self.held(now_ms).is_some() {
                    return refuse("held", "a stamped dispute from before the deadline is held for this deal");
                }
                match (self.phase.clone(), self.deadline_ms()) {
                    (Phase::Awaiting { .. }, Some(d)) if now_ms > d && full.str("/reason") == Some("missed") => Ok(()),
                    (Phase::Awaiting { .. }, _) => refuse("too_early", "a deal ends as missed only after the delivery deadline, with reason \"missed\""),
                    _ => refuse("wrong_state", "only a deal awaiting delivery, or a ruling that never came, ends like this"),
                }
            }
            Silence => {
                by(&self.terms.paymaster, "silence")?;
                phase(matches!(self.phase, Phase::Review { .. }), "silence")?;
                if now_ms < self.deadline_ms().unwrap_or(u64::MAX).saturating_add(SILENCE_GRACE_MS) {
                    return refuse("too_early", "silence counts five minutes after the review deadline");
                }
                if self.held(now_ms).is_some() {
                    return refuse("held", "a stamped dispute from before the deadline is held for this deal");
                }
                Ok(())
            }
            Paid => {
                by(&self.terms.paymaster, "a payment")?;
                if settled_up {
                    return refuse("wrong_state", "the deal is already paid or ended");
                }
                let due = match (full.str("/accepted"), &self.phase) {
                    (Some("acknowledged"), Phase::Acknowledged) | (Some("silence"), Phase::AcceptedBySilence) | (Some("ruled"), Phase::Ruled { .. }) => Ok(()),
                    _ => refuse("wrong_state", "a payment says how the delivery was accepted, and the deal must be there"),
                };
                due?;
                if full.plain("/late").and_then(Value::as_bool) != Some(self.failed_ms.is_some()) {
                    return refuse("bad_entry", "late says whether a charge failed first");
                }
                self.banded(full)
            }
            Failed => {
                by(&self.terms.paymaster, "a failed charge")?;
                let due = matches!(self.phase, Phase::Acknowledged | Phase::AcceptedBySilence | Phase::Ruled { .. });
                phase(due && !settled_up && self.failed_ms.is_none(), "a failed charge")
            }
            Unpaid => {
                by(&self.terms.paymaster, "a debt")?;
                match self.unpaid_at_ms() {
                    Some(due) if !self.unpaid && self.paid.is_none() && now_ms >= due => {
                        let creditor = full.str("/creditor").unwrap_or_default();
                        let debtor = full.str("/debtor").unwrap_or_default();
                        if !self.is_party(debtor) || debtor == creditor || !(self.is_party(creditor) || creditor == self.adjudicator || creditor == self.terms.paymaster) {
                            return refuse("bad_entry", "a debt names the party that owes it and whom it is owed to");
                        }
                        if full.plain("/ruled").and_then(Value::as_bool) != Some(matches!(self.phase, Phase::Ruled { .. })) {
                            return refuse("bad_entry", "ruled says whether the debt follows a ruling");
                        }
                        self.banded(full)
                    }
                    Some(_) if !self.unpaid && self.paid.is_none() => refuse("too_early", "a debt is declared seven days after the charge failed"),
                    _ => refuse("wrong_state", "a debt follows a failed charge that was never paid"),
                }
            }
            Settled => {
                by(&self.terms.paymaster, "a settled debt")?;
                phase(self.unpaid && !self.settled, "a settled debt")
            }
            Refunded => {
                by(&self.terms.paymaster, "a refund")?;
                phase(matches!(self.phase, Phase::Ruled { outcome: Outcome::Payer | Outcome::Split }) && !self.refunded, "a refund")
            }
            Adjudicator => {
                by(&self.terms.paymaster, "a change of adjudicator")?;
                phase(matches!(self.phase, Phase::Disputed { .. }), "a change of adjudicator")?;
                let to = full.str("/to").unwrap_or_default();
                let named = |who: &str| self.nominations.iter().any(|(p, a)| p == who && a == to);
                if full.str("/from") != Some(&self.adjudicator) || !named(&self.terms.payer) || !named(&self.terms.payee) {
                    return refuse("not_agreed", "both parties' latest nominations must name the new adjudicator, and `from` the current one");
                }
                Ok(())
            }
            Opened => {
                by(&self.adjudicator, "the opening of a case")?;
                phase(matches!(self.phase, Phase::Disputed { opened: false, .. }), "the opening of a case")?;
                match full.private("/window_secs").and_then(Value::as_u64) {
                    Some(w) if (1..=MAX_HEARING_SECS).contains(&w) => Ok(()),
                    _ => refuse("bad_entry", "an opening says how long the other party has to answer, at most 14 days"),
                }
            }
            Ruling => {
                by(&self.adjudicator, "a ruling")?;
                phase(matches!(self.phase, Phase::Disputed { .. }), "a ruling")?;
                // Both sides are heard first, or had their time.
                if !matches!(self.phase, Phase::Disputed { opened: true, .. }) {
                    return refuse("wrong_state", "a case is opened before it is ruled on");
                }
                if !self.answered && self.answer_by_ms().is_some_and(|d| now_ms <= d) {
                    return refuse("too_early", "the other party has not answered, and still has time to");
                }
                let Some("payee" | "payer" | "split") = full.str("/outcome") else { return refuse("bad_entry", "a ruling's outcome is payee, payer or split") };
                if !matches!(full.private_str("/fee"), Some("payer" | "payee")) {
                    return refuse("bad_entry", "a ruling says, privately, which side pays the adjudicator: payer or payee");
                }
                if !full.private_str("/reasoning").is_some_and(is_hash) {
                    return refuse("bad_entry", "a ruling carries, privately, the hash of its reasoning");
                }
                ruled(full, self.terms.price.minor().unwrap_or(0)).map(|_| ())
            }
        }
    }

    /// Takes `e` into the deal at `now_ms`, the time of its line.
    ///
    /// # Errors
    ///
    /// As [`Deal::admit`]; the deal is then unchanged.
    pub fn apply(&mut self, full: &Full, now_ms: u64) -> Result<(), Refusal> {
        self.admit(full, now_ms)?;
        let e = &full.entry;
        let n = self.entries;
        self.entries += 1;
        match e.kind {
            Kind::Acceptance => {
                self.phase = Phase::Accepted { at_ms: now_ms };
                self.acceptance = Some(full.hash.clone());
            }
            Kind::Withdrawal => self.phase = Phase::Withdrawn,
            Kind::Declined => self.phase = Phase::Declined,
            Kind::Silence => self.phase = Phase::AcceptedBySilence,
            Kind::Approved => self.phase = Phase::Awaiting { since_ms: now_ms },
            Kind::Delivery => self.phase = Phase::Review { delivered_ms: now_ms },
            Kind::Acknowledgement => self.phase = Phase::Acknowledged,
            Kind::Changes => {
                self.revisions += 1;
                self.phase = Phase::Awaiting { since_ms: now_ms };
            }
            Kind::Dispute => {
                self.phase = Phase::Disputed { at_ms: now_ms, by: e.by.clone(), opened: false };
                self.judge_since_ms = Some(now_ms);
                self.dispute = Some(full.hash.clone());
            }
            Kind::Opened => {
                if let Phase::Disputed { opened, .. } = &mut self.phase {
                    *opened = true;
                }
                let secs = full.private("/window_secs").and_then(Value::as_u64).unwrap_or(0);
                self.hearing = Some((now_ms, secs.saturating_mul(1000)));
            }
            Kind::ReplaceAdjudicator => {
                self.nominations.retain(|(p, _)| *p != e.by);
                self.nominations.push((e.by.clone(), full.str("/adjudicator").unwrap_or_default().to_owned()));
            }
            Kind::Adjudicator => {
                self.adjudicator = full.str("/to").unwrap_or_default().to_owned();
                self.nominations.clear();
                (self.judge_since_ms, self.hearing) = (Some(now_ms), None);
                // The new adjudicator opens the case afresh.
                if let Phase::Disputed { opened, .. } = &mut self.phase {
                    *opened = false;
                }
            }
            Kind::Ruling => {
                self.ruled_minor = Some(ruled(full, self.terms.price.minor().unwrap_or(0))?);
                self.phase = Phase::Ruled {
                    outcome: match full.str("/outcome") {
                        Some("payer") => Outcome::Payer,
                        Some("split") => Outcome::Split,
                        _ => Outcome::Payee,
                    },
                };
            }
            Kind::Handoff => self.handoffs.push((n, e.by.clone())),
            Kind::Ended => self.phase = Phase::Ended,
            Kind::Paid => {
                self.paid = Some(match full.str("/accepted") {
                    Some("silence") => Accepted::Silence,
                    Some("ruled") => Accepted::Ruled,
                    _ => Accepted::Acknowledged,
                });
            }
            Kind::Failed => self.failed_ms = Some(now_ms),
            Kind::Unpaid => self.unpaid = true,
            Kind::Settled => self.settled = true,
            Kind::Refunded => self.refunded = true,
            Kind::Response => self.answered = true,
            Kind::Proposal | Kind::Receipt => {}
        }
        if matches!(e.kind, Kind::Withdrawal | Kind::Declined | Kind::Ended | Kind::Paid | Kind::Unpaid | Kind::Settled | Kind::Refunded) {
            self.ended_ms = Some(now_ms);
        }
        Ok(())
    }

    /// Notes a gate's stamped line for this deal: a place held for a dispute.
    pub fn hold(&mut self, time_ms: u64, hash: [u8; 32]) {
        self.hold_placed(time_ms, hash, time_ms);
    }

    /// As [`Self::hold`], for a line that reached the log at `placed_ms`.
    pub fn hold_placed(&mut self, time_ms: u64, hash: [u8; 32], placed_ms: u64) {
        self.holds.push(Hold { time_ms, hash, filled: false, placed_ms });
    }

    /// Takes one more entry at `now_ms`, whichever way it fits. `stamp` is
    /// what a stamped line for this very entry would hold. A dispute with such
    /// a line counts from the stamp; if the deal has moved on since, it is a
    /// dispute like any other.
    ///
    /// # Errors
    ///
    /// As [`Deal::fill`] if a place was held for it, else as [`Deal::admit`];
    /// the deal is then unchanged.
    pub fn take(&mut self, full: &Full, stamp: Option<&[u8; 32]>, now_ms: u64) -> Result<(), Refusal> {
        let place = stamp.filter(|_| full.entry.kind == Kind::Dispute).and_then(|s| self.holds.iter().position(|h| !h.filled && h.hash == *s));
        let Some(i) = place else { return self.apply(full, now_ms) };
        let hash = self.holds[i].hash;
        let Err(no) = self.fill(full, &hash, now_ms) else { return Ok(()) };
        self.apply(full, now_ms).map_err(|_| no)?;
        self.holds[i].filled = true;
        Ok(())
    }

    /// Fills a hold with its dispute, handed in at `now_ms`. The dispute
    /// counts from the hold's time, so it must fit the deal as it stood then:
    /// nothing may have moved the deal on since.
    ///
    /// # Errors
    ///
    /// If there is no such hold, it lapsed, the deal moved on, or the
    /// dispute would not have fitted at the hold's time.
    pub fn fill(&mut self, full: &Full, hash: &[u8; 32], now_ms: u64) -> Result<u64, Refusal> {
        let e = &full.entry;
        let Some(i) = self.holds.iter().position(|h| !h.filled && h.hash == *hash) else { return refuse("no_hold", "no stamped line is held for that dispute") };
        let at = self.holds[i].time_ms;
        if now_ms > self.holds[i].until_ms() {
            return refuse("lapsed", "the stamped line's 48 hours have passed");
        }
        if e.kind != Kind::Dispute {
            return refuse("bad_entry", "a stamped line holds a place for a dispute");
        }
        let since = match self.phase {
            Phase::Awaiting { since_ms } => since_ms,
            Phase::Review { delivered_ms } => delivered_ms,
            _ => return refuse("moved_on", "the deal has moved on since the line was stamped"),
        };
        if since > at || self.paid.is_some() {
            return refuse("moved_on", "the deal has moved on since the line was stamped");
        }
        self.admit(full, at)?;
        self.holds[i].filled = true;
        self.entries += 1;
        self.phase = Phase::Disputed { at_ms: at, by: e.by.clone(), opened: false };
        self.judge_since_ms = Some(at);
        self.dispute = Some(full.hash.clone());
        Ok(at)
    }

    /// The deal as it stands at `now_ms`.
    #[must_use]
    pub fn status(&self, now_ms: u64) -> Status {
        if let Some(accepted) = self.paid {
            return Status::Paid { accepted };
        }
        let past = |d: Option<u64>| d.is_some_and(|d| now_ms > d);
        match &self.phase {
            Phase::Proposed if past(self.deadline_ms()) => Status::Expired,
            Phase::Proposed => Status::Proposed { expires_ms: self.terms.expires_at.saturating_mul(1000) },
            Phase::Accepted { .. } if past(self.deadline_ms()) => Status::Lapsed,
            Phase::Accepted { .. } => Status::Accepted { approve_by_ms: self.deadline_ms().unwrap_or(u64::MAX) },
            Phase::Withdrawn => Status::Withdrawn,
            Phase::Declined => Status::Declined,
            Phase::Awaiting { .. } | Phase::Review { .. } => {
                let deadline = self.deadline_ms().unwrap_or(u64::MAX);
                // Before the deadline a held place changes nothing for anyone:
                // the work, or the review, is still due.
                if let Some(h) = self.held(now_ms).filter(|_| now_ms > deadline) {
                    return Status::Held { until_ms: h.until_ms() };
                }
                match self.phase {
                    Phase::Awaiting { .. } if now_ms > deadline => Status::Missed,
                    Phase::Awaiting { .. } => Status::Awaiting { deliver_by_ms: deadline },
                    _ if now_ms > deadline => Status::Silent { silence_ms: deadline.saturating_add(SILENCE_GRACE_MS) },
                    _ => Status::Review { review_by_ms: deadline },
                }
            }
            Phase::Acknowledged => Status::Acknowledged,
            Phase::AcceptedBySilence => Status::AcceptedBySilence,
            Phase::Disputed { opened, .. } => Status::Disputed { opened: *opened },
            Phase::Ruled { outcome } => Status::Ruled { outcome: *outcome },
            Phase::Ended => Status::Ended,
        }
    }
}

/// What a ruling charges the payer for the work, of a price of
/// `price_minor`.
fn ruled(full: &Full, price_minor: u64) -> Result<u64, Refusal> {
    match full.str("/outcome") {
        Some("payer") => Ok(0),
        Some("split") => {
            let share = |side: &str| full.private_str(side).and_then(crate::money::parse);
            match (share("/split/payee"), share("/split/payer")) {
                (Some(payee), Some(payer)) if payee + payer == price_minor => Ok(payee),
                _ => refuse("bad_entry", "the shares of a split are private, and add up to the price"),
            }
        }
        _ => Ok(price_minor),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::full::halves;
    use base64::prelude::*;
    use serde_json::json;

    const BUYER: &str = "buyer@example.com";
    const SELLER: &str = "seller@example.com";
    const PAY: &str = "paymaster@example.com";
    const JUDGE: &str = "judge@example.com";
    /// The proposal is placed at T; it expires an hour later.
    const T: u64 = 1_800_000_000_000;
    const MIN: u64 = 60_000;

    /// A signed entry with a signature nobody checks here. The private
    /// members of a two-half kind come under "private".
    fn with(kind: Kind, by: &str, body: Value, carries: Vec<Signed>) -> (Signed, Option<Value>) {
        let (body, private) = if kind.has_halves() {
            let (body, half) = halves(body["public"].clone(), body["private"].clone(), &[7; 32]);
            (body, Some(half))
        } else {
            (body, None)
        };
        let entry = Entry { v: 1, deal: if kind == Kind::Proposal { None } else { Some("agr_x".into()) }, kind, by: by.into(), body, carries };
        (Signed { entry: BASE64_URL_SAFE_NO_PAD.encode(entry.bytes()), presentation: "p".into(), signature: "s".into() }, private)
    }

    fn full(of: (Signed, Option<Value>)) -> Full {
        Full::open(&of.0, of.1).unwrap()
    }

    fn entry(kind: Kind, by: &str, body: Value) -> Full {
        full(with(kind, by, body, Vec::new()))
    }

    fn signed(kind: Kind, by: &str) -> Signed {
        with(kind, by, body_of(kind), Vec::new()).0
    }

    fn terms() -> Value {
        json!({
            "public": {
                "parties": { "proposer": BUYER, "acceptor": SELLER },
                "roles": { "payer": BUYER, "payee": SELLER },
                "adjudicator": JUDGE, "paymaster": PAY,
            },
            "private": {
                "mode": "commitment", "commitment": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "payment": "on_completion",
                "price": { "amount": "10.00", "currency": "USD" },
                "contribution": { "recipient": null, "fn": "max", "amount": "0.01", "percentage": 0.01 },
                "schedule": { "deliver_secs": 3600, "review_secs": 1800, "max_revisions": 1 },
                "expires_at": T / 1000 + 3600,
            },
        })
    }

    fn proposal() -> Full {
        entry(Kind::Proposal, BUYER, terms())
    }

    fn body_of(kind: Kind) -> Value {
        match kind {
            Kind::Proposal => terms(),
            Kind::Approved => json!({ "public": {}, "private": { "held": false } }),
            Kind::Delivery => json!({ "commitment": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }),
            Kind::Changes | Kind::Dispute | Kind::Response => json!({ "note": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" }),
            Kind::Opened => json!({ "public": {}, "private": { "window_secs": 600 } }),
            Kind::Ended => json!({ "reason": "missed" }),
            Kind::Declined => json!({ "reason": "over_limit" }),
            Kind::Unpaid => json!({ "debtor": BUYER, "creditor": SELLER, "value_band": "10-100", "currency": "USD", "ruled": false }),
            _ => json!({}),
        }
    }

    fn e(kind: Kind, by: &str) -> Full {
        let carries = match kind {
            Kind::Approved => vec![signed(Kind::Proposal, BUYER), signed(Kind::Acceptance, SELLER)],
            Kind::Opened => vec![signed(Kind::Dispute, BUYER)],
            _ => Vec::new(),
        };
        full(with(kind, by, body_of(kind), carries))
    }

    fn paid(accepted: &str, late: bool, band: &str) -> Full {
        entry(Kind::Paid, PAY, json!({ "accepted": accepted, "late": late, "value_band": band, "currency": "USD" }))
    }

    fn ruling(by: &str, outcome: &str, private: Value) -> Full {
        let mut half = json!({ "fee": "payer", "reasoning": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", "considered": [] });
        for (k, v) in private.as_object().unwrap() {
            half[k] = v.clone();
        }
        entry(Kind::Ruling, by, json!({ "public": { "outcome": outcome }, "private": half }))
    }

    /// Proposed at T, accepted a minute later, approved a minute after that.
    fn approved() -> Deal {
        let mut d = Deal::open(&proposal(), T).unwrap();
        d.apply(&e(Kind::Acceptance, SELLER), T + MIN).unwrap();
        d.apply(&e(Kind::Approved, PAY), T + 2 * MIN).unwrap();
        d
    }

    fn rule(r: Result<(), Refusal>) -> &'static str {
        r.err().map_or("ok", |r| r.rule)
    }

    #[test]
    fn a_deal_that_goes_well() {
        let mut d = approved();
        assert_eq!(d.status(T + 3 * MIN), Status::Awaiting { deliver_by_ms: T + 2 * MIN + 3600_000 });
        d.apply(&e(Kind::Delivery, SELLER), T + 10 * MIN).unwrap();
        assert_eq!(d.status(T + 11 * MIN), Status::Review { review_by_ms: T + 10 * MIN + 1800_000 });
        d.apply(&e(Kind::Acknowledgement, BUYER), T + 12 * MIN).unwrap();
        assert_eq!(d.status(T + 12 * MIN), Status::Acknowledged);
        d.apply(&paid("acknowledged", false, "10-100"), T + 12 * MIN + 1).unwrap();
        assert_eq!(d.status(T + 13 * MIN), Status::Paid { accepted: Accepted::Acknowledged });
        assert_eq!(d.entries, 6);
        // Paid once.
        assert_eq!(rule(d.admit(&paid("acknowledged", false, "10-100"), T + 13 * MIN)), "wrong_state");
    }

    #[test]
    fn a_proposal_must_name_two_parties_in_the_two_roles() {
        let with = |path: &str, v: Value| {
            let mut t = terms();
            *t.pointer_mut(path).unwrap() = v;
            Deal::open(&entry(Kind::Proposal, BUYER, t), T).unwrap_err().rule
        };
        assert_eq!(with("/public/roles/payee", json!(BUYER)), "bad_proposal");
        assert_eq!(with("/public/paymaster", json!(SELLER)), "bad_proposal");
        assert_eq!(with("/private/schedule/max_revisions", json!(11)), "bad_schedule");
        for bad in [json!(0), json!(100.01), json!(1e30), json!("5")] {
            assert_eq!(with("/private/contribution/percentage", bad), "bad_contribution");
        }
        for bad in [json!("1e300"), json!("inf"), json!(1), json!("9999999999999.00")] {
            assert_eq!(with("/private/contribution/amount", bad), "bad_contribution");
        }
        assert_eq!(with("/private/contribution/fn", json!("min")), "bad_contribution");
        assert_eq!(with("/private/price/amount", json!("0.00")), "bad_price");
        assert_eq!(with("/private/price/amount", json!("ten")), "bad_price");
        assert_eq!(Deal::open(&entry(Kind::Proposal, SELLER, terms()), T).unwrap_err().rule, "wrong_writer");
        assert_eq!(Deal::open(&proposal(), T + 3601_000).unwrap_err().rule, "expired");
    }

    #[test]
    fn an_offer_is_taken_back_only_before_it_is_accepted() {
        let mut d = Deal::open(&proposal(), T).unwrap();
        let mut taken = d.clone();
        assert_eq!(rule(d.admit(&e(Kind::Withdrawal, SELLER), T + 1)), "wrong_writer");
        assert_eq!(rule(d.admit(&e(Kind::Withdrawal, BUYER), T + 3600_001)), "too_late");
        d.apply(&e(Kind::Withdrawal, BUYER), T + 1).unwrap();
        assert_eq!((d.status(T + 2), d.status(T + 3600_001)), (Status::Withdrawn, Status::Withdrawn));
        assert_eq!(rule(d.admit(&e(Kind::Acceptance, SELLER), T + 2)), "wrong_state");
        assert_eq!(rule(d.admit(&e(Kind::Withdrawal, BUYER), T + 2)), "wrong_state");
        assert_eq!(rule(d.admit(&e(Kind::Handoff, BUYER), T + 2)), "wrong_state");
        // The acceptance came first: the deal stands.
        taken.apply(&e(Kind::Acceptance, SELLER), T + 1).unwrap();
        assert_eq!(rule(taken.admit(&e(Kind::Withdrawal, BUYER), T + 2)), "wrong_state");
    }

    #[test]
    fn each_entry_has_its_writer_and_its_moment() {
        let d = Deal::open(&proposal(), T).unwrap();
        assert_eq!(rule(d.admit(&e(Kind::Acceptance, BUYER), T + 1)), "wrong_writer");
        assert_eq!(rule(d.admit(&e(Kind::Approved, PAY), T + 1)), "wrong_state");
        assert_eq!(rule(d.admit(&e(Kind::Delivery, SELLER), T + 1)), "wrong_state");
        // An acceptance at the expiry is in time; a millisecond later is not.
        assert_eq!(rule(d.admit(&e(Kind::Acceptance, SELLER), T + 3600_000)), "ok");
        assert_eq!(rule(d.admit(&e(Kind::Acceptance, SELLER), T + 3600_001)), "expired");
        assert_eq!(d.status(T + 3600_001), Status::Expired);

        let d = approved();
        assert_eq!(rule(d.admit(&e(Kind::Delivery, BUYER), T + 3 * MIN)), "wrong_writer");
        assert_eq!(rule(d.admit(&e(Kind::Acknowledgement, BUYER), T + 3 * MIN)), "wrong_state");
        assert_eq!(rule(d.admit(&e(Kind::Approved, PAY), T + 3 * MIN)), "wrong_state");
        assert_eq!(rule(d.admit(&e(Kind::Dispute, JUDGE), T + 3 * MIN)), "wrong_writer");
    }

    #[test]
    fn a_late_delivery_is_refused_and_the_deal_ends_as_missed() {
        let mut d = approved();
        let deadline = T + 2 * MIN + 3600_000;
        assert_eq!(rule(d.admit(&e(Kind::Delivery, SELLER), deadline)), "ok");
        assert_eq!(rule(d.admit(&e(Kind::Delivery, SELLER), deadline + 1)), "too_late");
        assert_eq!(rule(d.admit(&e(Kind::Dispute, BUYER), deadline + 1)), "too_late");
        // Not before the deadline, and only by the paymaster.
        assert_eq!(rule(d.admit(&e(Kind::Ended, PAY), deadline)), "too_early");
        assert_eq!(rule(d.admit(&e(Kind::Ended, SELLER), deadline + 1)), "wrong_writer");
        assert_eq!(d.status(deadline + 1), Status::Missed);
        d.apply(&e(Kind::Ended, PAY), deadline + 1).unwrap();
        assert_eq!(d.status(deadline + 2), Status::Ended);
        assert_eq!(rule(d.admit(&paid("silence", false, "10-100"), deadline + 10 * MIN)), "wrong_state");
    }

    #[test]
    fn changes_start_a_new_round_as_often_as_the_deal_allows() {
        let mut d = approved();
        d.apply(&e(Kind::Delivery, SELLER), T + 10 * MIN).unwrap();
        d.apply(&e(Kind::Changes, BUYER), T + 20 * MIN).unwrap();
        // The delivery deadline now counts from the request.
        assert_eq!(d.status(T + 21 * MIN), Status::Awaiting { deliver_by_ms: T + 20 * MIN + 3600_000 });
        d.apply(&e(Kind::Delivery, SELLER), T + 30 * MIN).unwrap();
        // max_revisions is 1: a second request is refused, the review goes on.
        assert_eq!(rule(d.admit(&e(Kind::Changes, BUYER), T + 31 * MIN)), "no_revisions_left");
        assert_eq!(d.status(T + 31 * MIN), Status::Review { review_by_ms: T + 30 * MIN + 1800_000 });
    }

    #[test]
    fn silence_is_written_five_minutes_after_the_review_deadline_and_then_paid() {
        let mut d = approved();
        d.apply(&e(Kind::Delivery, SELLER), T + 10 * MIN).unwrap();
        let deadline = T + 10 * MIN + 1800_000;
        let charge = paid("silence", false, "10-100");
        assert_eq!(rule(d.admit(&e(Kind::Silence, PAY), deadline + SILENCE_GRACE_MS - 1)), "too_early");
        assert_eq!(rule(d.admit(&e(Kind::Silence, SELLER), deadline + SILENCE_GRACE_MS)), "wrong_writer");
        assert_eq!(d.status(deadline + 1), Status::Silent { silence_ms: deadline + SILENCE_GRACE_MS });
        // Too late to acknowledge, dispute or ask for changes.
        assert_eq!(rule(d.admit(&e(Kind::Dispute, BUYER), deadline + 1)), "too_late");
        assert_eq!(rule(d.admit(&e(Kind::Acknowledgement, BUYER), deadline + 1)), "too_late");
        // No charge, and no failed charge, until the log has the silence.
        assert_eq!(rule(d.admit(&charge, deadline + SILENCE_GRACE_MS)), "wrong_state");
        assert_eq!(rule(d.admit(&e(Kind::Failed, PAY), deadline + SILENCE_GRACE_MS)), "wrong_state");
        d.apply(&e(Kind::Silence, PAY), deadline + SILENCE_GRACE_MS).unwrap();
        assert_eq!(d.status(deadline + SILENCE_GRACE_MS), Status::AcceptedBySilence);
        assert_eq!(rule(d.admit(&e(Kind::Silence, PAY), deadline + SILENCE_GRACE_MS + 1)), "wrong_state");
        assert_eq!(rule(d.admit(&paid("acknowledged", false, "10-100"), deadline + SILENCE_GRACE_MS)), "wrong_state");
        d.apply(&charge, deadline + SILENCE_GRACE_MS + 1).unwrap();
        assert_eq!(d.status(deadline + SILENCE_GRACE_MS + 1), Status::Paid { accepted: Accepted::Silence });
    }

    #[test]
    fn an_acceptance_is_approved_or_declined_within_the_hour() {
        let mut d = Deal::open(&proposal(), T).unwrap();
        d.apply(&e(Kind::Acceptance, SELLER), T + MIN).unwrap();
        let by = T + MIN + APPROVAL_WINDOW_MS;
        assert_eq!(d.status(by), Status::Accepted { approve_by_ms: by });
        assert_eq!(rule(d.admit(&e(Kind::Approved, PAY), by)), "ok");
        assert_eq!(rule(d.admit(&e(Kind::Approved, PAY), by + 1)), "too_late");
        assert_eq!(rule(d.admit(&e(Kind::Declined, PAY), by + 1)), "too_late");
        assert_eq!(d.status(by + 1), Status::Lapsed);

        assert_eq!(rule(d.admit(&e(Kind::Declined, SELLER), T + 2 * MIN)), "wrong_writer");
        assert_eq!(rule(d.admit(&entry(Kind::Declined, PAY, json!({})), T + 2 * MIN)), "bad_entry");
        d.apply(&e(Kind::Declined, PAY), T + 2 * MIN).unwrap();
        assert_eq!(d.status(T + 3 * MIN), Status::Declined);
        for kind in [Kind::Approved, Kind::Declined, Kind::Failed, Kind::Silence] {
            assert_eq!(rule(d.admit(&e(kind, PAY), T + 3 * MIN)), "wrong_state", "{kind:?}");
        }
        assert_eq!(rule(d.admit(&e(Kind::Delivery, SELLER), T + 3 * MIN)), "wrong_state");
        // Once approved, a deal cannot be declined.
        assert_eq!(rule(approved().admit(&e(Kind::Declined, PAY), T + 3 * MIN)), "wrong_state");
    }

    #[test]
    fn a_stamped_dispute_stops_silence_and_counts_from_its_stamp() {
        let mut d = approved();
        d.apply(&e(Kind::Delivery, SELLER), T + 10 * MIN).unwrap();
        let deadline = T + 10 * MIN + 1800_000;
        // The gate stamped a line a minute before the deadline; the log placed it after.
        d.hold(deadline - MIN, [7; 32]);
        let silence = e(Kind::Silence, PAY);
        assert_eq!(rule(d.admit(&silence, deadline + SILENCE_GRACE_MS)), "held");
        assert_eq!(d.status(deadline + SILENCE_GRACE_MS), Status::Held { until_ms: deadline - MIN + HOLD_MS });

        // The dispute itself arrives an hour later, by any route.
        let dispute = e(Kind::Dispute, BUYER);
        assert_eq!(d.fill(&dispute, &[8; 32], deadline + 60 * MIN).unwrap_err().rule, "no_hold");
        assert_eq!(d.fill(&dispute, &[7; 32], deadline + 60 * MIN).unwrap(), deadline - MIN);
        assert_eq!(d.status(deadline + 61 * MIN), Status::Disputed { opened: false });
        assert_eq!(rule(d.admit(&silence, deadline + 61 * MIN)), "wrong_state");
    }

    #[test]
    fn a_stamped_dispute_stops_a_deal_from_ending_as_missed() {
        let mut d = approved();
        let deadline = T + 2 * MIN + 3600_000;
        d.hold(deadline - MIN, [7; 32]);
        assert_eq!(rule(d.admit(&e(Kind::Ended, PAY), deadline + 1)), "held");
        d.fill(&e(Kind::Dispute, SELLER), &[7; 32], deadline + MIN).unwrap();
        assert_eq!(d.status(deadline + MIN), Status::Disputed { opened: false });
    }

    #[test]
    fn a_stamped_line_lapses_after_48_hours_and_one_from_after_the_deadline_never_held() {
        let mut d = approved();
        d.apply(&e(Kind::Delivery, SELLER), T + 10 * MIN).unwrap();
        let deadline = T + 10 * MIN + 1800_000;
        let silence = e(Kind::Silence, PAY);

        // Stamped after the deadline: it holds nothing.
        let mut late = d.clone();
        late.hold(deadline + 1, [7; 32]);
        assert_eq!(rule(late.admit(&silence, deadline + SILENCE_GRACE_MS)), "ok");

        // Stamped in time but never followed by its dispute.
        d.hold(deadline - MIN, [7; 32]);
        assert_eq!(d.fill(&e(Kind::Dispute, BUYER), &[7; 32], deadline - MIN + HOLD_MS + 1).unwrap_err().rule, "lapsed");
        assert_eq!(rule(d.admit(&silence, deadline - MIN + HOLD_MS + 1)), "ok");
    }

    #[test]
    fn a_dispute_is_opened_answered_and_ruled_by_the_named_adjudicator() {
        let mut d = approved();
        d.apply(&e(Kind::Delivery, SELLER), T + 10 * MIN).unwrap();
        // A response needs a dispute to answer.
        assert_eq!(rule(d.admit(&e(Kind::Response, SELLER), T + 11 * MIN)), "wrong_state");
        d.apply(&e(Kind::Dispute, BUYER), T + 12 * MIN).unwrap();
        // Deadlines stop: a day later it is still disputed.
        assert_eq!(d.status(T + 24 * 60 * MIN), Status::Disputed { opened: false });
        assert_eq!(rule(d.admit(&e(Kind::Response, BUYER), T + 13 * MIN)), "wrong_writer");
        assert_eq!(rule(d.admit(&e(Kind::Opened, PAY), T + 13 * MIN)), "wrong_writer");
        d.apply(&e(Kind::Opened, JUDGE), T + 13 * MIN).unwrap();
        assert_eq!(rule(d.admit(&e(Kind::Opened, JUDGE), T + 14 * MIN)), "wrong_state");
        d.apply(&e(Kind::Response, SELLER), T + 15 * MIN).unwrap();

        let split = |payee: &str, payer: &str| ruling(JUDGE, "split", json!({ "split": { "payee": payee, "payer": payer } }));
        assert_eq!(rule(d.admit(&ruling(JUDGE, "both", json!({})), T + 20 * MIN)), "bad_entry");
        assert_eq!(rule(d.admit(&ruling(JUDGE, "payee", json!({ "fee": "nobody" })), T + 20 * MIN)), "bad_entry");
        // The shares add up to the price.
        assert_eq!(rule(d.admit(&split("6.00", "5.00"), T + 20 * MIN)), "bad_entry");
        d.apply(&split("6.00", "4.00"), T + 20 * MIN).unwrap();
        assert_eq!(d.status(T + 21 * MIN), Status::Ruled { outcome: Outcome::Split });
        // The range is of the payee's share, not of the price.
        assert_eq!(rule(d.admit(&paid("ruled", false, "10-100"), T + 21 * MIN)), "wrong_band");
        d.apply(&paid("ruled", false, "1-10"), T + 21 * MIN).unwrap();
        d.apply(&e(Kind::Refunded, PAY), T + 22 * MIN).unwrap();
        assert_eq!(rule(d.admit(&e(Kind::Refunded, PAY), T + 23 * MIN)), "wrong_state");
    }

    #[test]
    fn the_adjudicator_changes_only_when_both_parties_name_the_same_one() {
        let mut d = approved();
        d.apply(&e(Kind::Dispute, SELLER), T + 5 * MIN).unwrap();
        let name = |by: &str, who: &str| entry(Kind::ReplaceAdjudicator, by, json!({ "adjudicator": who }));
        let swap = |to: &str| entry(Kind::Adjudicator, PAY, json!({ "from": JUDGE, "to": to }));
        d.apply(&name(BUYER, "other@example.com"), T + 6 * MIN).unwrap();
        assert_eq!(rule(d.admit(&swap("other@example.com"), T + 7 * MIN)), "not_agreed");
        d.apply(&name(SELLER, "third@example.com"), T + 7 * MIN).unwrap();
        assert_eq!(rule(d.admit(&swap("other@example.com"), T + 8 * MIN)), "not_agreed");
        // The seller's latest nomination is the one that counts.
        d.apply(&name(SELLER, "other@example.com"), T + 8 * MIN).unwrap();
        assert_eq!(rule(d.admit(&name(BUYER, SELLER), T + 8 * MIN)), "bad_entry");
        d.apply(&swap("other@example.com"), T + 9 * MIN).unwrap();
        // From then the new one rules, not the old.
        let ruling = |by: &str| ruling(by, "payer", json!({ "fee": "payee" }));
        assert_eq!(rule(d.admit(&ruling(JUDGE), T + 10 * MIN)), "wrong_writer");
        let opened = full(with(Kind::Opened, "other@example.com", body_of(Kind::Opened), vec![signed(Kind::Dispute, SELLER)]));
        d.apply(&opened, T + 10 * MIN).unwrap();
        assert_eq!(rule(d.admit(&ruling("other@example.com"), T + 21 * MIN)), "ok");
        // It has thirty days of its own.
        assert_eq!(d.rule_by_ms(), Some(T + 9 * MIN + UNRULED_AFTER_MS));
    }

    #[test]
    fn a_failed_charge_becomes_a_debt_after_seven_days_and_can_be_settled() {
        let mut d = approved();
        d.apply(&e(Kind::Delivery, SELLER), T + 10 * MIN).unwrap();
        d.apply(&e(Kind::Acknowledgement, BUYER), T + 11 * MIN).unwrap();
        assert_eq!(rule(d.admit(&e(Kind::Unpaid, PAY), T + 12 * MIN)), "wrong_state");
        d.apply(&e(Kind::Failed, PAY), T + 12 * MIN).unwrap();
        assert_eq!(rule(d.admit(&e(Kind::Unpaid, PAY), T + 13 * MIN)), "too_early");
        assert_eq!(rule(d.admit(&e(Kind::Settled, PAY), T + 13 * MIN)), "wrong_state");
        d.apply(&e(Kind::Unpaid, PAY), T + 12 * MIN + UNPAID_AFTER_MS).unwrap();
        d.apply(&e(Kind::Settled, PAY), T + 13 * MIN + UNPAID_AFTER_MS).unwrap();
        // The charge can still go through late.
        d.apply(&paid("acknowledged", true, "10-100"), T + 14 * MIN + UNPAID_AFTER_MS).unwrap();
    }

    #[test]
    fn both_sides_are_heard_before_a_ruling() {
        let mut d = approved();
        let ruling = ruling(JUDGE, "payer", json!({ "fee": "payee" }));
        d.apply(&e(Kind::Dispute, BUYER), T + 5 * MIN).unwrap();
        assert_eq!(rule(d.admit(&ruling, T + 6 * MIN)), "wrong_state");
        d.apply(&e(Kind::Opened, JUDGE), T + 6 * MIN).unwrap();
        assert_eq!(rule(d.admit(&ruling, T + 16 * MIN)), "too_early");
        assert_eq!(rule(d.admit(&ruling, T + 16 * MIN + 1)), "ok");
        d.apply(&e(Kind::Response, SELLER), T + 7 * MIN).unwrap();
        assert_eq!(rule(d.admit(&ruling, T + 7 * MIN)), "ok");
    }

    #[test]
    fn a_dispute_nobody_rules_on_ends_after_thirty_days() {
        let mut d = approved();
        let unruled = entry(Kind::Ended, PAY, json!({ "reason": "unruled" }));
        let due = T + 5 * MIN + UNRULED_AFTER_MS;
        assert_eq!(rule(d.admit(&unruled, due + 1)), "too_early");
        d.apply(&e(Kind::Dispute, SELLER), T + 5 * MIN).unwrap();
        assert_eq!(rule(d.admit(&unruled, due)), "too_early");
        assert_eq!(rule(d.admit(&e(Kind::Ended, PAY), due + 1)), "too_early");
        assert_eq!(rule(d.admit(&entry(Kind::Ended, BUYER, json!({ "reason": "unruled" })), due + 1)), "wrong_writer");
        // An outage counts for nobody.
        let mut paused = d.clone();
        paused.pauses = vec![Pause { start_ms: due - MIN, end_ms: due + MIN }];
        assert_eq!(rule(paused.admit(&unruled, due + 1)), "too_early");
        d.apply(&unruled, due + 1).unwrap();
        assert_eq!(d.status(due + 2), Status::Ended);
        assert_eq!(rule(d.admit(&e(Kind::Failed, PAY), due + 2)), "wrong_state");
    }

    #[test]
    fn hashes_are_hashes_and_names_are_identities() {
        for (kind, by, at) in [(Kind::Delivery, SELLER, "commitment"), (Kind::Handoff, SELLER, "commitment"), (Kind::Dispute, BUYER, "note")] {
            for bad in [json!("sha256:dd"), json!("x".repeat(1_250_000)), json!({ "text": "hello" }), json!(format!("sha256:{}", "G".repeat(64)))] {
                assert_eq!(rule(approved().admit(&entry(kind, by, json!({ at: bad })), T + 3 * MIN)), "bad_entry");
            }
        }
        for bad in ["judge", "a b@judge.test", "<img src=x>@judge.test", "a@b@c.test", &format!("judge@{}.test", "x".repeat(250))] {
            let mut t = terms();
            t["public"]["adjudicator"] = json!(bad);
            assert_eq!(Deal::open(&entry(Kind::Proposal, BUYER, t), T).unwrap_err().rule, "bad_proposal", "{bad}");
        }
        assert!(is_identity("ada+seller_1.sandbox@users.dulybound.org"));
    }

    #[test]
    fn a_receipt_answers_a_handoff_the_other_party_made() {
        let mut d = approved();
        d.apply(&entry(Kind::Handoff, BUYER, json!({ "commitment": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", "manifest": [] })), T + 3 * MIN).unwrap();
        let receipt = |by: &str, n: u64| entry(Kind::Receipt, by, json!({ "handoff": n, "ok": true }));
        assert_eq!(rule(d.admit(&receipt(BUYER, 3), T + 4 * MIN)), "bad_entry");
        assert_eq!(rule(d.admit(&receipt(SELLER, 2), T + 4 * MIN)), "bad_entry");
        assert_eq!(rule(d.admit(&receipt(SELLER, 3), T + 4 * MIN)), "ok");
    }

    #[test]
    fn a_payment_states_the_range_the_log_knows_the_price_is_in() {
        let mut d = approved();
        d.apply(&e(Kind::Delivery, SELLER), T + 10 * MIN).unwrap();
        d.apply(&e(Kind::Acknowledgement, BUYER), T + 11 * MIN).unwrap();
        let at = T + 12 * MIN;
        assert_eq!(rule(d.admit(&paid("acknowledged", false, "1-10"), at)), "wrong_band");
        assert_eq!(rule(d.admit(&paid("acknowledged", true, "10-100"), at)), "bad_entry");
        let other = entry(Kind::Paid, PAY, json!({ "accepted": "acknowledged", "late": false, "value_band": "10-100", "currency": "EUR" }));
        assert_eq!(rule(d.admit(&other, at)), "wrong_band");
        assert_eq!(rule(d.admit(&paid("acknowledged", false, "10-100"), at)), "ok");
    }

    #[test]
    fn an_approval_carries_the_deals_own_signed_proposal_and_acceptance() {
        let mut d = Deal::open(&proposal(), T).unwrap();
        d.apply(&e(Kind::Acceptance, SELLER), T + MIN).unwrap();
        let approve = |carries: Vec<Signed>| full(with(Kind::Approved, PAY, body_of(Kind::Approved), carries));
        let (p, a) = (signed(Kind::Proposal, BUYER), signed(Kind::Acceptance, SELLER));
        let resigned = Signed { signature: "t".into(), ..a.clone() };
        for wrong in [vec![], vec![p.clone()], vec![a.clone(), p.clone()], vec![p.clone(), resigned], vec![p.clone(), a.clone(), a.clone()]] {
            assert_eq!(rule(d.admit(&approve(wrong), T + 2 * MIN)), "bad_carries");
        }
        d.apply(&approve(vec![p, a.clone()]), T + 2 * MIN).unwrap();
        // Nothing else carries any.
        let delivery = full(with(Kind::Delivery, SELLER, body_of(Kind::Delivery), vec![a]));
        assert_eq!(rule(d.admit(&delivery, T + 3 * MIN)), "bad_carries");
        // An opening carries the dispute, not another one.
        d.apply(&e(Kind::Dispute, BUYER), T + 4 * MIN).unwrap();
        let open = |by: &str| full(with(Kind::Opened, JUDGE, body_of(Kind::Opened), vec![signed(Kind::Dispute, by)]));
        assert_eq!(rule(d.admit(&open(SELLER), T + 5 * MIN)), "bad_carries");
        assert_eq!(rule(d.admit(&open(BUYER), T + 5 * MIN)), "ok");
    }

    #[test]
    fn a_private_half_is_salted_and_bound_to_its_entry_and_nothing_private_goes_in_the_public_one() {
        let open = |(s, p): (Signed, Option<Value>)| Full::open(&s, p).map(|_| ()).map_err(|r| r.rule);
        let of = |kind, body: Value| with(kind, PAY, body, Vec::new());
        let good = of(Kind::Approved, body_of(Kind::Approved));
        assert_eq!(open(good.clone()), Ok(()));
        assert_eq!(open((good.0.clone(), None)), Err("bad_private"));
        let mut other = good.1.clone().unwrap();
        other["held"] = json!(true);
        assert_eq!(open((good.0.clone(), Some(other))), Err("bad_private"));
        // Unsalted, though its hash is right.
        let bare = json!({ "held": false });
        let entry = Entry { v: 1, deal: Some("agr_x".into()), kind: Kind::Approved, by: PAY.into(), body: json!({ "public": {}, "private": crate::full::private_hash(&bare) }), carries: vec![] };
        assert_eq!(open((Signed { entry: BASE64_URL_SAFE_NO_PAD.encode(entry.bytes()), presentation: String::new(), signature: String::new() }, Some(bare))), Err("bad_private"));
        // An entry of one half takes no private one.
        assert_eq!(open((signed(Kind::Delivery, SELLER), good.1.clone())), Err("bad_private"));
        // The public half says what its kind says and no more.
        assert_eq!(open(of(Kind::Approved, json!({ "public": { "price": "10.00" }, "private": { "held": false } }))), Err("bad_entry"));
        assert_eq!(open(of(Kind::Paid, json!({ "accepted": "acknowledged", "amount": "10.00" }))), Err("bad_entry"));
        assert_eq!(open(of(Kind::Dispute, json!({ "note": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "text": "it is all wrong" }))), Err("bad_entry"));
    }

    #[test]
    fn a_deals_id_is_the_hash_of_its_proposals_body_in_canonical_json() {
        let p = proposal().entry;
        let bytes = String::from_utf8(p.bytes()).unwrap();
        assert!(bytes.starts_with(r#"{"body":{"private":"sha256:"#), "{bytes}");
        assert!(bytes.ends_with(r#""by":"buyer@example.com","kind":"proposal","v":1}"#), "{bytes}");
        let id = deal_id(&p.digest());
        assert_eq!(id.len(), 47);
        assert_eq!(deal_digest(&id), Some(p.digest()));
        // Read back from JSON, it is the same entry and the same id.
        let again: Entry = serde_json::from_slice(&p.bytes()).unwrap();
        assert_eq!(again, p);
        assert_eq!(again.digest(), p.digest());
        // The same details under another salt make another deal.
        let (body, _) = halves(terms()["public"].clone(), terms()["private"].clone(), &[8; 32]);
        assert_ne!(Entry { body, ..p.clone() }.digest(), p.digest());
    }

    /// AUDIT-2026-12: before the deadline a held place hides nothing; of
    /// several the ones in time count, in whatever order they came.
    #[test]
    fn a_held_place_shows_once_the_deadline_passed_and_every_one_counts() {
        let mut d = approved();
        d.apply(&e(Kind::Delivery, SELLER), T + 10 * MIN).unwrap();
        let deadline = d.deadline_ms().unwrap();
        d.hold(deadline + 1, [1; 32]);
        d.hold(deadline - MIN, [2; 32]);
        assert_eq!(d.status(deadline), Status::Review { review_by_ms: deadline });
        assert_eq!(d.status(deadline + 1), Status::Held { until_ms: deadline - MIN + HOLD_MS });
        assert_eq!(rule(d.admit(&e(Kind::Silence, PAY), deadline + SILENCE_GRACE_MS)), "held");
    }

    /// AUDIT-2026-12: the 48 hours start when the log has the line.
    #[test]
    fn an_outage_does_not_use_up_a_held_place() {
        let mut d = approved();
        d.apply(&e(Kind::Delivery, SELLER), T + 10 * MIN).unwrap();
        let deadline = d.deadline_ms().unwrap();
        let back = deadline + 3 * 24 * 3600_000;
        d.hold_placed(deadline - MIN, [7; 32], back);
        assert_eq!(rule(d.admit(&e(Kind::Silence, PAY), back + MIN)), "held");
        let mut late = d.clone();
        assert_eq!(late.take(&e(Kind::Dispute, BUYER), Some(&[7; 32]), back + HOLD_MS + 1).unwrap_err().rule, "lapsed");
        d.take(&e(Kind::Dispute, BUYER), Some(&[7; 32]), back + HOLD_MS).unwrap();
        assert!(matches!(d.phase, Phase::Disputed { at_ms, .. } if at_ms == deadline - MIN));
        // One stored before this was kept reads as it did.
        let old: Hold = serde_json::from_value(json!({ "time_ms": 5, "hash": vec![0; 32], "filled": false })).unwrap();
        assert_eq!(old.until_ms(), 5 + HOLD_MS);
    }

    /// AUDIT-2026-12: no schedule reaches past the end of time.
    #[test]
    fn a_schedule_is_a_year_at_most_and_never_wraps() {
        for (secs, says) in [(MAX_WINDOW_SECS, "ok"), (MAX_WINDOW_SECS + 1, "bad_schedule"), (18_446_744_073_709_552, "bad_schedule")] {
            for which in ["deliver_secs", "review_secs"] {
                let mut t = terms();
                t["private"]["schedule"][which] = json!(secs);
                assert_eq!(rule(Deal::open(&entry(Kind::Proposal, BUYER, t), T).map(|_| ())), says, "{which} {secs}");
            }
        }
        let mut d = approved();
        d.terms.deliver_secs = u64::MAX;
        assert_eq!(d.deadline_ms(), Some(u64::MAX));
    }

    /// AUDIT-2026-12: the same bytes as js/test/record.test.mjs comes to.
    #[test]
    fn canonical_json_is_what_javascript_writes() {
        let vectors: Vec<[String; 2]> = serde_json::from_str(include_str!("../../../js/test/fixtures/canonical.json")).unwrap();
        for [given, wanted] in vectors {
            assert_eq!(canonical(&serde_json::from_str(&given).unwrap()), wanted, "{given}");
        }
    }

    #[test]
    fn a_pause_moves_the_deadlines_it_falls_into_and_no_others() {
        const HOUR: u64 = 60 * MIN;
        let mut d = Deal::open(&proposal(), T).unwrap();
        let over = |d: &mut Deal, pauses: &[(u64, u64)]| {
            d.pauses = pauses.iter().map(|(a, b)| Pause { start_ms: T + a * MIN, end_ms: T + b * MIN }).collect();
            (d.over_ms(T + HOUR, HOUR) - T) / MIN
        };
        assert_eq!(over(&mut d, &[]), 120);
        // Before it, across its start, within, across its end, after it.
        assert_eq!(over(&mut d, &[(10, 50)]), 120);
        assert_eq!(over(&mut d, &[(40, 70)]), 130);
        assert_eq!(over(&mut d, &[(70, 80)]), 130);
        assert_eq!(over(&mut d, &[(110, 170)]), 180);
        assert_eq!(over(&mut d, &[(121, 170)]), 120);
        // One moves the deadline into the next; what they share counts once.
        assert_eq!(over(&mut d, &[(125, 135), (70, 80)]), 140);
        assert_eq!(over(&mut d, &[(70, 90), (80, 100)]), 150);
        // 48 hours at most, together.
        assert_eq!(over(&mut d, &[(70, 70 + 40 * 60), (80 + 40 * 60, 80 + 80 * 60)]), 120 + 48 * 60);
        // The offer's own date stands.
        let expires = d.deadline_ms();
        d.pauses.clear();
        assert_eq!(d.deadline_ms(), expires);
    }

    #[test]
    fn how_long_a_deals_private_data_is_kept() {
        let until = |change: &dyn Fn(&mut Deal)| {
            let mut d = approved();
            change(&mut d);
            (d.kept_until_ms(T) - T) / DAY_MS
        };
        let ended = |d: &mut Deal| d.ended_ms = Some(T);
        assert_eq!(until(&|d| { ended(d); d.phase = Phase::Withdrawn }), 30);
        assert_eq!(until(&|d| { ended(d); d.phase = Phase::Declined }), 30);
        assert_eq!(until(&|d| { ended(d); d.phase = Phase::Ended }), 30);
        assert_eq!(until(&|d| { ended(d); d.paid = Some(Accepted::Silence) }), 130);
        // A debt; and one that was settled, or paid and then given back.
        assert_eq!(until(&|d| { ended(d); d.unpaid = true }), 1095);
        assert_eq!(until(&|d| { ended(d); d.unpaid = true; d.settled = true }), 130);
        assert_eq!(until(&|d| { d.ended_ms = Some(T + 5 * DAY_MS); d.paid = Some(Accepted::Ruled); d.refunded = true }), 135);
        // An offer that runs out, from when it does.
        assert_eq!(until(&|d| { d.phase = Phase::Proposed; d.terms.expires_at = (T + 2 * DAY_MS) / 1000 }), 32);
        // Ruled for the payer: at most the adjudicator's fee is charged.
        assert_eq!(until(&|d| d.phase = Phase::Ruled { outcome: Outcome::Payer }), 130);
        assert_eq!(until(&|d| d.phase = Phase::Ruled { outcome: Outcome::Payee }), 1095);
        // Somebody still has a step to take.
        assert!(until(&|_| ()) >= 1095);
        assert_eq!(until(&|d| d.phase = Phase::Acknowledged), 1095);
        // From before the end was written down: from the last entry.
        assert_eq!(until(&|d| d.paid = Some(Accepted::Silence)), 130);
    }
}
