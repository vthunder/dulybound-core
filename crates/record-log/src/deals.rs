//! Deals over HTTP: writing entries, reading a deal, its content
//! (docs/entries.md, "Reading and writing").
//!
//! - `POST /v1/entries`: a signed entry, its private half if it has one, and
//!   with a proposal the deal's key.
//! - `GET /v1/time`: the record's clock, which every deadline is read against.
//! - `GET /v1/deals`: the caller's deals.
//! - `GET /v1/deals/{id}`: a deal's entries, receipts, key and state.
//!   `?after=<n>&wait=<secs>` waits for an entry past `n`.
//! - `GET /v1/entries?after=<cursor>&wait=<secs>`: new entries in every deal
//!   the caller may read, in the log's order.
//! - `PUT`, `GET`, `DELETE /v1/deals/{id}/content/{hash}`.
//!
//! - `GET /v1/public?after=<place>&wait=<secs>`, `GET /v1/public/{place}`:
//!   public entries with their receipts, for anyone.
//! - `POST /v1/retired`: for operators; withdraws an identity's public
//!   entries, all at once.
//!
//! Reads of a deal carry `Authorization: BrowserID <presentation>`, a presentation for
//! the record's address.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::prelude::*;
use record_core::deal::{canonical, deal_digest, deal_id, Deal, Entry, Kind, Phase, Refusal};
use record_core::full::Full;
use record_core::line::Pause;
use record_core::public::line_hash;
use record_core::tags::{commitment, entry_tag, stamp_commitment, stamp_tag};
use serde::Deserialize;
use serde_json::{json, Value};
use serving::{sent, Turns, Waits};
use sha2::{Digest, Sha256};

use crate::clock::now_ms;
use crate::sequencer::{Rejected, Sequencer, Submission};
use crate::signed::{mark, NotTaken, Signed, Verify, Who, READ, WRITE};
use crate::store::{Caller, Most, New, Place, Store};

/// The most one piece of content may weigh.
pub const CONTENT_MAX: usize = 1024 * 1024;
/// The longest a read waits for a new entry.
const WAIT_MAX: u64 = 60;
/// The longest a writer waits for an answer. The entry goes on without it.
const ANSWER_WITHIN: Duration = Duration::from_secs(20);
/// The most entries one answer of a feed holds.
const PAGE: u64 = 50;
/// The most entries one writer may have waiting for one deal's turn: a party
/// that floods its deal must not push the other past a deadline.
const WAITING_MAX: usize = 4;
/// And how much they may weigh together, before their receipts: the one that
/// goes past it is the last.
const PAGE_BYTES: usize = 1024 * 1024;
/// The most a presentation may weigh. (Hosted agents' are 28 KB.)
const PRESENTATION_MAX: usize = 64 * 1024;
/// The most an entry may say, apart from what it carries. Texts are content.
const BODY_MAX: usize = 16 * 1024;
/// The most a private half may weigh. A proposal's may hold its terms.
const PRIVATE_MAX: usize = 64 * 1024;
/// The most entries of one kind a party has in a deal, of those that no step
/// of the deal bounds.
const OF_A_KIND: usize = 20;
/// Answers one caller has in the making, or not yet taken, at once.
const ANSWERS: usize = 4;
/// The same for all who read without a sign-in together.
const OPEN_ANSWERS_ALL: usize = 2;
/// Pages of the public feed kept as they were made.
const PAGES_KEPT: usize = 8;
const DAY_MS: u64 = 24 * 3600 * 1000;
/// How many deals' locks are kept before those nobody holds are let go.
const LOCKS_KEPT: usize = 256;

/// What one person may use up, all agents that act for it together. None of
/// it holds up a step a deal waits for.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Offers made in a day.
    pub offers_per_day: u64,
    /// Offers that stand, and those of them to one identity.
    pub offers_standing: u64,
    pub offers_to_one: u64,
    /// Content in one deal; until the deal is accepted, only its terms.
    pub deal_pieces: u64,
    pub deal_bytes: u64,
    /// Content in all deals.
    pub person_bytes: u64,
    /// With less than this free on the disk no new offer is taken and no
    /// content for one; with less than half of it, no content. What is left
    /// is for entries.
    pub free_bytes: u64,
    /// Reads that wait at once.
    pub waits: usize,
    /// The same for each address without a sign-in, and for them all.
    pub open_waits: usize,
    pub open_waits_all: usize,
}

impl Default for Limits {
    fn default() -> Self {
        const MIB: u64 = 1024 * 1024;
        Self { offers_per_day: 500, offers_standing: 100, offers_to_one: 20, deal_pieces: 100, deal_bytes: 32 * MIB, person_bytes: 1024 * MIB, free_bytes: 2048 * MIB, waits: 300, open_waits: 20, open_waits_all: 200 }
    }
}

/// Content of a deal nobody accepted yet: the terms, in three pieces.
const OFFER_PIECES: u64 = 6;
const OFFER_BYTES: u64 = 3 * 1024 * 1024;

pub struct Deals {
    sequencer: Sequencer,
    store: Mutex<Store>,
    verify: Verify,
    /// One writer at a time for each deal.
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// How many entries of each writer wait for each deal's turn, or have it.
    waiting: Mutex<HashMap<(String, String), usize>>,
    /// Whether a gate stamps disputes for this log, so that a deadline counts
    /// as passed in silence only once the gate has handed in what it stamped.
    gated: bool,
    changed: tokio::sync::Notify,
    /// Entries (deal and number) that are in the log but do not fit their
    /// deal, found at start-up. Their deals take nothing more; feeds and
    /// every other deal go on.
    set_aside: Mutex<HashSet<(String, u64)>>,
    /// Entries whose place, or whose refusal, the store could not write yet.
    unwritten: AtomicUsize,
    /// Lets an operator retire an identity. Empty: off.
    retire_token: String,
    limits: Limits,
    /// Where the store is, to see how much room is left.
    disk: Option<std::path::PathBuf>,
    turns: Turns<String>,
    open_turns: Turns<()>,
    made: Mutex<Made>,
    waits: Arc<Waits>,
    open_waits: Arc<Waits>,
}

fn refusal(rule: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal { rule, detail: detail.into() }
}

/// An entry that was taken.
#[derive(Debug)]
pub struct Taken {
    pub deal: String,
    pub n: u64,
    pub index: u64,
    pub time_ms: u64,
    pub line: Vec<u8>,
    pub receipt: Option<record_core::Receipt>,
    pub state: Deal,
}

/// An entry ready for the log, and the deal as it stood.
struct Admitted {
    id: String,
    digest: [u8; 32],
    key: [u8; 32],
    n: u64,
    signed: Signed,
    full: Full,
    /// The person the writer acts for.
    person: String,
    /// None for a proposal.
    state: Option<Deal>,
    /// What a stamped line that holds a place for this dispute has.
    stamp: Option<[u8; 32]>,
    /// The gate had handed in every line it stamped up to this time before
    /// the deal's state was read.
    stamps_until: u64,
}

/// A writer's place in the queue for a deal, given back when dropped.
struct Queued {
    deals: Arc<Deals>,
    who: (String, String),
}

impl Drop for Queued {
    fn drop(&mut self) {
        let mut waiting = self.deals.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = waiting.get_mut(&self.who) {
            *n -= 1;
            if *n == 0 {
                waiting.remove(&self.who);
            }
        }
    }
}

fn asks(who: &Who) -> Caller<'_> {
    Caller { actor: &who.actor, person: &who.person }
}

/// Who may read a deal, as it stands: its parties, the services it names,
/// and whoever has written to it or been written for.
fn members<'a>(state: &'a Deal, entry: &'a Entry, person: &'a str) -> Vec<&'a str> {
    let t = &state.terms;
    vec![&t.proposer, &t.acceptor, &t.paymaster, &state.adjudicator, &entry.by, person]
}

/// The adjudicator this entry replaces, if it does.
fn replaced(full: &Full) -> Option<&str> {
    full.plain("/from").filter(|_| full.entry.kind == Kind::Adjudicator).and_then(Value::as_str)
}

/// A page of a feed: its entries as JSON, and the cursor to go on from.
#[derive(Clone)]
struct Page {
    entries: Arc<str>,
    empty: bool,
    next: Option<u64>,
}

impl Page {
    fn of(entries: &[Value], next: Option<u64>) -> anyhow::Result<Self> {
        Ok(Self { entries: serde_json::to_string(entries)?.into(), empty: entries.is_empty(), next })
    }
}

/// Public pages made lately, the latest first: everybody's are the same. What
/// is in the log does not change, so a page that was full stays right, and the
/// last one until there is more. Only a retirement takes entries away.
#[derive(Default)]
struct Made {
    /// How many retirements, or their taking back, there were.
    retirements: u64,
    /// After where, and for one that was not full, how far it had read.
    pages: VecDeque<(Option<u64>, Option<u64>, Page)>,
}

impl Deals {
    #[must_use]
    pub fn new(sequencer: Sequencer, store: Store, verify: Verify) -> Self {
        Self { sequencer, store: Mutex::new(store), verify, locks: Mutex::default(), waiting: Mutex::default(), gated: false, changed: tokio::sync::Notify::new(), set_aside: Mutex::default(), unwritten: AtomicUsize::new(0), retire_token: String::new(), limits: Limits::default(), disk: None, turns: Turns::new(ANSWERS), open_turns: Turns::new(OPEN_ANSWERS_ALL), made: Mutex::default(), waits: Waits::new(Limits::default().waits, usize::MAX), open_waits: Waits::new(Limits::default().open_waits, Limits::default().open_waits_all) }
    }

    /// Other limits than the usual, for a store that is on the disk of `at`.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits, at: &std::path::Path) -> Self {
        self.waits = Waits::new(limits.waits, usize::MAX);
        self.open_waits = Waits::new(limits.open_waits, limits.open_waits_all);
        self.limits = limits;
        self.disk = Some(at.to_owned());
        self
    }

    /// Whether at least `bytes` are free on the store's disk.
    fn has_room(&self, bytes: u64) -> bool {
        self.disk.as_deref().and_then(serving::free_bytes).is_none_or(|free| free >= bytes)
    }

    /// Whether this person may make one more offer, to `to`.
    fn may_offer(&self, store: &Store, person: &str, to: &str) -> Result<(), Refusal> {
        let (l, now) = (&self.limits, now_ms());
        let had = store.opened_by(person, to, now.saturating_sub(DAY_MS), now).map_err(|e| refusal("unavailable", e.to_string()))?;
        if had.to >= l.offers_to_one {
            return Err(refusal("too_many_offers", format!("{person} has {} offers standing with {to}, which is the most; withdraw one, or let one run out", had.to)));
        }
        if had.stand >= l.offers_standing {
            return Err(refusal("too_many_offers", format!("{person} has {} offers standing, which is the most; withdraw one, or let one run out", had.stand)));
        }
        if had.since >= l.offers_per_day {
            return Err(refusal("too_many_offers", format!("{person} made {} offers within a day, which is the most", had.since)));
        }
        Ok(())
    }

    /// Whether this person may put `bytes` more in the deal, and why not.
    fn may_put(&self, id: &str, hash: &str, person: &str, bytes: u64) -> Result<(), (StatusCode, &'static str, String)> {
        let down = |e: rusqlite::Error| (StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string());
        let store = self.store();
        if store.has_put(id, hash, person).map_err(down)? {
            return Ok(());
        }
        let l = &self.limits;
        let offer = store.deal(id).map_err(down)?.is_some_and(|(_, s)| s.is_none_or(|s| s.phase == Phase::Proposed));
        let (pieces, most) = if offer { (OFFER_PIECES.min(l.deal_pieces), OFFER_BYTES.min(l.deal_bytes)) } else { (l.deal_pieces, l.deal_bytes) };
        let here = store.weight(person, Some(id)).map_err(down)?;
        if here.pieces >= pieces || here.bytes + bytes > most {
            let when = if offer { " until it is accepted" } else { "" };
            return Err((StatusCode::CONFLICT, "too_much", format!("{person} may keep {pieces} pieces and {most} bytes in this deal{when}, and has {} and {}", here.pieces, here.bytes)));
        }
        if store.weight(person, None).map_err(down)?.bytes + bytes > l.person_bytes {
            return Err((StatusCode::CONFLICT, "too_much", format!("{person} may keep {} bytes in all deals together; delete what is in deals that are over", l.person_bytes)));
        }
        drop(store);
        if !self.has_room(if offer { l.free_bytes } else { l.free_bytes / 2 }) {
            tracing::error!("the disk is nearly full: content is refused");
            return Err((StatusCode::INSUFFICIENT_STORAGE, "full", "the record has no room for content just now".into()));
        }
        Ok(())
    }

    /// Lets whoever has `token` retire an identity.
    #[must_use]
    pub fn with_retiring(mut self, token: String) -> Self {
        self.retire_token = token;
        self
    }

    /// Says that a gate hands in the disputes it stamped, and up to when it
    /// has ([`Sequencer::stamps_until`]).
    #[must_use]
    pub fn with_gate(mut self) -> Self {
        self.gated = true;
        self
    }

    fn store(&self) -> std::sync::MutexGuard<'_, Store> {
        // Also after a panic: what it writes it writes in transactions.
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_aside(&self) -> std::sync::MutexGuard<'_, HashSet<(String, u64)>> {
        self.set_aside.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the store is behind the log: an answer of the log's could not be
    /// written, and feeds wait for it.
    #[must_use]
    pub fn is_behind(&self) -> bool {
        self.unwritten.load(Ordering::Relaxed) > 0
    }

    /// Writes what the log answered to the store, and does not give up: until
    /// it is written every feed waits below that entry, and its deal takes
    /// nothing. A full disk has room again some time.
    async fn write_surely(&self, deal: &str, n: u64, write: impl Fn(&mut Store) -> crate::store::Result<()>) {
        let mut behind = false;
        loop {
            // The lock is let go before the wait.
            let done = write(&mut self.store());
            match done {
                Ok(()) => break,
                Err(e) => tracing::error!(deal, n, "writing the log's answer to the store, to be tried again: {e}"),
            }
            if !behind {
                behind = true;
                self.unwritten.fetch_add(1, Ordering::Relaxed);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        if behind {
            self.unwritten.fetch_sub(1, Ordering::Relaxed);
            tracing::info!(deal, n, "the store has the log's answer now");
        }
    }

    /// Notes in the deal's state the lines a gate stamped for it that have
    /// reached the log: places held for a dispute. Says whether any was new.
    fn holds(&self, key: &[u8; 32], digest: &[u8; 32], state: &mut Deal) -> bool {
        let (mut new, mut n) = (false, 0);
        // An agent uses the tag after as many stamps as it knows of. Several
        // lines may carry one tag: the parties do not wait for each other.
        while n <= state.holds.len() {
            let tag = stamp_tag(key, digest, n as u64);
            for (index, line) in self.sequencer.read(|l| l.stamped(&tag)).unwrap_or_default() {
                if !state.holds.iter().any(|h| h.time_ms == line.time_ms && h.hash == line.hash) {
                    let placed = self.sequencer.read(|l| l.placed_ms(index)).ok().flatten().unwrap_or(line.time_ms);
                    state.hold_placed(line.time_ms, line.hash, placed);
                    new = true;
                }
            }
            n += 1;
        }
        new
    }

    /// Whether `by` may write to the deal at all. To anyone who may not read
    /// it either, it looks the same as a deal that does not exist.
    fn has_part(&self, id: &str, state: &Deal, by: &str, who: &Who) -> Result<(), Refusal> {
        let down = |e: rusqlite::Error| refusal("unavailable", e.to_string());
        // In a deal an agent acts for one person, by its first entry there:
        // that is who is charged. Whoever it says it acts for now is not
        // asked, and the person may have cut it off.
        let stands = self.store().acts_for(id, by).map_err(down)?.is_none_or(|person| person == who.person);
        if state.has_part(by) && stands {
            return Ok(());
        }
        match self.store().is_member(id, asks(who)) {
            Ok(true) if !stands => Err(refusal("wrong_person", format!("{by} acts for somebody else in this deal"))),
            Ok(true) => Err(refusal("wrong_writer", format!("{by} has no part in this deal now"))),
            Ok(false) => Err(refusal("no_deal", "there is no such deal")),
            Err(e) => Err(refusal("unavailable", e.to_string())),
        }
    }

    fn queue(self: &Arc<Self>, id: &str, by: &str) -> Result<Queued, Refusal> {
        let who = (id.to_owned(), by.to_owned());
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        let n = waiting.entry(who.clone()).or_default();
        if *n >= WAITING_MAX {
            return Err(refusal("too_many", "earlier entries of yours still wait for this deal; send this one again when they are answered"));
        }
        *n += 1;
        Ok(Queued { deals: self.clone(), who })
    }

    /// The deal's lock. Those nobody holds or waits for are let go now and
    /// then, or there would be one for every deal ever written to.
    fn lock_of(&self, id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.locks.lock().unwrap_or_else(PoisonError::into_inner);
        if locks.len() >= LOCKS_KEPT {
            locks.retain(|_, l| Arc::strong_count(l) > 1);
        }
        locks.entry(id.to_owned()).or_default().clone()
    }

    /// Takes a signed entry into its deal, or says why not. Once the entry is
    /// on its way to the log this goes on to the end, also if the caller goes
    /// away.
    ///
    /// # Errors
    ///
    /// A refusal names the rule; `unavailable` means the log or the store
    /// failed and the entry may be sent again.
    pub async fn submit(self: &Arc<Self>, signed: &Signed, private: Option<Value>, key: Option<[u8; 32]>) -> Result<Taken, Refusal> {
        // Before anything is looked up.
        if signed.presentation.len() > PRESENTATION_MAX || signed.signature.len() > BODY_MAX {
            return Err(refusal("bad_entry", format!("a presentation is at most {PRESENTATION_MAX} bytes")));
        }
        let down = |e: &dyn std::fmt::Display| refusal("unavailable", e.to_string());
        let (entry, who) = self.verify.signed(signed).await?;
        if private.as_ref().is_some_and(|p| !reads_back(p)) {
            return Err(refusal("bad_entry", "the private half is nested too deep, or has a number that is not the same when read back"));
        }
        if canonical(&entry.body).len() > BODY_MAX || private.as_ref().is_some_and(|p| canonical(p).len() > PRIVATE_MAX) {
            return Err(refusal("bad_entry", format!("an entry says at most {BODY_MAX} bytes, and its private half {PRIVATE_MAX}; longer texts are content, and the entry names their hash")));
        }
        let full = Full::open(signed, private)?;
        let named = |path: &str| full.plain(path).and_then(Value::as_str).unwrap_or_default().to_owned();
        let (one, other) = if entry.kind == Kind::Proposal { (named("/parties/proposer"), named("/parties/acceptor")) } else { Default::default() };
        if self.store().is_retired(&[&who.actor, &who.person, &one, &other]).map_err(|e| down(&e))? {
            return Err(refusal("retired", "an identity in this entry was retired"));
        }
        let (id, digest) = match (&entry.kind, &entry.deal) {
            (Kind::Proposal, None) => (deal_id(&entry.digest()), entry.digest()),
            (Kind::Proposal, Some(_)) => return Err(refusal("bad_entry", "a proposal has no deal member")),
            (_, Some(id)) => (id.clone(), deal_digest(id).ok_or_else(|| refusal("bad_entry", "deal is not a deal's id"))?),
            (_, None) => return Err(refusal("bad_entry", "the entry names no deal")),
        };

        // Before it waits for its turn: whoever has no part in the deal, or
        // has too much waiting already, takes nobody's time.
        if entry.kind == Kind::Proposal {
            Deal::open(&full, now_ms())?;
        } else {
            let found = self.store().deal(&id).map_err(|e| down(&e))?;
            match found {
                Some((_, Some(state))) => self.has_part(&id, &state, &entry.by, &who)?,
                Some((_, None)) => {}
                None => return Err(refusal("no_deal", "there is no such deal")),
            }
        }
        let queued = self.queue(&id, &entry.by)?;
        let one_writer = self.lock_of(&id).lock_owned().await;
        // Read before the stamped lines are looked for: what the gate hands in
        // after this may be missed below.
        let stamps_until = self.sequencer.settled_until();

        if entry.kind == Kind::Proposal && self.store().is_gone(&id).map_err(|e| down(&e))? {
            return Err(refusal("wrong_state", "this deal is over, and its data was deleted"));
        }
        let known = self.store().deal(&id).map_err(|e| down(&e))?;
        let (key, mut state) = match (entry.kind, known, key) {
            (Kind::Proposal, None, Some(key)) => (key, None),
            (Kind::Proposal, None, None) => return Err(refusal("no_key", "a proposal comes with its deal's key")),
            (Kind::Proposal, Some(_), _) => return Err(refusal("wrong_state", "the deal already has its proposal")),
            (_, Some((key, Some(state))), _) => (key, Some(state)),
            (_, _, _) => return Err(refusal("no_deal", "there is no such deal")),
        };
        if let Some(state) = &state {
            self.has_part(&id, state, &entry.by, &who)?;
            // Nobody rules on a deal of the person they act for.
            if matches!(entry.kind, Kind::Opened | Kind::Ruling) {
                for party in [&state.terms.payer, &state.terms.payee] {
                    if *party == who.person || self.store().acts_for(&id, party).map_err(|e| down(&e))?.is_some_and(|p| p == who.person) {
                        return Err(refusal("not_independent", "an adjudicator acts for neither party's person"));
                    }
                }
            }
            if self.store().repeats(&id, signed).map_err(|e| down(&e))? {
                return Err(refusal("repeated", "the deal already holds this signed entry"));
            }
            if matches!(entry.kind, Kind::Handoff | Kind::Receipt | Kind::Response | Kind::ReplaceAdjudicator) && self.store().count_by(&id, &entry.by, entry.kind).map_err(|e| down(&e))? >= OF_A_KIND {
                return Err(refusal("no_more", format!("a party writes at most {OF_A_KIND} entries of this kind in a deal")));
            }
        }
        if let Some(state) = &mut state {
            state.pauses = self.pauses();
            if self.holds(&key, &digest, state) {
                self.store().save_state(&id, state).map_err(|e| down(&e))?;
            }
        }
        // A dispute a stamped line holds a place for counts from the stamp.
        let stamp = (entry.kind == Kind::Dispute).then(|| stamp_commitment(&key, &entry.bytes()));
        let n = state.as_ref().map_or(0, |s| s.entries);
        // What does not fit now is not written down first and then given to
        // the log to refuse: that would hold the deal's turn for as long as
        // the log gathers lines.
        let deadline = self.waits_for_gate(state.as_ref(), entry.kind);
        if let Err(no) = fits(state.as_ref(), &full, stamp.as_ref(), deadline, stamps_until, now_ms()) {
            if no.rule == "held" {
                self.sequencer.beat_soon();
            }
            return Err(no);
        }

        let (deals, signed) = (self.clone(), signed.clone());
        let entry = Admitted { id, digest, key, n, signed, full, person: who.person, state, stamp, stamps_until };
        let placing = tokio::spawn(async move {
            let _turn = (one_writer, queued);
            deals.place(entry).await
        });
        match tokio::time::timeout(ANSWER_WITHIN, placing).await {
            Ok(done) => done.unwrap_or_else(|e| Err(down(&e))),
            Err(_) => Err(refusal("unavailable", "the record is still writing this entry down; read the deal before sending it again")),
        }
    }

    /// The deadline that must have passed in silence before an entry of this
    /// kind counts, if a gate stamps disputes for this log. A pause may still
    /// move it, until a state is countersigned after it.
    fn waits_for_gate(&self, state: Option<&Deal>, kind: Kind) -> Option<u64> {
        let state = state.filter(|_| self.gated)?;
        match kind {
            Kind::Silence | Kind::Ended => state.deadline_ms(),
            Kind::Unpaid => state.unpaid_at_ms(),
            _ => None,
        }
    }

    /// The log's pauses, as published states show them.
    fn pauses(&self) -> Vec<Pause> {
        self.sequencer.pauses().map_err(|e| tracing::error!("reading the pauses: {e}")).unwrap_or_default().into_iter().map(|(_, p)| p).collect()
    }

    /// Hands an entry to the log and writes down what the log answers.
    async fn place(&self, a: Admitted) -> Result<Taken, Refusal> {
        let Admitted { id, digest, key, n, signed, full, person, state, stamp, stamps_until } = a;
        let (entry, bytes) = (&full.entry, signed.bytes());
        let half = full.private.as_ref().map(canonical);
        let new = New { signed: &bytes, person: &person, private: half.as_deref(), public: entry.kind.is_public(), mark: mark(&signed.presentation) };
        {
            // Counted and kept in one go: of many at once none slips past.
            let mut store = self.store();
            if state.is_none() {
                self.may_offer(&store, &person, full.plain("/parties/acceptor").and_then(Value::as_str).unwrap_or_default())?;
                if !self.has_room(self.limits.free_bytes) {
                    tracing::error!("the disk is nearly full: new offers are refused");
                    return Err(refusal("full", "the record has no room for new deals just now; deals under way go on"));
                }
            }
            store.keep(&id, n, &new, state.is_none().then_some(&key)).map_err(|e| refusal("unavailable", e.to_string()))?;
        }
        let check = {
            let (full, state, deadline) = (full.clone(), state.clone(), self.waits_for_gate(state.as_ref(), entry.kind));
            Box::new(move |t: u64| fits(state.as_ref(), &full, stamp.as_ref(), deadline, stamps_until, t))
        };
        let (kind, hash) = if entry.kind.is_public() { (record_core::Kind::Public, line_hash(&signed)) } else { (record_core::Kind::Entry, commitment(&key, &bytes)) };
        let submission = Submission { kind, time_ms: None, tag: entry_tag(&key, &digest, n), hash, check: Some(check) };
        let placed = match self.sequencer.submit(submission).await {
            Ok(p) => p,
            Err(rejected) => {
                self.write_surely(&id, n, |store| store.forget(&id, n)).await;
                return Err(match rejected {
                    Rejected::Refused(r) => r,
                    Rejected::Failed(e) => refusal("unavailable", e),
                });
            }
        };

        // The line has its place, at the time the check passed for.
        let time_ms = placed.line.time_ms;
        let state = match state {
            Some(mut s) => s.take(&full, stamp.as_ref(), time_ms).map(|()| s),
            None => Deal::open(&full, time_ms),
        }
        .map_err(|e| {
            tracing::error!(deal = id, n, index = placed.index, "placed, but does not fit its deal; set aside: {e}");
            self.set_aside().insert((id.clone(), n));
            refusal("unavailable", format!("a placed entry no longer fits: {e}"))
        })?;
        let members = members(&state, entry, &person);
        let replaced = replaced(&full);
        self.write_surely(&id, n, |store| {
            store.placed(&id, n, placed.index, time_ms, &state, &members, (&entry.by, &person))?;
            replaced.map_or(Ok(()), |old| store.replaced(&id, old, n, &state))
        })
        .await;
        self.changed.notify_waiters();
        Ok(Taken { deal: id, n, index: placed.index, time_ms, line: placed.line.to_bytes().to_vec(), receipt: placed.receipt, state })
    }

    /// At start-up: entries handed to the log before a stop. One whose line
    /// is in the log is taken into its deal; the others are forgotten. One
    /// that is in the log and does not fit its deal is set aside and
    /// reported: it holds up its own deal, not the record.
    ///
    /// # Errors
    ///
    /// If the store or the log cannot be read or written.
    pub fn repair(&self) -> anyhow::Result<()> {
        let pending = self.store().pending()?;
        for p in pending {
            let found = (|| {
                let signed: Signed = serde_json::from_slice(&p.signed).ok()?;
                let full = Full::open(&signed, p.private.as_deref().and_then(|h| serde_json::from_str(h).ok())).ok()?;
                let tag = entry_tag(&p.key, &deal_digest(&p.deal)?, p.n);
                let (index, line) = self.sequencer.read(|l| l.find_entry(&tag)).ok()??;
                Some((full, index, line))
            })();
            let Some((full, index, line)) = found else {
                tracing::warn!(deal = p.deal, n = p.n, "an entry never reached the log; forgotten");
                self.store().forget(&p.deal, p.n)?;
                continue;
            };
            let state = match self.store().deal(&p.deal)? {
                Some((key, Some(mut s))) => {
                    let digest = deal_digest(&p.deal).expect("checked above");
                    s.pauses = self.pauses();
                    self.holds(&key, &digest, &mut s);
                    let hash = stamp_commitment(&key, &full.entry.bytes());
                    s.take(&full, Some(&hash), line.time_ms).map(|()| s)
                }
                _ => Deal::open(&full, line.time_ms),
            };
            let state = match state {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!(deal = p.deal, n = p.n, index, "in the log, but does not fit its deal; set aside: {e}");
                    self.set_aside().insert((p.deal, p.n));
                    continue;
                }
            };
            self.store().placed(&p.deal, p.n, index, line.time_ms, &state, &members(&state, &full.entry, &p.person), (&full.entry.by, &p.person))?;
            if let Some(old) = replaced(&full) {
                self.store().replaced(&p.deal, old, p.n, &state)?;
            }
            tracing::info!(deal = p.deal, n = p.n, index, "an entry placed before a stop is now in its deal");
        }
        Ok(())
    }

    /// The caller, from `Authorization: BrowserID <presentation>`.
    async fn caller(&self, headers: &HeaderMap, scope: &str) -> Result<Who, Response> {
        let Some(presentation) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("BrowserID ")) else {
            return Err(refuse(StatusCode::UNAUTHORIZED, "unauthorized", "send Authorization: BrowserID <presentation>"));
        };
        let who = self.verify.presentation(presentation.trim()).await.map_err(|e| match e {
            NotTaken::Later(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", format!("who is asking cannot be looked up now; try again: {e}")),
            NotTaken::False(e) => refuse(StatusCode::UNAUTHORIZED, "bad_presentation", e),
        })?;
        // A presentation that came in with an entry is in the hands of
        // whoever read that entry.
        match self.store().is_spent(&mark(presentation.trim())) {
            Ok(false) => {}
            Ok(true) => return Err(refuse(StatusCode::UNAUTHORIZED, "spent_presentation", "this presentation signed an entry, so others hold it; make a fresh one to read with")),
            Err(e) => return Err(refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string())),
        }
        if !who.may(scope) && !who.may(WRITE) {
            return Err(refuse(StatusCode::FORBIDDEN, "no_scope", format!("the grant does not carry {scope}")));
        }
        Ok(who)
    }

    /// The caller, if they may read `deal`. A deal the caller may not read
    /// looks the same as one that does not exist.
    async fn reader(&self, headers: &HeaderMap, deal: &str) -> Result<Who, Response> {
        let who = self.caller(headers, READ).await?;
        match self.store().is_member(deal, asks(&who)) {
            Ok(true) => Ok(who),
            Ok(false) => Err(refuse(StatusCode::NOT_FOUND, "no_deal", "there is no such deal")),
            Err(e) => Err(refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string())),
        }
    }

    /// The deal as `who` may read it.
    fn view(&self, id: &str, after: Option<u64>, who: &Who) -> Result<Option<Value>, rusqlite::Error> {
        let Some((key, Some(mut state))) = self.store().deal(id)? else { return Ok(None) };
        // For this answer only. A read has no turn, and an entry may be taken
        // meanwhile: to write the state here would undo it.
        state.pauses = self.pauses();
        if let Some(digest) = deal_digest(id) {
            self.holds(&key, &digest, &mut state);
        }
        let mut entries = self.store().entries(id, after)?;
        if let Some((last, then)) = self.store().departed(id, asks(who))? {
            entries.retain(|e| e.n <= last);
            state = Deal { pauses: state.pauses, ..then };
        }
        let entries: Vec<Value> = entries.iter().map(|e| self.item(e)).collect();
        let now = now_ms();
        let kept_until = state.kept_until_ms(self.store().last_ms(id)?);
        Ok(Some(json!({ "id": id, "key": BASE64_URL_SAFE_NO_PAD.encode(key), "time_ms": now, "kept_until_ms": kept_until, "status": state.status(now), "deal": state, "entries": entries })))
    }

    /// The deal's state now, with the log's pauses and stamped lines.
    fn stands(&self, id: &str) -> Result<Option<Deal>, rusqlite::Error> {
        let Some((key, Some(mut state))) = self.store().deal(id)? else { return Ok(None) };
        state.pauses = self.pauses();
        if let Some(digest) = deal_digest(id) {
            self.holds(&key, &digest, &mut state);
        }
        Ok(Some(state))
    }

    /// An entry as a deal's members read it.
    fn item(&self, e: &crate::store::Stored) -> Value {
        let receipt = e.index.and_then(|i| self.sequencer.read(|l| l.receipt(i)).ok());
        json!({ "n": e.n, "index": e.index, "time_ms": e.time_ms, "person": e.person, "signed": serde_json::from_slice::<Value>(&e.signed).unwrap_or(Value::Null), "private": e.private.as_deref().and_then(|h| serde_json::from_str::<Value>(h).ok()), "receipt": receipt })
    }

    /// A page of the entries `who` may read after `after`, and the cursor to
    /// go on from.
    fn page_for(&self, who: &Who, after: Option<u64>) -> anyhow::Result<Page> {
        let store = self.store();
        let below = self.settled(&store)?;
        let (found, more) = store.entries_for(asks(who), after, below, PAGE, PAGE_BYTES)?;
        drop(store);
        let next = if more { found.last().and_then(|(_, _, e)| e.index) } else { below.checked_sub(1).max(after) };
        let entries: Vec<Value> = found
            .iter()
            .map(|(deal, key, e)| {
                let mut item = self.item(e);
                item["deal"] = json!(deal);
                item["key"] = json!(BASE64_URL_SAFE_NO_PAD.encode(key));
                item
            })
            .collect();
        Page::of(&entries, next)
    }

    /// The place below which feeds may read: every entry before it is in the
    /// store, with a receipt. An entry is in the log a moment before the
    /// store hears of its place, and a reader whose cursor had passed it
    /// would never see it. Call with the store locked.
    fn settled(&self, store: &Store) -> anyhow::Result<u64> {
        let mut below = self.sequencer.read(|l| l.published())?.map_or(0, |s| s.size);
        for p in store.pending()? {
            if self.set_aside().contains(&(p.deal.clone(), p.n)) {
                continue;
            }
            let Some(digest) = deal_digest(&p.deal) else { continue };
            if let Some((index, _)) = self.sequencer.read(|l| l.find_entry(&entry_tag(&p.key, &digest, p.n)))? {
                below = below.min(index);
            }
        }
        Ok(below)
    }

    /// A page of public entries after `after`, and the cursor to go on from.
    fn public_page(&self, after: Option<u64>) -> anyhow::Result<Page> {
        let store = self.store();
        let below = self.settled(&store)?;
        // With the store locked nobody is retired meanwhile.
        let retirements = {
            let made = self.made();
            if let Some((.., page)) = made.pages.iter().find(|(from, read, _)| *from == after && read.is_none_or(|to| to == below)) {
                return Ok(page.clone());
            }
            made.retirements
        };
        let (found, more) = store.public(after, below, PAGE, PAGE_BYTES)?;
        drop(store);
        let next = if more { found.last().map(|e| e.index) } else { below.checked_sub(1).max(after) };
        let entries = found.into_iter().map(|e| self.public_item(&e)).collect::<anyhow::Result<Vec<_>>>()?;
        let page = Page::of(&entries, next)?;
        let mut made = self.made();
        if made.retirements == retirements {
            made.pages.retain(|(from, ..)| *from != after);
            made.pages.push_front((after, (!more).then_some(below), page.clone()));
            made.pages.truncate(PAGES_KEPT);
        }
        Ok(page)
    }

    fn made(&self) -> std::sync::MutexGuard<'_, Made> {
        self.made.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Drops the pages made before somebody was retired, or was taken back.
    /// Call with the store locked, before it changes.
    fn unmake(&self) {
        let mut made = self.made();
        made.retirements += 1;
        made.pages.clear();
    }

    fn public_item(&self, e: &crate::store::PublicEntry) -> anyhow::Result<Value> {
        let receipt = self.sequencer.read(|l| l.receipt(e.index))?;
        Ok(json!({ "index": e.index, "time_ms": e.time_ms, "signed": serde_json::from_slice::<Value>(&e.signed)?, "receipt": receipt }))
    }

    /// Retires an identity: the public entries of every deal it was a party
    /// to, itself or through an agent acting for it, are served no more, and
    /// the log takes nothing further from it. Says how many deals.
    ///
    /// # Errors
    ///
    /// If the store fails.
    pub fn retire(&self, identity: &str) -> anyhow::Result<usize> {
        let mut store = self.store();
        let deals = Self::party_to(&store, identity)?;
        self.unmake();
        store.retire(identity, &deals)?;
        Ok(deals.len())
    }

    /// Takes a retirement back. A deal with another party that is retired
    /// stays withdrawn.
    ///
    /// # Errors
    ///
    /// If the store fails.
    pub fn unretire(&self, identity: &str) -> anyhow::Result<usize> {
        let mut store = self.store();
        let deals = Self::party_to(&store, identity)?;
        self.unmake();
        for other in store.unretire(identity, &deals)? {
            let theirs = Self::party_to(&store, &other)?;
            store.retire(&other, &theirs)?;
        }
        Ok(deals.len())
    }

    /// Deletes the private data of every deal that is over for long enough
    /// (`Deal::kept_until_ms`) by `now`, and says of which: of `most` of them,
    /// the one that waited longest first; the rest is for the next time. One
    /// that fails does not keep the others. With `only_say` it deletes
    /// nothing, and says of all that are due.
    ///
    /// # Errors
    ///
    /// If the store fails.
    pub async fn let_go(&self, now: u64, most: usize, only_say: bool) -> anyhow::Result<Vec<String>> {
        let due = self.store().due(now)?;
        if only_say {
            return Ok(due);
        }
        let mut gone = Vec::new();
        for id in due {
            if gone.len() == most {
                break;
            }
            match self.let_go_of(&id, now).await {
                Ok(true) => gone.push(id),
                Ok(false) => {}
                Err(e) => tracing::error!("letting go of {id}: {e}"),
            }
        }
        if !gone.is_empty() {
            self.store().cut();
        }
        Ok(gone)
    }

    async fn let_go_of(&self, id: &str, now: u64) -> anyhow::Result<bool> {
        let _one_writer = self.lock_of(id).lock_owned().await;
        // As it stands now, with the pauses and the stamped lines.
        let Some(state) = self.stands(id)? else { return Ok(false) };
        let mut store = self.store();
        Ok(state.kept_until_ms(store.last_ms(id)?) <= now && store.let_go(id, now)?)
    }

    /// How many deals are still here a day after their time: that many more
    /// fell due than go at a time, or they cannot be deleted.
    ///
    /// # Errors
    ///
    /// If the store fails.
    pub fn overdue(&self, now: u64) -> anyhow::Result<usize> {
        Ok(self.store().due(now.saturating_sub(24 * 3600 * 1000))?.len())
    }

    /// Lets go of what is due, for as long as the record runs.
    pub async fn keep_letting_go(self: Arc<Self>, every: Duration, most: usize, only_say: bool) {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            match self.let_go(now_ms(), most, only_say).await {
                Ok(deals) if deals.is_empty() => {}
                Ok(deals) if only_say => tracing::info!(count = deals.len(), "the private data of these deals would be deleted: {}", deals.join(" ")),
                Ok(deals) => tracing::info!(count = deals.len(), "the private data of deals that are over was deleted"),
                Err(e) => tracing::error!("letting go of deals that are over: {e}"),
            }
            if !only_say {
                match self.overdue(now_ms()) {
                    Ok(0) => {}
                    Ok(late) => tracing::error!(late, "the private data of deals should have been deleted a day ago or more, and is still here"),
                    Err(e) => tracing::error!("looking for deals that should be gone: {e}"),
                }
            }
        }
    }

    /// The deals an identity was a party to, itself or through an agent.
    fn party_to(store: &Store, identity: &str) -> anyhow::Result<Vec<String>> {
        let mut deals = Vec::new();
        for l in store.deals_of(Caller { actor: identity, person: identity }, Most { under_way: u64::MAX >> 1, others: u64::MAX >> 1 }, now_ms())?.0 {
            let t = &l.state.terms;
            let mut party = [&t.proposer, &t.acceptor].contains(&&identity.to_owned());
            if !party {
                for e in store.entries(&l.deal, None)?.into_iter().filter(|e| e.person == identity) {
                    let by = serde_json::from_slice::<Signed>(&e.signed)?.entry().map(|e| e.by).unwrap_or_default();
                    party |= by == t.proposer || by == t.acceptor;
                }
            }
            if party {
                deals.push(l.deal);
            }
        }
        // Of a deal that is gone the public entries still name the parties.
        for (deal, actor, signed) in store.gone_with(identity)? {
            let approval = serde_json::from_slice::<Signed>(&signed)?.entry()?;
            let party = approval.carries.iter().filter_map(|s| s.entry().ok()).any(|e| matches!(e.kind, Kind::Proposal | Kind::Acceptance) && e.by == actor);
            if party && !deals.contains(&deal) {
                deals.push(deal);
            }
        }
        Ok(deals)
    }

    /// Whether `hash` is a note's, and `who` is neither a party, nor the
    /// adjudicator, nor somebody one of them acts for: notes are between
    /// those, and the paymaster is let in for the money only.
    fn note_hidden(&self, deal: &str, hash: &str, who: &Who) -> anyhow::Result<bool> {
        let store = self.store();
        let Some((_, Some(state))) = store.deal(deal)? else { return Ok(false) };
        let t = &state.terms;
        if who.actor != t.paymaster || who.actor == state.adjudicator {
            for named in [&t.payer, &t.payee, &state.adjudicator] {
                let person = store.acts_for(deal, named)?;
                if [&who.actor, &who.person].iter().any(|w| *w == named || person.as_ref() == Some(*w)) {
                    return Ok(false);
                }
            }
        }
        for e in store.entries(deal, None)? {
            let entry = serde_json::from_slice::<Signed>(&e.signed)?.entry();
            if entry.is_ok_and(|e| matches!(e.kind, Kind::Changes | Kind::Dispute | Kind::Response) && e.body.get("note").and_then(Value::as_str) == Some(hash)) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Whether a reader of a private half comes to what was written: JSON that is
/// printed, read and printed again is the same, and not too deep to be read
/// within an answer.
fn reads_back(v: &Value) -> bool {
    fn within(v: &Value, left: u32) -> bool {
        match v {
            Value::Object(m) => left > 0 && m.values().all(|v| within(v, left - 1)),
            Value::Array(a) => left > 0 && a.iter().all(|v| within(v, left - 1)),
            _ => true,
        }
    }
    if !within(v, 32) {
        return false;
    }
    let text = canonical(v);
    serde_json::from_str::<Value>(&text).is_ok_and(|again| canonical(&again) == text)
}

/// Whether an entry fits its deal at `t`; without a state, whether it opens
/// one. `deadline` must have passed with nothing stamped before it, and the
/// gate has handed in what it stamped up to `stamps_until`.
fn fits(state: Option<&Deal>, full: &Full, stamp: Option<&[u8; 32]>, deadline: Option<u64>, stamps_until: u64, t: u64) -> Result<(), Refusal> {
    match state {
        Some(state) => state.clone().take(full, stamp, t)?,
        None => Deal::open(full, t).map(|_| ())?,
    }
    if deadline.is_some_and(|d| stamps_until <= d) {
        return Err(refusal("held", "it is not yet settled what came before the deadline: the gate hands in what it stamped, and a state is countersigned after it; ask again shortly"));
    }
    Ok(())
}

fn refuse(status: StatusCode, error: &str, detail: impl Into<String>) -> Response {
    (status, Json(json!({ "error": error, "detail": detail.into() }))).into_response()
}

fn refused(r: &Refusal) -> Response {
    let status = match r.rule {
        "bad_entry" | "bad_proposal" | "bad_schedule" | "bad_contribution" | "bad_price" | "bad_private" | "bad_carries" | "wrong_band" | "no_key" => StatusCode::BAD_REQUEST,
        "bad_presentation" | "bad_signature" | "wrong_signer" => StatusCode::UNAUTHORIZED,
        "no_scope" | "retired" => StatusCode::FORBIDDEN,
        "no_deal" => StatusCode::NOT_FOUND,
        "too_many" => StatusCode::TOO_MANY_REQUESTS,
        "full" => StatusCode::INSUFFICIENT_STORAGE,
        "unavailable" => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::CONFLICT,
    };
    refuse(status, r.rule, r.detail.clone())
}

/// The log's pauses with their receipts, those after place `after` if given.
async fn pauses(State(d): State<Arc<Deals>>, Query(q): Query<ReadQuery>) -> Response {
    let found = d.sequencer.pauses().and_then(|all| {
        let new = all.into_iter().filter(|(i, _)| q.after.is_none_or(|a| *i > a));
        new.map(|(i, p)| Ok(json!({ "index": i, "start_ms": p.start_ms, "end_ms": p.end_ms, "receipt": d.sequencer.read(|l| l.receipt(i))? }))).collect::<Result<Vec<_>, crate::log::LogError>>()
    });
    match found {
        Ok(found) => Json(json!({ "pauses": found })).into_response(),
        Err(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    }
}

pub fn router(deals: Arc<Deals>) -> Router {
    Router::new()
        .route("/v1/time", get(|| async { Json(json!({ "time_ms": now_ms() })) }))
        .route("/v1/entries", post(write).get(entries))
        .route("/v1/public", get(public))
        .route("/v1/pauses", get(pauses))
        .route("/v1/gone", post(gone))
        .route("/v1/public/{place}", get(public_at))
        .route("/v1/retired", post(retire))
        .route("/v1/deals", get(list))
        .route("/v1/deals/{id}", get(read))
        .route("/v1/deals/{id}/content/{hash}", get(content).put(put_content).delete(delete_content))
        .with_state(deals)
}

#[derive(Deserialize)]
struct Write {
    #[serde(flatten)]
    signed: Signed,
    /// The entry's private half, for the kinds that have one.
    private: Option<Value>,
    /// With a proposal: the deal's key, 32 bytes, base64url.
    key: Option<String>,
}

async fn write(State(deals): State<Arc<Deals>>, Json(b): Json<Write>) -> Response {
    let key = match b.key.as_deref().map(|k| BASE64_URL_SAFE_NO_PAD.decode(k).ok().and_then(|k| <[u8; 32]>::try_from(k).ok())) {
        Some(None) => return refuse(StatusCode::BAD_REQUEST, "bad_request", "key is 32 bytes, base64url"),
        Some(k) => k,
        None => None,
    };
    match deals.submit(&b.signed, b.private, key).await {
        Ok(t) => {
            let status = t.state.status(now_ms());
            Json(json!({ "deal": t.deal, "n": t.n, "index": t.index, "time_ms": t.time_ms, "line": BASE64_STANDARD.encode(&t.line), "receipt": t.receipt, "status": status })).into_response()
        }
        Err(r) => refused(&r),
    }
}

/// The most deals one list holds.
const LISTED: Most = Most { under_way: 1000, others: 200 };

async fn list(State(deals): State<Arc<Deals>>, headers: HeaderMap) -> Response {
    let who = match deals.caller(&headers, READ).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    let (now, pauses) = (now_ms(), deals.pauses());
    let turn = deals.turns.turn(who.person.clone()).await;
    let found = deals.store().deals_of(asks(&who), LISTED, now);
    let answer = match found {
        Ok((mut found, more)) => {
            for l in &mut found {
                l.state.pauses.clone_from(&pauses);
            }
            Json(json!({ "deals": found.iter().map(|l| json!({ "id": l.deal, "status": l.state.status(now), "entries": l.state.entries, "updated_ms": l.updated_ms, "terms": l.state.terms })).collect::<Vec<_>>(), "more": more })).into_response()
        }
        Err(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    };
    sent(answer, turn).await
}

/// Who reads a feed: whoever `headers` let in, or anyone, by address.
enum Reads<'a> {
    Person(String, &'a HeaderMap),
    Anyone(String),
}

/// Waits until `page` has entries or `wait` seconds are up, and answers
/// `{entries, next, time_ms}`.
/// After a wait, a caller let in by its headers is checked again: what let it in
/// may have been withdrawn meanwhile.
async fn feed(deals: &Arc<Deals>, q: &ReadQuery, page: impl Fn(&Deals) -> anyhow::Result<Page> + Clone + Send + 'static, who: Reads<'_>) -> Response {
    let mut waited = false;
    let until = tokio::time::Instant::now() + Duration::from_secs(q.wait.unwrap_or(0).min(WAIT_MAX));
    let listens = match &who {
        Reads::Person(person, _) => deals.waits.listen(person),
        Reads::Anyone(address) => deals.open_waits.listen(address),
    };
    loop {
        let changed = deals.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        // Built off the threads that serve, and no more than a few at once.
        let turn = match &who {
            Reads::Person(person, _) => deals.turns.turn(person.clone()).await,
            Reads::Anyone(address) => deals.turns.turn(format!("address {address}")).await,
        };
        let among = match &who {
            Reads::Person(..) => None,
            Reads::Anyone(_) => deals.open_turns.turn(()).await,
        };
        let built = {
            let (deals, page) = (deals.clone(), page.clone());
            tokio::task::spawn_blocking(move || page(&deals)).await
        };
        drop(among);
        match built.map_err(anyhow::Error::from).flatten() {
            Ok(page) => {
                if let (true, false, Reads::Person(_, headers)) = (waited, page.empty, &who) {
                    if let Err(no) = deals.caller(headers, READ).await {
                        return no;
                    }
                }
                if !page.empty || tokio::time::Instant::now() >= until {
                    let body = format!("{{\"entries\":{},\"next\":{},\"time_ms\":{}}}", page.entries, json!(page.next), now_ms());
                    return sent(([(header::CONTENT_TYPE, "application/json")], body).into_response(), turn).await;
                }
                drop(turn);
                // One read too many hears nothing until its time is up.
                if listens.is_some() {
                    let _ = tokio::time::timeout_at(until, changed).await;
                } else {
                    tokio::time::sleep_until(until).await;
                }
            }
            Err(e) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
        }
        waited = true;
    }
}

async fn entries(State(deals): State<Arc<Deals>>, headers: HeaderMap, Query(q): Query<ReadQuery>) -> Response {
    match deals.caller(&headers, READ).await {
        Ok(who) => {
            let (person, after) = (who.person.clone(), q.after);
            feed(&deals, &q, move |d| d.page_for(&who, after), Reads::Person(person, &headers)).await
        }
        Err(r) => r,
    }
}

async fn public(State(deals): State<Arc<Deals>>, headers: HeaderMap, Query(q): Query<ReadQuery>) -> Response {
    let (after, from) = (q.after, address(&headers));
    feed(&deals, &q, move |d| d.public_page(after), Reads::Anyone(from)).await
}

/// The caller's address, from the proxy in front: its last word, as anything
/// before that is the caller's own.
fn address(headers: &HeaderMap) -> String {
    headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(|v| v.rsplit(',').next()).map_or_else(|| "direct".into(), |a| a.trim().to_owned())
}

/// How many deals one question may be about.
const GONE_AT_ONCE: usize = 200;

#[derive(Deserialize)]
struct Asked {
    deals: Vec<String>,
}

/// Which of these deals had their private data deleted. For whoever keeps a
/// copy and cannot read the deal: the ids are all it says anything about.
async fn gone(State(deals): State<Arc<Deals>>, Json(asked): Json<Asked>) -> Response {
    if asked.deals.len() > GONE_AT_ONCE {
        return refuse(StatusCode::BAD_REQUEST, "too_many", format!("ask about {GONE_AT_ONCE} deals at most"));
    }
    let store = deals.store();
    let gone: rusqlite::Result<Vec<String>> = asked.deals.into_iter().filter_map(|id| store.is_gone(&id).map(|g| g.then_some(id)).transpose()).collect();
    match gone {
        Ok(gone) => Json(json!({ "gone": gone, "time_ms": now_ms() })).into_response(),
        Err(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    }
}

async fn public_at(State(deals): State<Arc<Deals>>, Path(place): Path<u64>) -> Response {
    let found = deals.store().at(place);
    match found {
        Ok(Place::Public(e)) => match deals.public_item(&e) {
            Ok(item) => Json(item).into_response(),
            Err(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
        },
        Ok(Place::Withdrawn) => refuse(StatusCode::GONE, "withdrawn", "a party to this entry's deal was retired; the line stays, the entry is served no more"),
        Ok(Place::NotPublic) => refuse(StatusCode::NOT_FOUND, "not_public", "no public entry has that place"),
        Err(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    }
}

#[derive(Deserialize)]
struct Retire {
    identity: String,
    /// Said on purpose: the identity is some deal's paymaster or adjudicator,
    /// and those deals stand still from then on.
    #[serde(default)]
    service: bool,
    /// Takes an earlier retirement back.
    #[serde(default)]
    undo: bool,
}

async fn retire(State(deals): State<Arc<Deals>>, headers: HeaderMap, Json(b): Json<Retire>) -> Response {
    let given = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    if !given.is_some_and(|g| crate::http::same_secret(g, &deals.retire_token)) {
        return refuse(StatusCode::UNAUTHORIZED, "unauthorized", "retiring an identity needs its own token");
    }
    let service = deals.store().is_service(&b.identity);
    match service {
        Ok(true) if !b.service && !b.undo => {
            return refuse(StatusCode::CONFLICT, "service", "deals name this identity as their paymaster or adjudicator, and would all stand still; say \"service\": true if that is meant");
        }
        Ok(_) => {}
        Err(e) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    }
    let done = if b.undo { deals.unretire(&b.identity) } else { deals.retire(&b.identity) };
    match done {
        Ok(n) => {
            tracing::warn!(identity = b.identity, deals = n, undo = b.undo, service = b.service, "an identity was retired, or that was taken back");
            Json(json!({ (if b.undo { "back" } else { "retired" }): b.identity, "deals": n })).into_response()
        }
        Err(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    }
}

#[derive(Deserialize)]
struct ReadQuery {
    after: Option<u64>,
    wait: Option<u64>,
}

async fn read(State(deals): State<Arc<Deals>>, headers: HeaderMap, Path(id): Path<String>, Query(q): Query<ReadQuery>) -> Response {
    let who = match deals.reader(&headers, &id).await {
        Ok(who) => who,
        Err(r) => return r,
    };
    let mut waited = false;
    let until = tokio::time::Instant::now() + Duration::from_secs(q.wait.unwrap_or(0).min(WAIT_MAX));
    let listens = deals.waits.listen(&who.person);
    let who = Arc::new(who);
    loop {
        let changed = deals.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let turn = deals.turns.turn(who.person.clone()).await;
        let built = {
            let (deals, id, who) = (deals.clone(), id.clone(), who.clone());
            tokio::task::spawn_blocking(move || deals.view(&id, q.after, &who)).await
        };
        let view = match built {
            Ok(Ok(Some(v))) => v,
            Ok(Ok(None)) => return refuse(StatusCode::NOT_FOUND, "no_deal", "there is no such deal"),
            Ok(Err(e)) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
            Err(e) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
        };
        let fresh = view["entries"].as_array().is_some_and(|e| !e.is_empty());
        if waited && fresh {
            // What let the caller in may have been withdrawn meanwhile.
            if let Err(r) = deals.reader(&headers, &id).await {
                return r;
            }
        }
        if fresh || q.after.is_none() || tokio::time::Instant::now() >= until {
            return sent(Json(view).into_response(), turn).await;
        }
        drop(turn);
        if listens.is_some() {
            let _ = tokio::time::timeout_at(until, changed).await;
        } else {
            tokio::time::sleep_until(until).await;
        }
        waited = true;
    }
}

fn content_hash(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

async fn put_content(State(deals): State<Arc<Deals>>, headers: HeaderMap, Path((id, hash)): Path<(String, String)>, body: Bytes) -> Response {
    let who = match deals.reader(&headers, &id).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if !who.may(WRITE) {
        return refuse(StatusCode::FORBIDDEN, "no_scope", format!("the grant does not carry {WRITE}"));
    }
    if let Some(r) = departed(&deals, &id, &who) {
        return r;
    }
    if body.len() > CONTENT_MAX {
        return refuse(StatusCode::PAYLOAD_TOO_LARGE, "too_large", format!("content is at most {CONTENT_MAX} bytes"));
    }
    if content_hash(&body) != hash {
        return refuse(StatusCode::BAD_REQUEST, "wrong_hash", "the content does not have that hash");
    }
    if let Err((status, rule, detail)) = deals.may_put(&id, &hash, &who.person, body.len() as u64) {
        return refuse(status, rule, detail);
    }
    let put = deals.store().put_content(&id, &hash, &body, asks(&who));
    match put {
        Ok(()) => Json(json!({ "hash": hash, "bytes": body.len() })).into_response(),
        Err(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    }
}

/// The answer to an adjudicator that was replaced: the deal's content is no
/// longer its business.
fn departed(deals: &Deals, id: &str, who: &Who) -> Option<Response> {
    match deals.store().departed(id, asks(who)) {
        Ok(None) => None,
        Ok(Some(_)) => Some(refuse(StatusCode::FORBIDDEN, "replaced", "another adjudicator took over this deal")),
        Err(e) => Some(refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string())),
    }
}

async fn content(State(deals): State<Arc<Deals>>, headers: HeaderMap, Path((id, hash)): Path<(String, String)>) -> Response {
    let who = match deals.reader(&headers, &id).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Some(r) = departed(&deals, &id, &who) {
        return r;
    }
    match deals.note_hidden(&id, &hash, &who) {
        Ok(false) => {}
        Ok(true) => return refuse(StatusCode::FORBIDDEN, "not_yours", "notes are read by the two parties and the adjudicator"),
        Err(e) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    }
    let turn = deals.turns.turn(who.person.clone()).await;
    let found = deals.store().content(&id, &hash);
    match found {
        Ok(Some(bytes)) => sent(([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response(), turn).await,
        Ok(None) => refuse(StatusCode::NOT_FOUND, "no_content", "the store does not hold that content"),
        Err(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    }
}

/// Content can be removed by whoever put it there, or the person they act
/// for, once the deal is over: until then an adjudicator may have to see it.
/// The entry that names its hash stays.
async fn delete_content(State(deals): State<Arc<Deals>>, headers: HeaderMap, Path((id, hash)): Path<(String, String)>) -> Response {
    let who = match deals.reader(&headers, &id).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if !who.may(WRITE) {
        return refuse(StatusCode::FORBIDDEN, "no_scope", format!("the grant does not carry {WRITE}"));
    }
    match deals.stands(&id) {
        Ok(None) => return refuse(StatusCode::NOT_FOUND, "no_deal", "there is no such deal"),
        Ok(Some(state)) if state.status(now_ms()).under_way() => {
            return refuse(StatusCode::CONFLICT, "under_way", "a deal's content stays until the deal is over: an adjudicator may have to see it");
        }
        Ok(Some(_)) => {}
        Err(e) => return refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    }
    match deals.store().delete_content(&id, &hash, &who.actor) {
        Ok(true) => Json(json!({ "deleted": hash })).into_response(),
        Ok(false) => refuse(StatusCode::NOT_FOUND, "no_content", "the store holds no such content of yours"),
        Err(e) => refuse(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_private_half_must_read_back_the_same() {
        let nested = |n: u32| (0..n).fold(json!(1), |v, _| json!([v]));
        assert!(reads_back(&json!({ "price": "1.00", "n": 0.01, "deep": nested(20) })));
        assert!(!reads_back(&nested(33)));
    }
}
