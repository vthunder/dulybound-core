//! Turns submitted lines into published states.
//!
//! One task owns the order. It gathers what was submitted over a short
//! interval, gives those lines their places, signs the new state, asks every
//! countersigner for its signature, and publishes. A submitter is answered
//! with its receipt once the state holding its line is published: about a
//! second, and from then the line is final.
//!
//! A line that has a place keeps it whatever happens next. If a countersigner
//! does not answer, the state stays unpublished and is tried again with the
//! next one; receipts wait.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use record_core::deal::Refusal;
use record_core::{Kind, Line, Receipt};
use tokio::sync::{mpsc, oneshot};

use crate::clock::now_ms;
use crate::log::{Log, LogError, State};
use crate::witness::{Witness, WitnessError};

/// Asked with the time a line would get, just before it gets its place: an
/// `Err` keeps the line out of the log.
pub type Check = Box<dyn FnOnce(u64) -> Result<(), Refusal> + Send>;

/// A line to place: everything but its time, which the log sets for an entry.
pub struct Submission {
    pub kind: Kind,
    /// Only for a stamped line: the gate's time. An entry's is the log's.
    pub time_ms: Option<u64>,
    pub tag: [u8; 32],
    pub hash: [u8; 32],
    pub check: Option<Check>,
}

/// Why a line was not placed.
#[derive(Debug, Clone, thiserror::Error)]
pub enum Rejected {
    /// The line's check refused it at the time it would have had.
    #[error("{0}")]
    Refused(Refusal),
    #[error("{0}")]
    Failed(String),
}

/// Where a line landed, and its receipt once its state is published.
#[derive(Debug, Clone)]
pub struct Placed {
    pub index: u64,
    pub line: Line,
    pub receipt: Option<Receipt>,
}

type Reply = oneshot::Sender<Result<Placed, Rejected>>;

#[derive(Clone)]
pub struct Sequencer {
    tx: mpsc::Sender<(Submission, Reply)>,
    log: Arc<Mutex<Log>>,
}

/// The log, also after a panic while somebody held it: everything it changes
/// it changes in a database transaction, which the panic undid. One bad read
/// must not stop the log for everyone.
fn lock(log: &Mutex<Log>) -> MutexGuard<'_, Log> {
    log.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct Options {
    /// How long to gather submissions before signing a state.
    pub gather: Duration,
    pub witnesses: Vec<Witness>,
}

impl Sequencer {
    /// Starts the task. Must be called inside a tokio runtime.
    #[must_use]
    pub fn start(log: Log, options: Options) -> Self {
        let (tx, rx) = mpsc::channel(1024);
        let log = Arc::new(Mutex::new(log));
        tokio::spawn(run(log.clone(), rx, options));
        Self { tx, log }
    }

    /// Submits a line and waits for its place and receipt.
    ///
    /// # Errors
    ///
    /// If the log could not place the line. A line that was placed but whose
    /// state is not published yet comes back with no receipt.
    pub async fn submit(&self, s: Submission) -> Result<Placed, Rejected> {
        let stopping = || Rejected::Failed("the log is stopping".to_owned());
        let (reply, rx) = oneshot::channel();
        self.tx.send((s, reply)).await.map_err(|_| stopping())?;
        rx.await.map_err(|_| stopping())?
    }

    /// Whether the task that places lines has ended. It never does of itself,
    /// and without it the log takes nothing: only a restart helps.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.tx.is_closed()
    }

    /// Waits until the task that places lines has ended.
    pub async fn stopped(&self) {
        self.tx.closed().await;
    }

    /// Reads from and writes to the log outside the usual order of things:
    /// for repairs at start-up.
    pub fn with<T>(&self, f: impl FnOnce(&mut Log) -> T) -> T {
        f(&mut lock(&self.log))
    }

    /// Reads from the log.
    pub fn read<T>(&self, f: impl FnOnce(&Log) -> T) -> T {
        f(&lock(&self.log))
    }
}

async fn run(log: Arc<Mutex<Log>>, mut rx: mpsc::Receiver<(Submission, Reply)>, options: Options) {
    let http = reqwest::Client::builder().timeout(Duration::from_secs(10)).build().expect("an HTTP client");
    // The size each countersigner last signed, as far as we know.
    let mut signed: HashMap<String, u64> = HashMap::new();
    // Lines placed in a state that is not published yet, and who waits.
    let mut waiting: Vec<(u64, Line, Reply)> = Vec::new();
    let mut retry = tokio::time::interval(Duration::from_secs(2));
    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let mut batch: Vec<(Submission, Reply)> = Vec::new();
        tokio::select! {
            first = rx.recv() => match first {
                Some(s) => batch.push(s),
                None => return,
            },
            // With nothing new, a state left unpublished is tried again.
            _ = retry.tick(), if unpublished(&log) => {}
        }
        if !batch.is_empty() {
            let until = tokio::time::Instant::now() + options.gather;
            while let Ok(Some(s)) = tokio::time::timeout_at(until, rx.recv()).await {
                batch.push(s);
            }
        }

        // Place the lines and sign the state.
        let state = {
            let mut log = lock(&log);
            waiting.extend(place(&mut log, batch));
            log.sign_state(now_ms())
        };
        let state = match state {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("signing a state: {e}");
                continue;
            }
        };

        // Every countersigner signs, or the state is not published.
        let mut signatures = Vec::new();
        let mut missing = None;
        for w in &options.witnesses {
            match countersign(&log, &http, w, signed.entry(w.name().to_owned()).or_insert(0), &state).await {
                Ok(sig) => signatures.push(sig),
                Err(e) => {
                    missing = Some(format!("{}: {e}", w.name()));
                    break;
                }
            }
        }
        if let Some(why) = missing {
            tracing::warn!(size = state.size, "state not countersigned, so not published: {why}");
            // Those waiting learn their place now; the receipt comes later.
            for (index, line, reply) in waiting.drain(..) {
                let _ = reply.send(Ok(Placed { index, line, receipt: None }));
            }
            continue;
        }

        let mut log = lock(&log);
        if let Err(e) = log.publish(state.size, &signatures) {
            tracing::error!(size = state.size, "publishing a state: {e}");
            continue;
        }
        for (index, line, reply) in waiting.drain(..) {
            let receipt = log.receipt(index).map_err(|e| tracing::error!(index, "receipt: {e}")).ok();
            let _ = reply.send(Ok(Placed { index, line, receipt }));
        }
    }
}

/// Whether the log has lines that no published state covers.
fn unpublished(log: &Arc<Mutex<Log>>) -> bool {
    let log = lock(log);
    match (log.published(), log.size()) {
        (Ok(published), Ok(size)) => published.map_or(0, |s| s.size) != size,
        _ => true,
    }
}

/// Gives the batch its places. An entry's time is the log's clock, never
/// earlier than the line before it. A line whose check refuses that time is
/// answered at once and left out.
fn place(log: &mut Log, batch: Vec<(Submission, Reply)>) -> Vec<(u64, Line, Reply)> {
    if batch.is_empty() {
        return Vec::new();
    }
    let fail = |batch: Vec<Reply>, e: &LogError| {
        tracing::error!("placing lines: {e}");
        for reply in batch {
            let _ = reply.send(Err(Rejected::Failed(format!("the log could not take the line: {e}"))));
        }
        Vec::new()
    };
    let mut floor = match log.size().and_then(|n| if n == 0 { Ok(0) } else { last_entry_time(log, n) }) {
        Ok(t) => t,
        Err(e) => return fail(batch.into_iter().map(|(_, r)| r).collect(), &e),
    };
    let mut lines = Vec::new();
    let mut replies = Vec::new();
    for (s, reply) in batch {
        let time_ms = match (s.kind, s.time_ms) {
            (Kind::Stamped, Some(t)) => t,
            _ => floor.max(now_ms()),
        };
        if let Some(Err(refusal)) = s.check.map(|check| check(time_ms)) {
            let _ = reply.send(Err(Rejected::Refused(refusal)));
            continue;
        }
        let line = Line { kind: s.kind, time_ms, tag: s.tag, hash: s.hash };
        if s.kind == Kind::Stamped {
            // A gate hands a line in until it sees it in the log, which takes
            // it once: this very line, whatever else carries its tag.
            match log.find_line(&line) {
                Ok(Some(index)) => {
                    let _ = reply.send(Ok(Placed { index, line, receipt: log.receipt(index).ok() }));
                    continue;
                }
                Ok(None) if lines.contains(&line) => {
                    let _ = reply.send(Err(Rejected::Failed("this line is being placed; ask again".into())));
                    continue;
                }
                Ok(None) => {}
                Err(e) => {
                    let _ = reply.send(Err(Rejected::Failed(e.to_string())));
                    continue;
                }
            }
        } else {
            floor = time_ms;
        }
        lines.push(line);
        replies.push(reply);
    }
    if lines.is_empty() {
        return Vec::new();
    }
    match log.append(&lines) {
        Ok(first) => lines.into_iter().zip(replies).enumerate().map(|(i, (l, r))| (first + i as u64, l, r)).collect(),
        Err(e) => fail(replies, &e),
    }
}

/// The time of the latest entry line (stamped lines carry the gate's time and
/// do not move the log's clock).
fn last_entry_time(log: &Log, size: u64) -> Result<u64, LogError> {
    let mut i = size;
    while i > 0 {
        i -= 1;
        if let Some(l) = log.line(i)? {
            if l.kind != Kind::Stamped {
                return Ok(l.time_ms);
            }
        }
        if size - i > 1000 {
            break;
        }
    }
    Ok(0)
}

async fn countersign(log: &Arc<Mutex<Log>>, http: &reqwest::Client, w: &Witness, signed: &mut u64, state: &State) -> Result<signed_note::NoteSignature, WitnessError> {
    for _ in 0..3 {
        let proof = lock(log)
            .consistency(*signed, state.size)
            .map_err(|e| WitnessError::Invalid(e.to_string()))?;
        match w.countersign(http, *signed, &proof, &state.note).await {
            Ok(sig) => {
                *signed = state.size;
                return Ok(sig);
            }
            Err(WitnessError::Behind(size)) if size <= state.size => *signed = size,
            Err(e) => return Err(e),
        }
    }
    Err(WitnessError::Invalid("the witness kept answering with another size".into()))
}
