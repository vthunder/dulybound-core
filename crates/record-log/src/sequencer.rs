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
use std::sync::{Arc, Mutex};
use std::time::Duration;

use record_core::{Kind, Line, Receipt};
use tokio::sync::{mpsc, oneshot};

use crate::log::{Log, LogError, State};
use crate::witness::{Witness, WitnessError};

/// A line to place: everything but its time, which the log sets for an entry.
#[derive(Debug, Clone, Copy)]
pub struct Submission {
    pub kind: Kind,
    /// Only for a stamped line: the gate's time. An entry's is the log's.
    pub time_ms: Option<u64>,
    pub tag: [u8; 32],
    pub hash: [u8; 32],
}

/// Where a line landed, and its receipt once its state is published.
#[derive(Debug, Clone)]
pub struct Placed {
    pub index: u64,
    pub line: Line,
    pub receipt: Option<Receipt>,
}

type Reply = oneshot::Sender<Result<Placed, String>>;

#[derive(Clone)]
pub struct Sequencer {
    tx: mpsc::Sender<(Submission, Reply)>,
    log: Arc<Mutex<Log>>,
}

pub struct Options {
    /// How long to gather submissions before signing a state.
    pub gather: Duration,
    pub witnesses: Vec<Witness>,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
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
    pub async fn submit(&self, s: Submission) -> Result<Placed, String> {
        let (reply, rx) = oneshot::channel();
        self.tx.send((s, reply)).await.map_err(|_| "the log is stopping".to_owned())?;
        rx.await.map_err(|_| "the log is stopping".to_owned())?
    }

    /// Reads from the log.
    pub fn read<T>(&self, f: impl FnOnce(&Log) -> T) -> T {
        f(&self.log.lock().expect("the log's lock"))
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
            let mut log = log.lock().expect("the log's lock");
            match place(&mut log, &batch) {
                Ok(lines) => {
                    for ((index, line), (_, reply)) in lines.into_iter().zip(batch) {
                        waiting.push((index, line, reply));
                    }
                }
                Err(e) => {
                    tracing::error!("placing lines: {e}");
                    for (_, reply) in batch {
                        let _ = reply.send(Err(format!("the log could not take the line: {e}")));
                    }
                }
            }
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

        let log = log.lock().expect("the log's lock");
        let mut log = log;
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

fn unpublished(log: &Arc<Mutex<Log>>) -> bool {
    let log = log.lock().expect("the log's lock");
    match (log.last_signed(), log.published(), log.size()) {
        (Ok(signed), Ok(published), Ok(size)) => signed.map(|s| s.size) != published.map(|s| s.size) || signed_size_differs(size, &log),
        _ => true,
    }
}

fn signed_size_differs(size: u64, log: &Log) -> bool {
    log.last_signed().ok().flatten().is_none_or(|s| s.size != size)
}

/// Gives the batch its places. An entry's time is the log's clock, never
/// earlier than the line before it.
fn place(log: &mut Log, batch: &[(Submission, Reply)]) -> Result<Vec<(u64, Line)>, LogError> {
    if batch.is_empty() {
        return Ok(Vec::new());
    }
    let size = log.size()?;
    let mut floor = match size {
        0 => 0,
        n => last_entry_time(log, n)?,
    };
    let lines: Vec<Line> = batch
        .iter()
        .map(|(s, _)| {
            let time_ms = match (s.kind, s.time_ms) {
                (Kind::Stamped, Some(t)) => t,
                _ => {
                    floor = floor.max(now_ms());
                    floor
                }
            };
            Line { kind: s.kind, time_ms, tag: s.tag, hash: s.hash }
        })
        .collect();
    let first = log.append(&lines)?;
    Ok(lines.into_iter().enumerate().map(|(i, l)| (first + i as u64, l)).collect())
}

/// The time of the latest entry line (stamped lines carry the gate's time and
/// do not move the log's clock).
fn last_entry_time(log: &Log, size: u64) -> Result<u64, LogError> {
    let mut i = size;
    while i > 0 {
        i -= 1;
        if let Some(l) = log.line(i)? {
            if l.kind == Kind::Entry {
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
        let proof = log
            .lock()
            .expect("the log's lock")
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
