//! Turns submitted lines into published states.
//!
//! One task owns the order, and does two things side by side. One gathers what
//! was submitted over a short interval and gives those lines their places. The
//! other signs the new state, asks every countersigner for its signature, and
//! publishes. A submitter is answered with its receipt once the state holding
//! its line is published: about a second, and from then the line is final.
//!
//! A line that has a place keeps it whatever happens next. If a countersigner
//! does not answer, or the state cannot be written, the state stays
//! unpublished and is tried again; submitters learn their place, and receipts
//! wait. No countersigner, however slow, holds up the next line's place: an
//! entry's time is the time it was placed, and deadlines are read against it.
//!
//! But after a start no line gets a place until every countersigner has said
//! how far it signed. If one signed more lines than are here, this log was
//! put back from a backup: the places it would give out are taken. Then it
//! takes nothing until somebody puts it right (docs/restore.md).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use record_core::deal::Refusal;
use record_core::line::{Pause, PAUSE_OVER_MS};
use record_core::{Kind, Line, Receipt};
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::time::Instant;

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

/// How long a submitter waits for a receipt once its line has a place. After
/// that it is told the place alone.
const RECEIPT_WITHIN: Duration = Duration::from_secs(5);

/// Whether this log has every line its countersigners have seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// Not every countersigner has said yet; why not.
    Unknown(String),
    /// It has not: it was put back from a backup, and takes no lines.
    Behind(String),
    Whole,
}

/// A line with a place, and who waits for its receipt.
struct Waiting {
    index: u64,
    line: Line,
    since: Instant,
    reply: Reply,
}

/// Answers those `which` picks with their place and no receipt.
fn answer_without_receipt(waiting: &mut Vec<Waiting>, which: impl Fn(&Waiting) -> bool) {
    for w in waiting.extract_if(.., |w| which(w)) {
        let _ = w.reply.send(Ok(Placed { index: w.index, line: w.line, receipt: None }));
    }
}

#[derive(Clone)]
pub struct Sequencer {
    tx: mpsc::Sender<(Submission, Reply)>,
    log: Arc<Mutex<Log>>,
    stamps_until: Arc<AtomicU64>,
    beat_soon: Arc<Notify>,
    standing: watch::Receiver<Standing>,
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
    /// The countersigners, in the order they are asked. A gate comes last, so
    /// that what it signed is what was published: it judges pauses by that.
    pub witnesses: Vec<Witness>,
    /// How old the published state gets before it is signed again though
    /// nothing is new.
    pub beat: Duration,
    /// How long nothing was countersigned before that is a pause.
    pub pause_over: Duration,
    /// What the gate knows the log by. Empty: there is no gate, and no pause.
    pub gate_token: String,
    /// How long after a start a submitter waits for the countersigners to say
    /// how far they signed. After that it is told to come again.
    pub known_within: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self { gather: Duration::from_millis(250), witnesses: Vec::new(), beat: Duration::from_secs(60), pause_over: Duration::from_millis(PAUSE_OVER_MS), gate_token: String::new(), known_within: Duration::from_secs(15) }
    }
}

impl Sequencer {
    /// Starts the task. Must be called inside a tokio runtime.
    #[must_use]
    pub fn start(log: Log, options: Options) -> Self {
        let (tx, rx) = mpsc::channel(1024);
        let log = Arc::new(Mutex::new(log));
        let beat_soon = Arc::new(Notify::new());
        let (told, standing) = watch::channel(Standing::Unknown("the countersigners were not asked yet".into()));
        tokio::spawn(run(log.clone(), rx, options, beat_soon.clone(), told));
        Self { tx, log, stamps_until: Arc::default(), beat_soon, standing }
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

    /// Whether the log has every line its countersigners have seen.
    #[must_use]
    pub fn standing(&self) -> Standing {
        self.standing.borrow().clone()
    }

    /// The time up to which the gate has handed in every line it stamped, and
    /// they are in the log. 0 after a start, until the gate says so again:
    /// what it stamped while the log was away is not here yet.
    #[must_use]
    pub fn stamps_until(&self) -> u64 {
        self.stamps_until.load(Ordering::SeqCst)
    }

    /// Notes what [`Self::stamps_until`] answers. Call it once those lines
    /// have their places.
    pub fn note_stamps_until(&self, time_ms: u64) {
        self.stamps_until.fetch_max(time_ms, Ordering::SeqCst);
    }

    /// The time up to which it is known what was in time: the gate handed in
    /// what it stamped until then, and a state was countersigned since, so
    /// that no pause can still move a deadline before it. 0 if the log
    /// cannot be read.
    #[must_use]
    pub fn settled_until(&self) -> u64 {
        // To the second, as signatures say it: a pause may begin there.
        let published = self.read(Log::published).ok().flatten().map_or(0, |s| s.time_ms / 1000 * 1000);
        self.stamps_until().min(published)
    }

    /// Asks for the state to be countersigned again now, not within a minute.
    pub fn beat_soon(&self) {
        self.beat_soon.notify_one();
    }

    /// The pauses that published states show, each with its place.
    ///
    /// # Errors
    ///
    /// If the log cannot be read.
    pub fn pauses(&self) -> Result<Vec<(u64, Pause)>, LogError> {
        self.read(|l| {
            let size = l.published()?.map_or(0, |s| s.size);
            Ok(l.pauses()?.into_iter().filter(|(i, _)| *i < size).collect())
        })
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

async fn run(log: Arc<Mutex<Log>>, rx: mpsc::Receiver<(Submission, Reply)>, options: Options, beat_soon: Arc<Notify>, told: watch::Sender<Standing>) {
    let (placed, to_publish) = mpsc::unbounded_channel();
    let standing = told.subscribe();
    // In one task, so that if either fails both end, and the log is seen to
    // have stopped.
    tokio::select! {
        () = place_all(&log, rx, &options, placed, standing) => {}
        // Nor is anything signed before, or a pause noted: that is a line too.
        () = async {
            find_standing(&log, &options.witnesses, &told).await;
            publish_all(&log, to_publish, &options, &beat_soon).await;
        } => {}
    }
}

/// Asks the countersigners how far they signed until each has said, and it is
/// no further than this log goes.
async fn find_standing(log: &Arc<Mutex<Log>>, witnesses: &[Witness], told: &watch::Sender<Standing>) {
    let http = reqwest::Client::builder().timeout(Duration::from_secs(10)).build().expect("an HTTP client");
    let mut tries = 0u32;
    loop {
        let now = ask_standing(log, &http, witnesses).await;
        match &now {
            Standing::Whole => {}
            Standing::Behind(why) => tracing::error!("taking no lines: {why}"),
            Standing::Unknown(why) => tracing::warn!("taking no lines yet: {why}"),
        }
        let whole = now == Standing::Whole;
        told.send_replace(now);
        if whole {
            return;
        }
        // Soon at first, as after a start they often start too.
        tokio::time::sleep(Duration::from_millis(250 << tries.min(3))).await;
        tries += 1;
    }
}

async fn ask_standing(log: &Arc<Mutex<Log>>, http: &reqwest::Client, witnesses: &[Witness]) -> Standing {
    let mut unknown = None;
    for w in witnesses {
        let state = match lock(log).sign_to_ask(now_ms()) {
            Ok(s) => s,
            Err(e) => return Standing::Unknown(e.to_string()),
        };
        match w.last_size(http, &state.note, state.size == 0).await {
            Ok(size) if size > state.size => {
                return Standing::Behind(format!("{} signed a state of {size} lines, and only {} are here: this log was put back from a backup, and the places after that are taken (docs/restore.md)", w.name(), state.size));
            }
            Ok(_) => {}
            Err(e) => unknown = Some(format!("{}: {e}", w.name())),
        }
    }
    unknown.map_or(Standing::Whole, Standing::Unknown)
}

/// Gives lines their places as they come in.
async fn place_all(log: &Arc<Mutex<Log>>, mut rx: mpsc::Receiver<(Submission, Reply)>, options: &Options, placed: mpsc::UnboundedSender<Waiting>, mut standing: watch::Receiver<Standing>) {
    let known_by = Instant::now() + options.known_within;
    while let Some(first) = rx.recv().await {
        // Those who come while it is not known wait for it together.
        let _ = tokio::time::timeout_at(known_by, standing.wait_for(|s| !matches!(s, Standing::Unknown(_)))).await;
        let why = match &*standing.borrow() {
            Standing::Whole => None,
            Standing::Unknown(_) => Some("the log was just started and does not know yet that it is whole; try again in a moment"),
            Standing::Behind(_) => Some("the log was put back from a backup and lacks lines; it takes none until that is put right"),
        };
        if let Some(why) = why {
            let _ = first.1.send(Err(Rejected::Failed(why.into())));
            continue;
        }
        let mut batch = vec![first];
        let until = Instant::now() + options.gather;
        while let Ok(Some(s)) = tokio::time::timeout_at(until, rx.recv()).await {
            batch.push(s);
        }
        for (index, line, reply) in place(&mut lock(log), batch) {
            let _ = placed.send(Waiting { index, line, since: Instant::now(), reply });
        }
    }
}

/// Signs and publishes a new state whenever lines were placed, and tries
/// again every two seconds while there is one that could not be published.
/// With nothing new it signs the published state again each minute, so that
/// an outage shows in the log's own signatures and nobody has to be believed.
async fn publish_all(log: &Arc<Mutex<Log>>, mut placed: mpsc::UnboundedReceiver<Waiting>, options: &Options, beat_soon: &Notify) {
    let witnesses = &options.witnesses;
    let http = reqwest::Client::builder().timeout(Duration::from_secs(10)).build().expect("an HTTP client");
    // The size each countersigner last signed, as far as we know.
    let mut signed: HashMap<String, u64> = HashMap::new();
    let mut waiting: Vec<Waiting> = Vec::new();
    let mut retry = tokio::time::interval(Duration::from_secs(2));
    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            w = placed.recv() => match w {
                Some(w) => waiting.push(w),
                None => return,
            },
            // With nothing new, a state left unpublished is tried again, and
            // one that grew old is signed again.
            _ = retry.tick() => if !unpublished(log) && !older(log, options.beat) {
                continue;
            },
            () = beat_soon.notified() => if !unpublished(log) && !older(log, Duration::from_millis(1)) {
                continue;
            },
        }
        while let Ok(w) = placed.try_recv() {
            waiting.push(w);
        }

        // What was away for a while is noted before anything else is signed.
        match gap(log, &http, options).await {
            Ok(Some(start)) => match lock(log).pause(start, now_ms(), options.pause_over.as_millis() as u64) {
                Ok(Some(p)) => tracing::warn!(start_ms = p.start_ms, end_ms = p.end_ms, "nothing was countersigned for {} s: deadlines are later by that", (p.end_ms - p.start_ms) / 1000),
                Ok(None) => {}
                Err(e) => tracing::error!("noting a pause: {e}"),
            },
            Ok(None) => {}
            Err(why) => {
                tracing::warn!("not signing a state: {why}");
                answer_without_receipt(&mut waiting, |_| true);
                continue;
            }
        }

        let again = !unpublished(log);
        let state = {
            let mut log = lock(log);
            if again { log.sign_again(now_ms()) } else { log.sign_state(now_ms()) }
        };
        let state = match state {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("signing a state: {e}");
                answer_without_receipt(&mut waiting, |_| true);
                continue;
            }
        };

        // Every countersigner signs, or the state is not published. Those who
        // come meanwhile have their places, and do not wait for ever either.
        let mut asking = std::pin::pin!(countersign_all(log, &http, witnesses, &mut signed, &state));
        let mut overdue = tokio::time::interval(Duration::from_millis(500));
        let signatures = loop {
            tokio::select! {
                done = &mut asking => break done,
                Some(w) = placed.recv() => waiting.push(w),
                _ = overdue.tick() => answer_without_receipt(&mut waiting, |w| w.since.elapsed() >= RECEIPT_WITHIN),
            }
        };
        let signatures = match signatures {
            Ok(s) => s,
            Err(why) => {
                tracing::warn!(size = state.size, "state not countersigned, so not published: {why}");
                answer_without_receipt(&mut waiting, |w| w.index < state.size);
                continue;
            }
        };

        let mut log = lock(log);
        if let Err(e) = log.publish_state(&state, &signatures).and_then(|s| log.note_beats(s.time_ms)) {
            tracing::error!(size = state.size, "publishing a state: {e}");
            answer_without_receipt(&mut waiting, |w| w.index < state.size);
            continue;
        }
        for w in waiting.extract_if(.., |w| w.index < state.size) {
            let receipt = log.receipt(w.index).map_err(|e| tracing::error!(w.index, "receipt: {e}")).ok();
            let _ = w.reply.send(Ok(Placed { index: w.index, line: w.line, receipt }));
        }
    }
}

/// Every countersigner's signature on `state`, or why one is missing.
async fn countersign_all(log: &Arc<Mutex<Log>>, http: &reqwest::Client, witnesses: &[Witness], signed: &mut HashMap<String, u64>, state: &State) -> Result<Vec<signed_note::NoteSignature>, String> {
    let mut signatures = Vec::new();
    for w in witnesses {
        let from = signed.entry(w.name().to_owned()).or_insert(0);
        signatures.push(countersign(log, http, w, from, state).await.map_err(|e| format!("{}: {e}", w.name()))?);
    }
    Ok(signatures)
}

/// Whether the published state was signed longer ago than `than`.
fn older(log: &Arc<Mutex<Log>>, than: Duration) -> bool {
    lock(log).published().ok().flatten().is_some_and(|s| now_ms().saturating_sub(s.time_ms) >= than.as_millis() as u64)
}

/// Since when nothing was countersigned, if that is long enough for a pause:
/// the gate says when it last signed. Without a gate there are no pauses, as
/// nobody could tell that they are true.
async fn gap(log: &Arc<Mutex<Log>>, http: &reqwest::Client, options: &Options) -> Result<Option<u64>, String> {
    let known = {
        let log = lock(log);
        log.beats_since().and_then(|b| Ok(b.and(log.published()?))).map_err(|e| e.to_string())?
    };
    let long = |since: u64| now_ms().saturating_sub(since) > options.pause_over.as_millis() as u64;
    let Some(published) = known.map(|s| s.time_ms).filter(|t| long(*t) && !options.gate_token.is_empty()) else { return Ok(None) };
    for w in options.witnesses.iter().rev() {
        let asked = now_ms();
        if let Some(at) = w.last_signed(http, &options.gate_token, asked).await.map_err(|e| format!("{}: {e}", w.name()))? {
            // The gate signs nothing any more from the second it was asked in.
            tokio::time::sleep(Duration::from_millis(1001 - asked % 1000)).await;
            return Ok(Some(at.max(published / 1000 * 1000)).filter(|at| long(*at)));
        }
    }
    Ok(None)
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
    // Nor earlier than the last signed state: the gate takes no such line.
    let mut floor = match log.last_entry_ms().and_then(|t| Ok(t.max(log.last_signed()?.map_or(0, |s| s.time_ms)))) {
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
