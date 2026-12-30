//! The log itself: lines in order, the tree over them, and its signed states.
//!
//! Lines and the tree's hashes are kept in SQLite; the public form of the log
//! (C2SP tlog-tiles: hash tiles, entry bundles, and the latest signed state
//! as `checkpoint`) is written as files under one directory, to be served as
//! they are.
//!
//! A state goes through three steps, so that nothing is published that the
//! countersigners have not signed:
//!
//! 1. [`Log::append`] gives lines their places.
//! 2. [`Log::sign_state`] writes the tiles for them and signs the new state
//!    with the log's key.
//! 3. [`Log::publish`] takes the countersignatures and makes that state the
//!    one readers see. Receipts are given against published states only.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use base64::prelude::*;
use record_core::keys::Key;
use record_core::{Hash, Kind, Line, Receipt, LINE_LEN};
use record_core::line::Pause;
use rusqlite::{params, Connection, OptionalExtension};
use signed_note::{Note, NoteSignature};
use tlog_checkpoint::TreeWithTimestamp;
use tlog_core::{consistency_proof, inclusion_proof, stored_hash_index, stored_hashes, tree_hash, HashReader, TlogError};
use tlog_tiles::{PathElem, TlogTile};

#[derive(Debug, thiserror::Error)]
pub enum LogError {
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("files: {0}")]
    Io(#[from] std::io::Error),
    #[error("tree: {0}")]
    Tree(#[from] TlogError),
    #[error("signing: {0}")]
    Sign(String),
    #[error("{0}")]
    State(&'static str),
}

pub type Result<T> = std::result::Result<T, LogError>;

/// A state the log has signed, and maybe others have countersigned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    pub size: u64,
    pub time_ms: u64,
    /// The checkpoint note with every signature so far.
    pub note: Vec<u8>,
}

pub struct Log {
    db: Connection,
    dir: PathBuf,
    key: Key,
    origin: String,
}

/// The tree's hashes, read from the database.
struct Hashes<'a>(&'a Connection);

impl HashReader for Hashes<'_> {
    fn read_hashes(&self, indexes: &[u64]) -> std::result::Result<Vec<Hash>, TlogError> {
        let mut st = self
            .0
            .prepare_cached("SELECT hash FROM hashes WHERE idx = ?1")
            .map_err(|e| TlogError::ConditionNotMet(e.to_string()))?;
        indexes
            .iter()
            .map(|i| {
                let b: Vec<u8> = st
                    .query_row(params![i64::try_from(*i).map_err(|_| TlogError::ConditionNotMet("index too large".into()))?], |r| r.get::<_, Vec<u8>>(0))
                    .map_err(|e| TlogError::ConditionNotMet(format!("hash {i}: {e}")))?;
                Ok(Hash(b.try_into().map_err(|_| TlogError::ConditionNotMet(format!("hash {i} is not 32 bytes")))?))
            })
            .collect()
    }
}

/// A number as the database takes it. One too large for it is past every
/// line there can be, and finds nothing.
/// After how long a state that nobody published is signed anew.
const SIGN_ANEW_MS: u64 = 60_000;
/// How long a partial tile stays once a wider one is there, for whoever is
/// reading the state before.
const TIDY_AFTER: Duration = Duration::from_secs(600);

fn int(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

impl Log {
    /// Opens the log kept in the database at `db` with its public files under
    /// `dir`, making both if they are not there. The key's name is the log's
    /// origin.
    ///
    /// # Errors
    ///
    /// If the database or the directory cannot be used.
    pub fn open(db: &Path, dir: &Path, key: Key) -> Result<Self> {
        let db = Connection::open(db)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "synchronous", "FULL")?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS lines (idx INTEGER PRIMARY KEY, line BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS hashes (idx INTEGER PRIMARY KEY, hash BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS states (
               size INTEGER PRIMARY KEY,
               time_ms INTEGER NOT NULL,
               note BLOB NOT NULL,
               published INTEGER NOT NULL DEFAULT 0
             );
             CREATE INDEX IF NOT EXISTS lines_tag ON lines (substr(line, 10, 32));
             CREATE INDEX IF NOT EXISTS lines_entries ON lines (idx) WHERE substr(line, 1, 1) <> x'02';
             CREATE INDEX IF NOT EXISTS lines_pauses ON lines (idx) WHERE substr(line, 1, 1) = x'04';
             CREATE TABLE IF NOT EXISTS kept (name TEXT PRIMARY KEY, value INTEGER NOT NULL);",
        )?;
        // Added after the first lines were written.
        if !db.query_row("SELECT EXISTS (SELECT 1 FROM pragma_table_info('lines') WHERE name = 'placed_ms')", [], |r| r.get::<_, bool>(0))? {
            db.execute_batch("ALTER TABLE lines ADD COLUMN placed_ms INTEGER")?;
        }
        fs::create_dir_all(dir)?;
        let origin = {
            use tlog_checkpoint::CheckpointSigner;
            key.signer.name().as_str().to_owned()
        };
        let log = Self { db, dir: dir.to_owned(), key, origin };
        log.mend_files()?;
        Ok(log)
    }

    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The log's own verifier key, as text.
    #[must_use]
    pub fn verifier_key(&self) -> &str {
        &self.key.verifier_key
    }

    /// How many lines have a place.
    ///
    /// # Errors
    ///
    /// If the database fails.
    pub fn size(&self) -> Result<u64> {
        let n: i64 = self.db.query_row("SELECT COUNT(*) FROM lines", [], |r| r.get(0))?;
        Ok(n as u64)
    }

    /// Gives `lines` the next places in the log, in order, and returns the
    /// first of them. All or none.
    ///
    /// # Errors
    ///
    /// If the database fails; then no line was added.
    pub fn append(&mut self, lines: &[Line]) -> Result<u64> {
        self.append_placed(lines, None)
    }

    /// As [`Self::append`], for lines that got their places earlier.
    fn append_placed(&mut self, lines: &[Line], placed: Option<&[(i64, Option<i64>)]>) -> Result<u64> {
        let first = self.size()?;
        let now = int(crate::clock::now_ms());
        let tx = self.db.transaction()?;
        for (i, line) in lines.iter().enumerate() {
            let n = first + i as u64;
            let bytes = line.to_bytes();
            let hashes = stored_hashes(n, &bytes, &Hashes(&tx))?;
            tx.execute("INSERT INTO lines (idx, line, placed_ms) VALUES (?1, ?2, ?3)", params![int(n), bytes.as_slice(), placed.map_or(Some(now), |p| p[i].1)])?;
            let at = stored_hash_index(0, n);
            for (j, h) in hashes.iter().enumerate() {
                tx.execute("INSERT INTO hashes (idx, hash) VALUES (?1, ?2)", params![int(at + j as u64), h.0.as_slice()])?;
            }
        }
        tx.commit()?;
        Ok(first)
    }

    /// The lines from `from` up to `to`, one after the other, 73 bytes each.
    ///
    /// # Errors
    ///
    /// If the database fails.
    pub fn lines(&self, from: u64, to: u64) -> Result<Vec<u8>> {
        let mut st = self.db.prepare_cached("SELECT line FROM lines WHERE idx >= ?1 AND idx < ?2 ORDER BY idx")?;
        let rows = st.query_map(params![int(from), int(to)], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for line in rows {
            out.extend_from_slice(&line?);
        }
        Ok(out)
    }

    /// The root of the tree over the first `size` lines.
    ///
    /// # Errors
    ///
    /// If the log has fewer lines, or the database fails.
    pub fn root(&self, size: u64) -> Result<Hash> {
        Ok(tree_hash(size, &Hashes(&self.db))?)
    }

    /// Drops every line from `size` on. For a copy of a log that took lines
    /// it could not then check; the log itself never does this.
    ///
    /// # Errors
    ///
    /// If the database fails.
    pub fn truncate(&mut self, size: u64) -> Result<()> {
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM lines WHERE idx >= ?1", params![int(size)])?;
        tx.execute("DELETE FROM hashes WHERE idx >= ?1", params![int(stored_hash_index(0, size))])?;
        tx.commit()?;
        Ok(())
    }

    /// The entry's line that carries `tag`. A tag alone does not say whose a
    /// line is: a gate stamps any tag it is asked to, so a stamped line can
    /// carry the tag an entry has or will have. Those are passed over.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn find_entry(&self, tag: &[u8; 32]) -> Result<Option<(u64, Line)>> {
        self.find_tag(tag, |l| !matches!(l.kind, Kind::Stamped | Kind::Pause))
    }

    /// Every line a gate stamped that carries `tag`: either party of a deal
    /// can have its tags stamped, for a dispute or for nothing.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn stamped(&self, tag: &[u8; 32]) -> Result<Vec<(u64, Line)>> {
        let mut st = self.db.prepare_cached("SELECT idx, line FROM lines WHERE substr(line, 10, 32) = ?1 AND substr(line, 1, 1) = x'02' ORDER BY idx")?;
        let rows = st.query_map(params![tag.as_slice()], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (index, line) = row?;
            out.extend(Line::from_bytes(&line).map(|l| (index, l)));
        }
        Ok(out)
    }

    /// Has the database itself refuse to change or delete a line, or to drop
    /// a signed state, whoever asks. For the log; a countersigner's copy
    /// drops lines it could not check.
    ///
    /// # Errors
    ///
    /// If the database fails.
    pub fn only_grows(&self) -> Result<()> {
        Ok(self.db.execute_batch(
            "CREATE TRIGGER IF NOT EXISTS lines_stay BEFORE DELETE ON lines BEGIN SELECT RAISE(ABORT, 'the log only grows'); END;
             CREATE TRIGGER IF NOT EXISTS lines_same BEFORE UPDATE ON lines BEGIN SELECT RAISE(ABORT, 'a line never changes'); END;
             CREATE TRIGGER IF NOT EXISTS lines_next BEFORE INSERT ON lines WHEN NEW.idx <> (SELECT COALESCE(MAX(idx) + 1, 0) FROM lines) BEGIN SELECT RAISE(ABORT, 'a line goes at the end'); END;
             CREATE TRIGGER IF NOT EXISTS hashes_stay BEFORE DELETE ON hashes BEGIN SELECT RAISE(ABORT, 'the log only grows'); END;
             CREATE TRIGGER IF NOT EXISTS hashes_same BEFORE UPDATE ON hashes BEGIN SELECT RAISE(ABORT, 'a hash never changes'); END;
             CREATE TRIGGER IF NOT EXISTS states_stay BEFORE DELETE ON states BEGIN SELECT RAISE(ABORT, 'a signed state stays'); END;",
        )?)
    }

    /// The log's pauses, each with its place, oldest first.
    ///
    /// # Errors
    ///
    /// If the database fails.
    pub fn pauses(&self) -> Result<Vec<(u64, Pause)>> {
        let mut st = self.db.prepare_cached("SELECT idx, line FROM lines WHERE substr(line, 1, 1) = x'04' ORDER BY idx")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (index, line) = row?;
            out.extend(Line::from_bytes(&line).and_then(|l| l.pause()).map(|p| (index, p)));
        }
        Ok(out)
    }

    /// Adds the pause that began at `start_ms` and ends now, unless an
    /// earlier pause leaves less than `over_ms` of it.
    ///
    /// # Errors
    ///
    /// If the database fails.
    pub fn pause(&mut self, start_ms: u64, now_ms: u64, over_ms: u64) -> Result<Option<Pause>> {
        let start_ms = start_ms.max(self.pauses()?.last().map_or(0, |(_, p)| p.end_ms));
        let end_ms = now_ms.max(self.last_entry_ms()?);
        if end_ms.saturating_sub(start_ms) <= over_ms {
            return Ok(None);
        }
        let pause = Pause { start_ms, end_ms };
        self.append(&[Line::of_pause(pause)])?;
        Ok(Some(pause))
    }

    /// Since when the log's state is countersigned anew though nothing is
    /// new: a longer silence before that was no outage.
    ///
    /// # Errors
    ///
    /// If the database fails.
    pub fn beats_since(&self) -> Result<Option<u64>> {
        let t: Option<i64> = self.db.query_row("SELECT value FROM kept WHERE name = 'beats_since'", [], |r| r.get(0)).optional()?;
        Ok(t.map(|t| t as u64))
    }

    /// Notes that it is, from `time_ms` on, unless it was already.
    ///
    /// # Errors
    ///
    /// If the database fails.
    pub fn note_beats(&self, time_ms: u64) -> Result<()> {
        self.db.execute("INSERT OR IGNORE INTO kept (name, value) VALUES ('beats_since', ?1)", params![int(time_ms)])?;
        Ok(())
    }

    /// The place of exactly this line.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn find_line(&self, line: &Line) -> Result<Option<u64>> {
        Ok(self.find_tag(&line.tag, |l| l == line)?.map(|(i, _)| i))
    }

    fn find_tag(&self, tag: &[u8; 32], wanted: impl Fn(&Line) -> bool) -> Result<Option<(u64, Line)>> {
        let mut st = self.db.prepare_cached("SELECT idx, line FROM lines WHERE substr(line, 10, 32) = ?1 ORDER BY idx")?;
        let mut rows = st.query(params![tag.as_slice()])?;
        while let Some(r) = rows.next()? {
            if let Some(line) = Line::from_bytes(&r.get::<_, Vec<u8>>(1)?).filter(|l| wanted(l)) {
                return Ok(Some((r.get::<_, i64>(0)? as u64, line)));
            }
        }
        Ok(None)
    }

    /// The line at `index`.
    ///
    /// # Errors
    ///
    /// If the database fails.
    pub fn line(&self, index: u64) -> Result<Option<Line>> {
        let b: Option<Vec<u8>> = self.db.query_row("SELECT line FROM lines WHERE idx = ?1", params![int(index)], |r| r.get(0)).optional()?;
        Ok(b.and_then(|b| Line::from_bytes(&b)))
    }

    /// When the line at `index` got its place, by this machine's clock: for a
    /// stamped line not the time it carries. `None` for one from before this
    /// was kept.
    ///
    /// # Errors
    ///
    /// If the database fails.
    pub fn placed_ms(&self, index: u64) -> Result<Option<u64>> {
        let t: Option<Option<i64>> = self.db.query_row("SELECT placed_ms FROM lines WHERE idx = ?1", params![int(index)], |r| r.get(0)).optional()?;
        Ok(t.flatten().map(|t| t as u64))
    }

    /// The time of the latest entry's line, 0 if there is none. Stamped lines
    /// carry the gate's time and do not move the log's clock.
    ///
    /// # Errors
    ///
    /// If the database fails.
    pub fn last_entry_ms(&self) -> Result<u64> {
        let b: Option<Vec<u8>> = self.db.query_row("SELECT line FROM lines WHERE substr(line, 1, 1) <> x'02' ORDER BY idx DESC LIMIT 1", [], |r| r.get(0)).optional()?;
        Ok(b.and_then(|b| Line::from_bytes(&b)).map_or(0, |l| l.time_ms))
    }

    /// The last state that was signed, published or not.
    ///
    /// # Errors
    ///
    /// If the database fails.
    pub fn last_signed(&self) -> Result<Option<State>> {
        self.state("SELECT size, time_ms, note FROM states ORDER BY size DESC LIMIT 1")
    }

    /// The state readers see: the last one published.
    ///
    /// # Errors
    ///
    /// If the database fails.
    pub fn published(&self) -> Result<Option<State>> {
        self.state("SELECT size, time_ms, note FROM states WHERE published = 1 ORDER BY size DESC LIMIT 1")
    }

    fn state(&self, sql: &str) -> Result<Option<State>> {
        Ok(self
            .db
            .query_row(sql, [], |r| Ok(State { size: r.get::<_, i64>(0)? as u64, time_ms: r.get::<_, i64>(1)? as u64, note: r.get(2)? }))
            .optional()?)
    }

    /// Signs the log as it stands, at `time_ms`: writes the tiles that the
    /// lines since the last signed state need, and signs the new state with
    /// the log's key. Returns the last signed state unchanged if no line was
    /// added since; one that is not published yet is signed anew after a
    /// minute, as countersigners take no state signed long ago.
    ///
    /// # Errors
    ///
    /// If the database, the files or the signing fail.
    pub fn sign_state(&mut self, time_ms: u64) -> Result<State> {
        let size = self.size()?;
        let last = self.last_signed()?;
        // Never dated before what is in it, whatever the clock does.
        let time_ms = time_ms.max(self.last_entry_ms()?).max(last.as_ref().map_or(0, |s| s.time_ms));
        if let Some(last) = last.as_ref().filter(|l| l.size == size) {
            let published = self.published()?.is_some_and(|p| p.size == size);
            if published || time_ms - last.time_ms < SIGN_ANEW_MS {
                return Ok(last.clone());
            }
        }
        self.write_tiles(last.map_or(0, |s| s.size), size)?;
        let tree = TreeWithTimestamp::from_hash_reader(size, &Hashes(&self.db), time_ms)?;
        let note = tree.sign(&self.origin, &[], &[&self.key.signer], &mut rand::rng()).map_err(|e| LogError::Sign(e.to_string()))?;
        self.db.execute("INSERT INTO states (size, time_ms, note) VALUES (?1, ?2, ?3) ON CONFLICT (size) DO UPDATE SET time_ms = ?2, note = ?3 WHERE published = 0", params![int(size), int(time_ms), note])?;
        Ok(State { size, time_ms, note })
    }

    /// The published state signed again, at `time_ms`: the same lines, seen to
    /// be all there are at a later time. Not kept until it is published.
    ///
    /// # Errors
    ///
    /// If there is none, or the signing fails.
    pub fn sign_again(&self, time_ms: u64) -> Result<State> {
        let last = self.published()?.ok_or(LogError::State("no state is published yet"))?;
        let time_ms = time_ms.max(last.time_ms);
        let tree = TreeWithTimestamp::from_hash_reader(last.size, &Hashes(&self.db), time_ms)?;
        let note = tree.sign(&self.origin, &[], &[&self.key.signer], &mut rand::rng()).map_err(|e| LogError::Sign(e.to_string()))?;
        Ok(State { size: last.size, time_ms, note })
    }

    /// The log as it stands, signed at `time_ms`, to ask a countersigner with.
    /// It is not kept, and no reader sees it.
    ///
    /// # Errors
    ///
    /// If the database or the signing fails.
    pub fn sign_to_ask(&self, time_ms: u64) -> Result<State> {
        let size = self.size()?;
        let tree = TreeWithTimestamp::from_hash_reader(size, &Hashes(&self.db), time_ms)?;
        let note = tree.sign(&self.origin, &[], &[&self.key.signer], &mut rand::rng()).map_err(|e| LogError::Sign(e.to_string()))?;
        Ok(State { size, time_ms, note })
    }

    /// Takes the lines that this log lost, restored from a backup, from a
    /// gate's copy of it: the database at `copy`. Every line this log has
    /// must be in the copy, at its place. Returns the sizes before and after.
    ///
    /// # Errors
    ///
    /// If the copy cannot be read, is shorter, or is of another log; then
    /// nothing was taken.
    pub fn take_back(&mut self, copy: &Path) -> Result<(u64, u64)> {
        let copy = Connection::open_with_flags(copy, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let had = self.size()?;
        let mut lines = Vec::new();
        let mut placed = Vec::new();
        let mut st = copy.prepare("SELECT idx, line, placed_ms FROM lines ORDER BY idx")?;
        let mut rows = st.query([])?;
        let mut next = 0u64;
        while let Some(r) = rows.next()? {
            let line = Line::from_bytes(&r.get::<_, Vec<u8>>(1)?).ok_or(LogError::State("the copy holds something that is not a line"))?;
            if r.get::<_, i64>(0)? != int(next) {
                return Err(LogError::State("the copy lacks a line"));
            }
            if next < had {
                if self.line(next)? != Some(line) {
                    return Err(LogError::State("the copy is not of this log: a line differs"));
                }
            } else {
                lines.push(line);
                placed.push((int(next), r.get::<_, Option<i64>>(2)?));
            }
            next += 1;
        }
        if next < had {
            return Err(LogError::State("the copy is shorter than this log"));
        }
        self.append_placed(&lines, Some(&placed))?;
        Ok((had, next))
    }

    /// The tiles and entry bundles for the lines from `old` to `new`.
    fn write_tiles(&self, old: u64, new: u64) -> Result<()> {
        self.write_these(TlogTile::new_tiles(old, new))
    }

    /// Writes again what readers of the published state would not find: files
    /// a crash emptied, or that a restored copy lacks. Only lengths are
    /// looked at.
    fn mend_files(&self) -> Result<()> {
        let Some(state) = self.published()? else { return Ok(()) };
        let len = |path: &str| fs::metadata(self.dir.join(path)).map_or(0, |m| m.len());
        let wrong: Vec<TlogTile> = TlogTile::new_tiles(0, state.size)
            .into_iter()
            .filter(|t| {
                let width = u64::from(t.width());
                len(&t.path()) != width * 32 || (t.level() == 0 && len(&t.with_data_path(PathElem::Entries).path()) != width * (LINE_LEN as u64 + 2))
            })
            .collect();
        if !wrong.is_empty() {
            tracing::warn!(tiles = wrong.len(), "public files were missing or cut short; writing them again");
        }
        self.write_these(wrong)?;
        // A whole one may be of a later state than the database knows to be
        // published: that one stays.
        if fs::read(self.dir.join("checkpoint")).ok().is_none_or(|b| Note::from_bytes(&b).is_err()) {
            self.write_file("checkpoint", &state.note)?;
        }
        Ok(())
    }

    /// Removes partial tiles that a wider one replaced a while ago: there is
    /// one for every state, and nobody asks for them again.
    fn tidy(&self, size: u64) {
        let old = |t: Option<SystemTime>| t.and_then(|t| t.elapsed().ok()).is_some_and(|d| d > TIDY_AFTER);
        for level in 0..8u8 {
            let here = size >> (8 * u32::from(level));
            if here == 0 {
                break;
            }
            let at = here >> 8;
            for index in [Some(at), at.checked_sub(1)].into_iter().flatten() {
                let tile = TlogTile::new(level, index, TlogTile::FULL_WIDTH, None);
                let mut paths = vec![tile.path()];
                if level == 0 {
                    paths.push(tile.with_data_path(PathElem::Entries).path());
                }
                for path in paths {
                    let full = self.dir.join(path);
                    let dir = PathBuf::from(format!("{}.p", full.display()));
                    let Ok(files) = fs::read_dir(&dir) else { continue };
                    let mut partial: Vec<(u32, PathBuf, Option<SystemTime>)> = files.flatten().filter_map(|f| Some((f.file_name().to_str()?.parse().ok()?, f.path(), f.metadata().and_then(|m| m.modified()).ok()))).collect();
                    partial.sort_by_key(|p| std::cmp::Reverse(p.0));
                    let mut replaced = old(fs::metadata(&full).and_then(|m| m.modified()).ok());
                    for (width, path, written) in partial {
                        // What the published state is read with stays.
                        let needed = index == at && u64::from(width) >= here & 0xff;
                        if replaced && !needed {
                            let _ = fs::remove_file(path);
                        }
                        replaced |= old(written);
                    }
                    let _ = fs::remove_dir(dir); // only if it is empty
                }
            }
        }
    }

    fn write_these(&self, tiles: impl IntoIterator<Item = TlogTile>) -> Result<()> {
        for tile in tiles {
            let data = tile.read_data(&Hashes(&self.db))?;
            self.write_file(&tile.path(), &data)?;
            if tile.level() == 0 {
                let first = tile.level_index() << TlogTile::HEIGHT;
                let mut bundle = Vec::with_capacity(tile.width() as usize * (LINE_LEN + 2));
                let mut st = self.db.prepare_cached("SELECT line FROM lines WHERE idx >= ?1 AND idx < ?2 ORDER BY idx")?;
                let rows = st.query_map(params![int(first), int(first + u64::from(tile.width()))], |r| r.get::<_, Vec<u8>>(0))?;
                for line in rows {
                    let line = line?;
                    bundle.extend_from_slice(&(line.len() as u16).to_be_bytes());
                    bundle.extend_from_slice(&line);
                }
                self.write_file(&tile.with_data_path(PathElem::Entries).path(), &bundle)?;
            }
        }
        Ok(())
    }

    /// Writes a public file whole or not at all, and to the disk before it
    /// says so: a state that readers saw must have its tiles after a crash.
    fn write_file(&self, path: &str, data: &[u8]) -> Result<()> {
        let to = self.dir.join(path);
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = to.with_extension("tmp");
        let mut file = fs::File::create(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        fs::rename(&tmp, &to)?;
        #[cfg(unix)]
        if let Some(parent) = to.parent() {
            fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    }

    /// The proof that the state of size `new` extends the state of size
    /// `old`, as a countersigner asks for it.
    ///
    /// # Errors
    ///
    /// If the sizes are not states of this log, or the database fails.
    pub fn consistency(&self, old: u64, new: u64) -> Result<Vec<Hash>> {
        if old == 0 || old == new {
            return Ok(Vec::new());
        }
        Ok(consistency_proof(new, old, &Hashes(&self.db))?)
    }

    /// Makes the signed state of `size`, with the countersignatures given,
    /// the one readers see.
    ///
    /// # Errors
    ///
    /// If there is no such signed state, or it is older than the one already
    /// published.
    pub fn publish(&mut self, size: u64, countersignatures: &[NoteSignature]) -> Result<State> {
        let (time_ms, note): (i64, Vec<u8>) = self
            .db
            .query_row("SELECT time_ms, note FROM states WHERE size = ?1", params![int(size)], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?
            .ok_or(LogError::State("no signed state of that size"))?;
        self.publish_state(&State { size, time_ms: time_ms as u64, note }, countersignatures)
    }

    /// As [`Self::publish`], for a state in hand ([`Self::sign_again`]).
    ///
    /// # Errors
    ///
    /// As [`Self::publish`].
    pub fn publish_state(&mut self, state: &State, countersignatures: &[NoteSignature]) -> Result<State> {
        let (size, time_ms, note) = (state.size, state.time_ms, &state.note);
        if self.published()?.is_some_and(|p| p.size > size) {
            return Err(LogError::State("a later state is already published"));
        }
        let signed = Note::from_bytes(note).map_err(|e| LogError::Sign(e.to_string()))?;
        let mut sigs = signed.signatures().to_vec();
        for c in countersignatures {
            if !sigs.iter().any(|s| s.id() == c.id() && s.name() == c.name()) {
                sigs.push(c.clone());
            }
        }
        let note = Note::new(signed.text(), &sigs).map_err(|e| LogError::Sign(e.to_string()))?.to_bytes();
        // The file first: a state counts as published only once readers can
        // see it, and one that is not is tried again.
        self.write_file("checkpoint", &note)?;
        self.db.execute("UPDATE states SET note = ?2, time_ms = ?3, published = 1 WHERE size = ?1", params![int(size), note, int(time_ms)])?;
        self.tidy(size);
        Ok(State { size, time_ms, note })
    }

    /// A receipt for the line at `index`, against the published state.
    ///
    /// # Errors
    ///
    /// If no published state includes the line yet.
    pub fn receipt(&self, index: u64) -> Result<Receipt> {
        let state = self.published()?.filter(|s| index < s.size).ok_or(LogError::State("no published state includes that line yet"))?;
        let line = self.line(index)?.ok_or(LogError::State("no such line"))?;
        let proof = inclusion_proof(state.size, index, &Hashes(&self.db))?;
        Ok(Receipt {
            index,
            line: BASE64_STANDARD.encode(line.to_bytes()),
            proof: proof.iter().map(|h| BASE64_STANDARD.encode(h.0)).collect(),
            checkpoint: String::from_utf8(state.note).map_err(|_| LogError::State("the published state is not text"))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use record_core::keys::key;
    use record_core::{ReceiptError, Trust};
    use tlog_checkpoint::{CheckpointSigner, CheckpointText};
    use tlog_core::{record_hash, verify_consistency_proof};

    fn line(n: u64) -> Line {
        let mut tag = [0u8; 32];
        tag[..8].copy_from_slice(&n.to_be_bytes());
        Line { kind: Kind::Entry, time_ms: 1_797_541_860_000 + n, tag, hash: [n as u8; 32] }
    }

    fn open(dir: &Path) -> Log {
        Log::open(&dir.join("log.sqlite"), &dir.join("public"), key("record.test/log", &[1; 32]).unwrap()).unwrap()
    }

    /// The other signer's signature on a state, as a witness would return it.
    fn countersign(k: &Key, state: &State) -> NoteSignature {
        let note = Note::from_bytes(&state.note).unwrap();
        let text = CheckpointText::from_bytes(note.text()).unwrap();
        k.signer.sign(state.time_ms + 5, &text).unwrap()
    }

    #[test]
    fn a_line_has_a_receipt_once_its_state_is_published_and_anyone_can_check_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = open(dir.path());
        let witness = key("witness.test/w", &[2; 32]).unwrap();
        let trust = Trust::new(log.verifier_key(), &[&witness.verifier_key]).unwrap();

        assert_eq!(log.append(&(0..3).map(line).collect::<Vec<_>>()).unwrap(), 0);
        let state = log.sign_state(1_797_541_861_000).unwrap();
        assert_eq!(state.size, 3);
        // Signed but not published: no receipt yet.
        assert!(matches!(log.receipt(1), Err(LogError::State(_))));

        log.publish(3, &[countersign(&witness, &state)]).unwrap();
        let r = log.receipt(1).unwrap();
        let v = trust.verify(&r).unwrap();
        assert_eq!((v.index, v.line, v.state_size), (1, line(1), 3));
        assert_eq!(v.signed_at.len(), 2, "the log and the witness");
        assert_eq!(fs::read(dir.path().join("public/checkpoint")).unwrap(), log.published().unwrap().unwrap().note);

        // The same receipt as JSON, changed by one byte of the line, fails.
        let mut bad = r.clone();
        bad.line = BASE64_STANDARD.encode(line(2).to_bytes());
        assert!(matches!(trust.verify(&bad), Err(ReceiptError::Proof(_))));
        bad = r.clone();
        bad.index = 2;
        assert!(matches!(trust.verify(&bad), Err(ReceiptError::Proof(_))));
    }

    #[test]
    fn a_receipt_without_a_required_countersignature_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = open(dir.path());
        let (witness, gate) = (key("witness.test/w", &[2; 32]).unwrap(), key("gate.test/g", &[3; 32]).unwrap());
        log.append(&[line(0)]).unwrap();
        let state = log.sign_state(1_797_541_861_000).unwrap();
        log.publish(1, &[countersign(&witness, &state)]).unwrap();
        let r = log.receipt(0).unwrap();

        assert!(Trust::new(log.verifier_key(), &[&witness.verifier_key]).unwrap().verify(&r).is_ok());
        let both = Trust::new(log.verifier_key(), &[&witness.verifier_key, &gate.verifier_key]).unwrap();
        assert!(matches!(both.verify(&r), Err(ReceiptError::Unsigned(who)) if who == "gate.test/g"));
        // Another log's key does not accept it either.
        let other = key("record.test/log", &[9; 32]).unwrap();
        assert!(Trust::new(&other.verifier_key, &[]).unwrap().verify(&r).is_err());
    }

    #[test]
    fn each_state_extends_the_last_and_the_tiles_hold_the_tree() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = open(dir.path());
        let trust = Trust::new(log.verifier_key(), &[]).unwrap();
        let mut last: Option<(u64, Hash)> = None;
        let mut n = 0;
        // Past one full tile (256 lines) and into the next.
        for batch in [1u64, 2, 250, 3, 300, 44] {
            log.append(&(n..n + batch).map(line).collect::<Vec<_>>()).unwrap();
            n += batch;
            let state = log.sign_state(1_797_541_861_000 + n).unwrap();
            let (text, _) = trust.open_state(&state.note).unwrap();
            assert_eq!(text.size(), n);
            if let Some((old, old_hash)) = last {
                verify_consistency_proof(&log.consistency(old, n).unwrap(), n, *text.hash(), old, old_hash).unwrap();
            }
            last = Some((n, *text.hash()));
            log.publish(n, &[]).unwrap();
            for i in [0, n / 2, n - 1] {
                trust.verify(&log.receipt(i).unwrap()).unwrap();
            }
        }
        assert_eq!(n, 600);

        // The first full tile is the leaf hashes of lines 0..256; its bundle is those lines.
        let tile = fs::read(dir.path().join("public/tile/0/000")).unwrap();
        assert_eq!(tile.len(), 256 * 32);
        assert_eq!(&tile[32 * 5..32 * 6], &record_hash(&line(5).to_bytes()).0);
        let bundle = fs::read(dir.path().join("public/tile/entries/000")).unwrap();
        assert_eq!(bundle.len(), 256 * (2 + LINE_LEN));
        assert_eq!(&bundle[..2], &(LINE_LEN as u16).to_be_bytes());
        assert_eq!(Line::from_bytes(&bundle[2..2 + LINE_LEN]), Some(line(0)));
        // The second level-0 tile is partial: 600 - 512 = 88 lines in the third.
        assert!(dir.path().join("public/tile/0/002.p/88").exists());
        assert!(dir.path().join("public/tile/1/000.p/2").exists());
    }

    #[test]
    fn the_log_reopens_where_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let trust;
        {
            let mut log = open(dir.path());
            trust = Trust::new(log.verifier_key(), &[]).unwrap();
            log.append(&(0..5).map(line).collect::<Vec<_>>()).unwrap();
            log.sign_state(1_797_541_861_000).unwrap();
            log.publish(5, &[]).unwrap();
            log.append(&[line(5)]).unwrap();
        }
        let mut log = open(dir.path());
        assert_eq!(log.size().unwrap(), 6);
        assert_eq!(log.published().unwrap().unwrap().size, 5);
        trust.verify(&log.receipt(4).unwrap()).unwrap();
        // Nothing new: the same state, not a second signature.
        let again = log.sign_state(1_797_541_862_000).unwrap();
        assert_eq!(again.size, 6);
        assert_eq!(log.sign_state(1_797_541_863_000).unwrap(), again);
    }

    /// AUDIT-2026-12: what a crash emptied or a restored copy lacks is there
    /// again after a start.
    #[test]
    fn public_files_that_were_lost_are_written_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = open(dir.path());
        log.append(&(0..300).map(line).collect::<Vec<_>>()).unwrap();
        let size = log.sign_state(9000).unwrap().size;
        log.publish(size, &[]).unwrap();
        let public = log.dir.clone();
        let files = ["checkpoint", "tile/0/000", "tile/entries/000", "tile/0/001.p/44", "tile/entries/001.p/44", "tile/1/000.p/1"];
        let whole: Vec<_> = files.iter().map(|f| fs::read(public.join(f)).unwrap()).collect();
        drop(log);
        fs::write(public.join("checkpoint"), b"").unwrap();
        fs::write(public.join("tile/0/000"), b"").unwrap();
        fs::write(public.join("tile/entries/000"), &whole[2][..100]).unwrap();
        fs::remove_file(public.join("tile/entries/001.p/44")).unwrap();
        fs::remove_dir_all(public.join("tile/1")).unwrap();
        let log = open(dir.path());
        for (f, was) in files.iter().zip(&whole) {
            assert!(fs::read(public.join(f)).unwrap() == *was, "{f}");
        }
        assert!(log.receipt(7).is_ok());
    }


    /// AUDIT-2026-12: the past cannot be changed, not even by mistake: the
    /// database refuses it.
    #[test]
    fn what_is_in_the_log_stays_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = open(dir.path());
        log.only_grows().unwrap();
        log.append(&[line(0), line(1)]).unwrap();
        log.sign_state(9000).unwrap();
        for sql in ["DELETE FROM lines", "UPDATE lines SET line = x'00' WHERE idx = 0", "UPDATE lines SET idx = 7 WHERE idx = 1", "INSERT INTO lines (idx, line) VALUES (5, x'00')", "INSERT OR REPLACE INTO lines (idx, line) VALUES (0, x'00')", "DELETE FROM hashes", "UPDATE hashes SET hash = x'00'", "DELETE FROM states"] {
            assert!(log.db.execute_batch(sql).is_err(), "{sql}");
        }
        assert!(log.truncate(1).is_err());
        assert_eq!((log.size().unwrap(), log.line(0).unwrap()), (2, Some(line(0))));
        log.append(&[line(2)]).unwrap();
        // Also for whoever opens it from beside, and after a restart.
        drop(log);
        assert!(Connection::open(dir.path().join("log.sqlite")).unwrap().execute_batch("DELETE FROM lines WHERE idx = 2").is_err());
        assert_eq!(open(dir.path()).size().unwrap(), 3);
    }

    /// A gate signs only what was signed just now: a state left over from an
    /// outage is signed anew, a published one is not.
    #[test]
    fn a_state_nobody_published_is_signed_anew() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = open(dir.path());
        log.append(&[line(0)]).unwrap();
        let start = line(0).time_ms;
        let at = |log: &mut Log, t| log.sign_state(start + t).unwrap().time_ms - start;
        assert_eq!([at(&mut log, 100_000), at(&mut log, 130_000), at(&mut log, 200_000)], [100_000, 100_000, 200_000]);
        log.publish(1, &[]).unwrap();
        assert_eq!(at(&mut log, 900_000), 200_000);
        // Never dated before what it holds, whatever the clock says.
        log.append(&[Line { kind: Kind::Entry, time_ms: start + 950_000, ..line(1) }]).unwrap();
        assert_eq!(at(&mut log, 5), 950_000);
    }

    #[test]
    fn a_receipt_for_a_line_dated_ahead_does_not_check() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = open(dir.path());
        let witness = key("witness.test/w", &[2; 32]).unwrap();
        let month = 30 * 24 * 3600_000;
        log.append(&[Line { kind: Kind::Entry, ..line(0) }, Line { kind: Kind::Entry, time_ms: line(0).time_ms + month, ..line(1) }]).unwrap();
        let state = log.sign_state(line(0).time_ms).unwrap();
        // The log dates its state by its own line; the witness by its clock.
        let sig = countersign(&witness, &State { time_ms: line(0).time_ms, ..state });
        log.publish(2, &[sig]).unwrap();
        let trust = Trust::new(log.verifier_key(), &[&witness.verifier_key]).unwrap();
        assert!(trust.verify(&log.receipt(0).unwrap()).is_ok());
        assert!(matches!(trust.verify(&log.receipt(1).unwrap()), Err(record_core::ReceiptError::Time(who)) if who == "witness.test/w"));
    }

    /// AUDIT-2026-12: every state leaves its own partial tiles, which would
    /// fill the disk. Those long replaced go; what the state needs stays.
    #[test]
    fn partial_tiles_that_were_replaced_go_after_a_while() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = open(dir.path());
        let one_more = |log: &mut Log, n: u64| {
            log.append(&[line(n)]).unwrap();
            log.sign_state(9000 + n).unwrap();
            log.publish(n + 1, &[]).unwrap();
        };
        let widths = |log: &Log, d: &str| fs::read_dir(log.dir.join(d)).map_or(0, |f| f.count());
        for n in 0..100 {
            one_more(&mut log, n);
        }
        assert_eq!((widths(&log, "tile/0/000.p"), widths(&log, "tile/entries/000.p")), (100, 100));
        let age = |log: &Log| {
            for d in ["tile/0/000.p", "tile/entries/000.p"] {
                for f in fs::read_dir(log.dir.join(d)).into_iter().flatten().flatten() {
                    fs::File::options().write(true).open(f.path()).unwrap().set_modified(SystemTime::now() - Duration::from_secs(3600)).unwrap();
                }
            }
        };
        age(&log);
        one_more(&mut log, 100);
        // The new one, and the one it has only just replaced.
        assert_eq!((widths(&log, "tile/0/000.p"), widths(&log, "tile/entries/000.p")), (2, 2));
        assert!(log.dir.join("tile/0/000.p/101").exists());
        for n in 101..300 {
            one_more(&mut log, n);
        }
        assert!(log.dir.join("tile/0/000").exists());
        fs::File::options().write(true).open(log.dir.join("tile/0/000")).unwrap().set_modified(SystemTime::now() - Duration::from_secs(3600)).unwrap();
        one_more(&mut log, 300);
        assert!(!log.dir.join("tile/0/000.p").exists());
        assert!(log.dir.join("tile/0/001.p/45").exists());
        assert!(log.receipt(3).is_ok() && log.receipt(300).is_ok());
    }
}
