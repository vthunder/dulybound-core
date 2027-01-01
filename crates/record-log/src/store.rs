//! The store: what the log's lines stand for (docs/design.md, "The store").
//!
//! For each deal: its key, its signed entries with their places in the log,
//! its state, who may read it, and its content. None of it is public; all of
//! it can be checked against the log by whoever holds the deal's key.

use std::path::Path;

use record_core::deal::{Deal, KEPT_UNCHARGED_MS};
use rusqlite::{named_params, params, Connection, OptionalExtension};

use crate::signed::{mark, Signed};

pub type Result<T> = std::result::Result<T, rusqlite::Error>;

pub struct Store {
    db: Connection,
}

/// An entry as stored. `index` and `time_ms` are its line's, absent while
/// the log has not answered.
#[derive(Debug, Clone)]
pub struct Stored {
    pub n: u64,
    pub index: Option<u64>,
    pub time_ms: Option<u64>,
    pub signed: Vec<u8>,
    /// The person the writer acted for.
    pub person: String,
    /// The entry's private half, if it has one, canonical JSON.
    pub private: Option<String>,
}

/// An entry the record serves to anyone.
#[derive(Debug, Clone)]
pub struct PublicEntry {
    pub index: u64,
    pub time_ms: u64,
    pub signed: Vec<u8>,
}

/// What the record has for a place in the log, for anyone asking.
#[derive(Debug, Clone)]
pub enum Place {
    Public(PublicEntry),
    /// A public entry of an identity that was retired.
    Withdrawn,
    /// A private entry, a stamped line, or nothing.
    NotPublic,
}

/// An entry handed to the log whose line the store has not heard of.
#[derive(Debug, Clone)]
pub struct Pending {
    pub deal: String,
    pub n: u64,
    pub signed: Vec<u8>,
    pub person: String,
    pub private: Option<String>,
    pub key: [u8; 32],
}

/// An entry about to be handed to the log.
pub struct New<'a> {
    pub signed: &'a [u8],
    pub person: &'a str,
    pub private: Option<&'a str>,
    pub public: bool,
    /// Its presentation's mark (see [`crate::signed::mark`]).
    pub mark: [u8; 32],
}

/// Who asks: the identity that acts, and the person it acts for.
#[derive(Debug, Clone, Copy)]
pub struct Caller<'a> {
    pub actor: &'a str,
    pub person: &'a str,
}

/// Whether the caller (`:actor` acting for `:person`) may read the deal of a row `m`
/// of `members`: as the person, or as an agent named in it. An agent that has
/// written in the deal is in it for the person it acted for then, and for
/// nobody else: one whose person cut it off does not come back under another's
/// grant.
const MAY_READ: &str = "(m.who = :person OR (m.who = :actor AND NOT EXISTS (SELECT 1 FROM acting a WHERE a.deal = m.deal AND a.actor = :actor AND a.person <> :person)))";

/// What a person's proposals come to ([`Store::opened_by`]).
#[derive(Debug, Clone, Copy)]
pub struct Opened {
    pub since: u64,
    pub stand: u64,
    pub to: u64,
}

/// Content a person put somewhere: how many pieces, and their bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Weight {
    pub pieces: u64,
    pub bytes: u64,
}

/// The most of each sort of deal in one list ([`Store::deals_of`]).
#[derive(Debug, Clone, Copy)]
pub struct Most {
    pub under_way: u64,
    /// Offers others made, and apart from them deals that are over.
    pub others: u64,
}

#[derive(Debug, Clone)]
pub struct Listed {
    pub deal: String,
    pub state: Deal,
    pub updated_ms: u64,
}

/// The rows of one answer: up to `limit`, and none after the one that brings
/// them to `bytes`. Says whether there may be more.
fn page<T>(rows: impl Iterator<Item = Result<T>>, limit: u64, bytes: usize, weighs: impl Fn(&T) -> usize) -> Result<(Vec<T>, bool)> {
    let (mut out, mut sum) = (Vec::new(), 0);
    for row in rows {
        let row = row?;
        sum += weighs(&row);
        out.push(row);
        if sum >= bytes || out.len() as u64 >= limit {
            return Ok((out, true));
        }
    }
    Ok((out, false))
}

fn int(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

impl Store {
    /// # Errors
    ///
    /// If the database cannot be opened.
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open(path)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "synchronous", "FULL")?;
        // What is deleted is overwritten, not only unlinked.
        db.pragma_update(None, "secure_delete", "ON")?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS deals (
               id TEXT PRIMARY KEY,
               key BLOB NOT NULL,
               state TEXT,
               updated_ms INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS entries (
               deal TEXT NOT NULL,
               n INTEGER NOT NULL,
               idx INTEGER,
               time_ms INTEGER,
               signed BLOB NOT NULL,
               person TEXT NOT NULL,
               PRIMARY KEY (deal, n)
             );
             CREATE TABLE IF NOT EXISTS members (
               deal TEXT NOT NULL,
               who TEXT NOT NULL,
               PRIMARY KEY (deal, who)
             );
             CREATE INDEX IF NOT EXISTS members_who ON members (who);
             -- Whom each writer acted for in a deal, by its first entry there.
             CREATE TABLE IF NOT EXISTS acting (
               deal TEXT NOT NULL,
               actor TEXT NOT NULL,
               person TEXT NOT NULL,
               PRIMARY KEY (deal, actor)
             );
             CREATE TABLE IF NOT EXISTS content (
               deal TEXT NOT NULL,
               hash TEXT NOT NULL,
               bytes BLOB NOT NULL,
               by TEXT NOT NULL,
               PRIMARY KEY (deal, hash)
             );
             -- Everyone who put a piece of content there, and whom they acted for:
             -- it goes when the last of them takes it back.
             CREATE TABLE IF NOT EXISTS putters (
               deal TEXT NOT NULL,
               hash TEXT NOT NULL,
               by TEXT NOT NULL,
               person TEXT NOT NULL,
               PRIMARY KEY (deal, hash, by)
             ) WITHOUT ROWID;
             -- Adjudicators that were replaced: the deal as it was at entry `n`,
             -- which is the last they may read.
             CREATE TABLE IF NOT EXISTS departed (
               deal TEXT NOT NULL,
               who TEXT NOT NULL,
               n INTEGER NOT NULL,
               state TEXT NOT NULL,
               PRIMARY KEY (deal, who)
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS spent (mark BLOB PRIMARY KEY) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS retired (who TEXT PRIMARY KEY);
             CREATE TABLE IF NOT EXISTS withdrawn (deal TEXT PRIMARY KEY);
             -- Deals whose private data was deleted. Their ids are not used again.
             CREATE TABLE IF NOT EXISTS gone (deal TEXT PRIMARY KEY, at_ms INTEGER NOT NULL) WITHOUT ROWID;",
        )?;
        // Added after the first deals were written.
        for (column, kind) in [("private", "TEXT"), ("public", "INTEGER NOT NULL DEFAULT 0")] {
            let there: bool = db.query_row("SELECT EXISTS (SELECT 1 FROM pragma_table_info('entries') WHERE name = ?1)", params![column], |r| r.get(0))?;
            if !there {
                db.execute_batch(&format!("ALTER TABLE entries ADD COLUMN {column} {kind}"))?;
            }
        }
        db.execute_batch("CREATE INDEX IF NOT EXISTS entries_idx ON entries (idx); CREATE INDEX IF NOT EXISTS entries_public ON entries (idx) WHERE public = 1;
             CREATE INDEX IF NOT EXISTS entries_opened ON entries (person, time_ms) WHERE n = 0;
             CREATE INDEX IF NOT EXISTS putters_person ON putters (person);")?;
        // Deals from before `acting`: from their entries, first to last.
        let unknown = {
            let mut st = db.prepare("SELECT deal, signed, person FROM entries e WHERE idx IS NOT NULL AND NOT EXISTS (SELECT 1 FROM acting a WHERE a.deal = e.deal) ORDER BY deal, n")?;
            let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, String>(2)?)))?;
            rows.collect::<Result<Vec<_>>>()?
        };
        for (deal, signed, person) in unknown {
            if let Some(entry) = serde_json::from_slice::<record_core::signed::Signed>(&signed).ok().and_then(|s| s.entry().ok()) {
                db.execute("INSERT OR IGNORE INTO acting (deal, actor, person) VALUES (?1, ?2, ?3)", params![deal, entry.by, person])?;
            }
        }
        // Content from before `putters`.
        db.execute(
            "INSERT INTO putters (deal, hash, by, person)
             SELECT c.deal, c.hash, c.by, COALESCE((SELECT person FROM acting a WHERE a.deal = c.deal AND a.actor = c.by), c.by) FROM content c
             WHERE NOT EXISTS (SELECT 1 FROM putters p WHERE p.deal = c.deal AND p.hash = c.hash)",
            [],
        )?;
        // An entry that has its place in the log stays as it is, whatever
        // the code above does. Only of a deal that is gone may private ones
        // go, and public ones lose their private halves.
        db.execute_batch(
            "DROP TRIGGER IF EXISTS entries_stay;
             DROP TRIGGER IF EXISTS entries_same;
             CREATE TRIGGER entries_stay BEFORE DELETE ON entries WHEN OLD.idx IS NOT NULL AND (OLD.public = 1 OR NOT EXISTS (SELECT 1 FROM gone WHERE deal = OLD.deal)) BEGIN SELECT RAISE(ABORT, 'a placed entry stays'); END;
             CREATE TRIGGER entries_same BEFORE UPDATE OF deal, n, signed, person, private, public ON entries
               WHEN NOT (NEW.private IS NULL AND NEW.deal = OLD.deal AND NEW.n = OLD.n AND NEW.signed = OLD.signed AND NEW.person = OLD.person AND NEW.public = OLD.public AND EXISTS (SELECT 1 FROM gone WHERE deal = OLD.deal))
               BEGIN SELECT RAISE(ABORT, 'an entry never changes'); END;
             CREATE TRIGGER IF NOT EXISTS entries_place BEFORE UPDATE OF idx, time_ms ON entries WHEN OLD.idx IS NOT NULL AND (NEW.idx IS NOT OLD.idx OR NEW.time_ms IS NOT OLD.time_ms) BEGIN SELECT RAISE(ABORT, 'a placed entry keeps its place'); END;",
        )?;
        Ok(Self { db })
    }

    /// A deal's key and state. A deal whose proposal has no place yet has a
    /// key and no state.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn deal(&self, id: &str) -> Result<Option<([u8; 32], Option<Deal>)>> {
        let row: Option<(Vec<u8>, Option<String>)> = self.db.query_row("SELECT key, state FROM deals WHERE id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
        Ok(row.and_then(|(key, state)| Some((key.try_into().ok()?, state.and_then(|s| serde_json::from_str(&s).ok())))))
    }

    /// Keeps an entry before it is handed to the log. With a proposal, the
    /// deal's key comes too. The marks of the presentations in it are spent
    /// from now on: others are about to read them.
    ///
    /// # Errors
    ///
    /// If the place in the deal is taken.
    pub fn keep(&mut self, deal: &str, n: u64, new: &New<'_>, key: Option<&[u8; 32]>) -> Result<()> {
        let tx = self.db.transaction()?;
        if let Some(key) = key {
            tx.execute("INSERT INTO deals (id, key) VALUES (?1, ?2)", params![deal, key.as_slice()])?;
        }
        tx.execute("INSERT INTO entries (deal, n, signed, person, private, public) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![deal, int(n), new.signed, new.person, new.private, new.public])?;
        tx.execute("INSERT OR IGNORE INTO spent (mark) VALUES (?1)", params![new.mark.as_slice()])?;
        tx.commit()
    }

    /// Forgets an entry the log refused (and its deal, if it was the
    /// proposal).
    ///
    /// # Errors
    ///
    /// If the database cannot be written.
    pub fn forget(&mut self, deal: &str, n: u64) -> Result<()> {
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM entries WHERE deal = ?1 AND n = ?2 AND idx IS NULL", params![deal, int(n)])?;
        if n == 0 {
            tx.execute("DELETE FROM deals WHERE id = ?1 AND state IS NULL", params![deal])?;
        }
        tx.commit()
    }

    /// Records the place the log gave an entry, the deal's state after it,
    /// who may read the deal, and for whom the entry's writer acts in it.
    ///
    /// # Errors
    ///
    /// If the database cannot be written.
    pub fn placed(&mut self, deal: &str, n: u64, index: u64, time_ms: u64, state: &Deal, members: &[&str], (actor, person): (&str, &str)) -> Result<()> {
        let tx = self.db.transaction()?;
        tx.execute("UPDATE entries SET idx = ?3, time_ms = ?4 WHERE deal = ?1 AND n = ?2", params![deal, int(n), int(index), int(time_ms)])?;
        tx.execute("UPDATE deals SET state = ?2, updated_ms = ?3 WHERE id = ?1", params![deal, serde_json::to_string(state).expect("a deal is JSON"), int(time_ms)])?;
        for who in members {
            tx.execute("INSERT OR IGNORE INTO members (deal, who) VALUES (?1, ?2)", params![deal, who])?;
        }
        tx.execute("INSERT OR IGNORE INTO acting (deal, actor, person) VALUES (?1, ?2, ?3)", params![deal, actor, person])?;
        tx.commit()
    }

    /// The adjudicator `old` was replaced by entry `n`, which left `state`:
    /// it, and whoever it acts for, reads the deal up to there and nothing
    /// later. Whoever is still in the deal some other way goes on reading.
    ///
    /// # Errors
    ///
    /// If the database cannot be written.
    pub fn replaced(&mut self, deal: &str, old: &str, n: u64, state: &Deal) -> Result<()> {
        let text = serde_json::to_string(state).expect("a deal is JSON");
        let tx = self.db.transaction()?;
        let t = &state.terms;
        let named = [&t.proposer, &t.acceptor, &t.paymaster, &state.adjudicator];
        let acting: Vec<(String, String)> = {
            let mut st = tx.prepare_cached("SELECT actor, person FROM acting WHERE deal = ?1")?;
            st.query_map(params![deal], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_>>()?
        };
        let stays = |who: &str| named.iter().any(|w| *w == who) || acting.iter().any(|(a, p)| p == who && named.contains(&a));
        for who in std::iter::once(old).chain(acting.iter().filter(|(a, _)| a == old).map(|(_, p)| p.as_str())).filter(|w| !stays(w)) {
            tx.execute("INSERT OR REPLACE INTO departed (deal, who, n, state) VALUES (?1, ?2, ?3, ?4)", params![deal, who, int(n), text])?;
        }
        // The new one may have been here before.
        for who in std::iter::once(&state.adjudicator).chain(acting.iter().filter(|(a, _)| *a == state.adjudicator).map(|(_, p)| p)) {
            tx.execute("DELETE FROM departed WHERE deal = ?1 AND who = ?2", params![deal, who])?;
        }
        tx.commit()
    }

    /// For a member that was replaced: the last entry it may read, and the
    /// deal as it was then. `None` for one that is still in the deal.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn departed(&self, deal: &str, who: Caller<'_>) -> Result<Option<(u64, Deal)>> {
        let mut st = self.db.prepare_cached(&format!(
            "SELECT d.n, d.state FROM members m LEFT JOIN departed d ON d.deal = m.deal AND d.who = m.who WHERE m.deal = :deal AND {MAY_READ} ORDER BY d.n IS NOT NULL, d.n DESC LIMIT 1"
        ))?;
        let found: Option<(Option<i64>, Option<String>)> = st.query_row(named_params! { ":deal": deal, ":actor": who.actor, ":person": who.person }, |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
        Ok(match found {
            Some((Some(n), Some(state))) => serde_json::from_str(&state).ok().map(|s| (n as u64, s)),
            _ => None,
        })
    }

    /// The time of a deal's last placed entry.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn last_ms(&self, deal: &str) -> Result<u64> {
        self.db.query_row("SELECT COALESCE(MAX(time_ms), 0) FROM entries WHERE deal = ?1", params![deal], |r| r.get::<_, i64>(0)).map(|t| t as u64)
    }

    /// The deals whose private data was to be kept no longer than `now_ms`,
    /// the one that waited longest first.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn due(&self, now_ms: u64) -> Result<Vec<String>> {
        let mut st = self.db.prepare("SELECT id, state, updated_ms FROM deals WHERE state IS NOT NULL AND updated_ms < ?1")?;
        let rows = st.query_map(params![int(now_ms.saturating_sub(KEPT_UNCHARGED_MS))], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)? as u64)))?;
        let mut due = Vec::new();
        for row in rows {
            let (id, state, last_ms) = row?;
            if let Some(until) = serde_json::from_str::<Deal>(&state).ok().map(|s| s.kept_until_ms(last_ms)).filter(|t| *t <= now_ms) {
                due.push((until, id));
            }
        }
        due.sort_unstable();
        Ok(due.into_iter().map(|(_, id)| id).collect())
    }

    /// Whether the deal's private data was deleted.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn is_gone(&self, deal: &str) -> Result<bool> {
        self.db.query_row("SELECT EXISTS (SELECT 1 FROM gone WHERE deal = ?1)", params![deal], |r| r.get(0))
    }

    /// Deletes a deal's private data: its key, its state, its content, its
    /// private entries and the private halves of the public ones. The public
    /// entries stay, with who acted for whom in them. A deal with an entry
    /// that has no place yet is left alone; says whether it went.
    ///
    /// # Errors
    ///
    /// If the database cannot be written.
    pub fn let_go(&mut self, deal: &str, now_ms: u64) -> Result<bool> {
        let tx = self.db.transaction()?;
        if tx.query_row("SELECT EXISTS (SELECT 1 FROM entries WHERE deal = ?1 AND idx IS NULL)", params![deal], |r| r.get(0))? {
            return Ok(false);
        }
        tx.execute("INSERT OR IGNORE INTO gone (deal, at_ms) VALUES (?1, ?2)", params![deal, int(now_ms)])?;
        for sql in [
            "DELETE FROM entries WHERE deal = ?1 AND public = 0",
            "UPDATE entries SET private = NULL WHERE deal = ?1 AND private IS NOT NULL",
            "DELETE FROM content WHERE deal = ?1",
            "DELETE FROM putters WHERE deal = ?1",
            "DELETE FROM departed WHERE deal = ?1",
            "DELETE FROM members WHERE deal = ?1",
            "DELETE FROM acting WHERE deal = ?1 AND NOT EXISTS (SELECT 1 FROM entries e WHERE e.deal = ?1)",
            "DELETE FROM deals WHERE id = ?1",
        ] {
            tx.execute(sql, params![deal])?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// Cuts the write-ahead log, which holds what was deleted until then. If
    /// a reader is in the way now, a later write does it.
    pub fn cut(&self) {
        let _ = self.db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    }

    /// The public entries of the deals that are gone in which `who` acted, or
    /// somebody acted for it, with the identities that did.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn gone_with(&self, who: &str) -> Result<Vec<(String, String, Vec<u8>)>> {
        let mut st = self.db.prepare(
            "SELECT a.deal, a.actor, e.signed FROM acting a JOIN gone g ON g.deal = a.deal JOIN entries e ON e.deal = a.deal AND e.public = 1 WHERE ?1 IN (a.actor, a.person)",
        )?;
        st.query_map(params![who], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect()
    }

    /// Whether any deal names `who` as its paymaster or its adjudicator.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn is_service(&self, who: &str) -> Result<bool> {
        self.db.query_row("SELECT EXISTS (SELECT 1 FROM deals WHERE state IS NOT NULL AND ?1 IN (json_extract(state, '$.terms.paymaster'), json_extract(state, '$.adjudicator')))", params![who], |r| r.get(0))
    }

    /// Replaces a deal's state, when it changed with no new entry.
    ///
    /// # Errors
    ///
    /// If the database cannot be written.
    pub fn save_state(&mut self, deal: &str, state: &Deal) -> Result<()> {
        self.db.execute("UPDATE deals SET state = ?2 WHERE id = ?1", params![deal, serde_json::to_string(state).expect("a deal is JSON")]).map(|_| ())
    }

    /// A deal's placed entries after number `after` (all of them for `None`).
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn entries(&self, deal: &str, after: Option<u64>) -> Result<Vec<Stored>> {
        let mut st = self.db.prepare_cached("SELECT n, idx, time_ms, signed, person, private FROM entries WHERE deal = ?1 AND n >= ?2 AND idx IS NOT NULL ORDER BY n")?;
        let from = after.map_or(0, |a| a.saturating_add(1));
        let rows = st.query_map(params![deal, int(from)], |r| {
            Ok(Stored { n: r.get::<_, i64>(0)? as u64, index: r.get::<_, Option<i64>>(1)?.map(|i| i as u64), time_ms: r.get::<_, Option<i64>>(2)?.map(|i| i as u64), signed: r.get(3)?, person: r.get(4)?, private: r.get(5)? })
        })?;
        rows.collect()
    }

    /// Whether the deal already holds this entry on this assertion. The
    /// warrant and certificates beside the assertion are not under the entry's
    /// signature: whoever has read two entries by one key can swap them.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn repeats(&self, deal: &str, signed: &Signed) -> Result<bool> {
        let new = mark(&signed.presentation);
        let mut st = self.db.prepare_cached("SELECT signed FROM entries WHERE deal = ?1")?;
        let mut rows = st.query(params![deal])?;
        while let Some(r) = rows.next()? {
            let held = serde_json::from_slice::<Signed>(&r.get::<_, Vec<u8>>(0)?);
            if held.is_ok_and(|h| h.entry == signed.entry && mark(&h.presentation) == new) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// How many entries of this kind the deal holds by `by`.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn count_by(&self, deal: &str, by: &str, kind: record_core::deal::Kind) -> Result<usize> {
        let mut st = self.db.prepare_cached("SELECT signed FROM entries WHERE deal = ?1")?;
        let mut rows = st.query(params![deal])?;
        let mut n = 0;
        while let Some(r) = rows.next()? {
            let held = serde_json::from_slice::<Signed>(&r.get::<_, Vec<u8>>(0)?).ok().and_then(|s| s.entry().ok());
            n += usize::from(held.is_some_and(|e| e.by == by && e.kind == kind));
        }
        Ok(n)
    }

    /// What a person's proposals come to: how many since `since_ms`, how many
    /// offers stand at `now_ms`, and how many of those are to `to`.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn opened_by(&self, person: &str, to: &str, since_ms: u64, now_ms: u64) -> Result<Opened> {
        let since = self.db.query_row("SELECT COUNT(*) FROM entries WHERE n = 0 AND person = ?1 AND (time_ms >= ?2 OR time_ms IS NULL)", params![person, int(since_ms)], |r| r.get::<_, i64>(0))?;
        let (stand, to) = self.db.query_row(
            "SELECT COUNT(*), COALESCE(SUM(json_extract(d.state, '$.terms.acceptor') = ?2), 0) FROM entries e JOIN deals d ON d.id = e.deal
             WHERE e.n = 0 AND e.person = ?1 AND (d.state IS NULL OR (json_extract(d.state, '$.phase.phase') = 'proposed' AND json_extract(d.state, '$.terms.expires_at') >= ?3))",
            params![person, to, int(now_ms / 1000)],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )?;
        Ok(Opened { since: since as u64, stand: stand as u64, to: to as u64 })
    }

    /// Entries handed to the log whose lines the store has not heard of.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn pending(&self) -> Result<Vec<Pending>> {
        let mut st = self.db.prepare("SELECT e.deal, e.n, e.signed, e.person, d.key, e.private FROM entries e JOIN deals d ON d.id = e.deal WHERE e.idx IS NULL ORDER BY e.deal, e.n")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64, r.get::<_, Vec<u8>>(2)?, r.get::<_, String>(3)?, r.get::<_, Vec<u8>>(4)?, r.get::<_, Option<String>>(5)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (deal, n, signed, person, key, private) = row?;
            if let Ok(key) = key.try_into() {
                out.push(Pending { deal, n, signed, person, private, key });
            }
        }
        Ok(out)
    }

    /// Whether a presentation came in with an entry. Its readers have it, so
    /// it says nothing about who is asking.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn is_spent(&self, mark: &[u8; 32]) -> Result<bool> {
        self.db.query_row("SELECT EXISTS (SELECT 1 FROM spent WHERE mark = ?1)", params![mark.as_slice()], |r| r.get(0))
    }

    /// The public entries after `after` (from the first for `None`) with
    /// places below `below`, in the log's order, at most `limit`, and no more
    /// once they weigh `bytes`. Says whether it stopped short.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn public(&self, after: Option<u64>, below: u64, limit: u64, bytes: usize) -> Result<(Vec<PublicEntry>, bool)> {
        let mut st = self.db.prepare_cached(
            "SELECT idx, time_ms, signed FROM entries WHERE public = 1 AND idx >= ?1 AND idx < ?2 AND deal NOT IN (SELECT deal FROM withdrawn) ORDER BY idx LIMIT ?3",
        )?;
        let rows = st.query_map(params![int(after.map_or(0, |a| a.saturating_add(1))), int(below), int(limit)], |r| Ok(PublicEntry { index: r.get::<_, i64>(0)? as u64, time_ms: r.get::<_, i64>(1)? as u64, signed: r.get(2)? }))?;
        page(rows, limit, bytes, |e| e.signed.len())
    }

    /// Entries after `after` with places below `below`, in the log's order,
    /// of every deal `who` may read ([`MAY_READ`]), with the deal's key; at most
    /// `limit`, and no more once they weigh `bytes`. Says whether it stopped
    /// short.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    #[allow(clippy::type_complexity)]
    pub fn entries_for(&self, who: Caller<'_>, after: Option<u64>, below: u64, limit: u64, bytes: usize) -> Result<(Vec<(String, [u8; 32], Stored)>, bool)> {
        let mut st = self.db.prepare_cached(&format!(
            "SELECT e.deal, d.key, e.n, e.idx, e.time_ms, e.signed, e.person, e.private FROM entries e JOIN deals d ON d.id = e.deal
             WHERE e.idx >= :from AND e.idx < :below AND EXISTS (SELECT 1 FROM members m LEFT JOIN departed l ON l.deal = m.deal AND l.who = m.who WHERE m.deal = e.deal AND {MAY_READ} AND (l.n IS NULL OR e.n <= l.n)) ORDER BY e.idx LIMIT :limit",
        ))?;
        let rows = st.query_map(named_params! { ":from": int(after.map_or(0, |a| a.saturating_add(1))), ":below": int(below), ":limit": int(limit), ":actor": who.actor, ":person": who.person }, |r| {
            let key: Vec<u8> = r.get(1)?;
            let stored = Stored { n: r.get::<_, i64>(2)? as u64, index: r.get::<_, Option<i64>>(3)?.map(|i| i as u64), time_ms: r.get::<_, Option<i64>>(4)?.map(|i| i as u64), signed: r.get(5)?, person: r.get(6)?, private: r.get(7)? };
            Ok((r.get::<_, String>(0)?, key.try_into().unwrap_or_default(), stored))
        })?;
        page(rows, limit, bytes, |(_, _, e)| e.signed.len() + e.private.as_ref().map_or(0, String::len))
    }

    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn at(&self, index: u64) -> Result<Place> {
        let row: Option<(i64, Vec<u8>, bool)> = self
            .db
            .query_row("SELECT time_ms, signed, deal IN (SELECT deal FROM withdrawn) FROM entries WHERE idx = ?1 AND public = 1", params![int(index)], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?;
        Ok(match row {
            None => Place::NotPublic,
            Some((_, _, true)) => Place::Withdrawn,
            Some((time_ms, signed, false)) => Place::Public(PublicEntry { index, time_ms: time_ms as u64, signed }),
        })
    }

    /// Retires an identity: `deals` are those it was a party to, whose
    /// public entries are served no more.
    ///
    /// # Errors
    ///
    /// If the database cannot be written.
    pub fn retire(&mut self, who: &str, deals: &[String]) -> Result<()> {
        let tx = self.db.transaction()?;
        tx.execute("INSERT OR IGNORE INTO retired (who) VALUES (?1)", params![who])?;
        for deal in deals {
            tx.execute("INSERT OR IGNORE INTO withdrawn (deal) VALUES (?1)", params![deal])?;
        }
        tx.commit()
    }

    /// Takes a retirement back. `deals` are those the identity was a party
    /// to: they are served again, unless another party to them is retired
    /// (which the caller sees to by retiring those again).
    ///
    /// # Errors
    ///
    /// If the database cannot be written.
    pub fn unretire(&mut self, who: &str, deals: &[String]) -> Result<Vec<String>> {
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM retired WHERE who = ?1", params![who])?;
        for deal in deals {
            tx.execute("DELETE FROM withdrawn WHERE deal = ?1", params![deal])?;
        }
        let others = {
            let mut st = tx.prepare("SELECT who FROM retired")?;
            st.query_map([], |r| r.get(0))?.collect::<Result<_>>()?
        };
        tx.commit()?;
        Ok(others)
    }

    /// Whether any of `who` was retired.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn is_retired(&self, who: &[&str]) -> Result<bool> {
        for w in who {
            if self.db.query_row("SELECT EXISTS (SELECT 1 FROM retired WHERE who = ?1)", params![w], |r| r.get::<_, bool>(0))? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether `who` may read the deal ([`MAY_READ`]).
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn is_member(&self, deal: &str, who: Caller<'_>) -> Result<bool> {
        let mut st = self.db.prepare_cached(&format!("SELECT EXISTS (SELECT 1 FROM members m WHERE m.deal = :deal AND {MAY_READ})"))?;
        st.query_row(named_params! { ":deal": deal, ":actor": who.actor, ":person": who.person }, |r| r.get(0))
    }

    /// Whom `actor` acts for in the deal, if it has written in it.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn acts_for(&self, deal: &str, actor: &str) -> Result<Option<String>> {
        self.db.query_row("SELECT person FROM acting WHERE deal = ?1 AND actor = ?2", params![deal, actor], |r| r.get(0)).optional()
    }

    /// The deals `who` may read, latest first. Those under way, offers others
    /// made and nobody accepted, and deals that are over are counted apart:
    /// anyone can make any number of offers, and neither they nor old deals
    /// may push out one that waits for something. Says whether any were left
    /// out.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn deals_of(&self, who: Caller<'_>, most: Most, now_ms: u64) -> Result<(Vec<Listed>, bool)> {
        let mut out: Vec<Listed> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut more = false;
        // An offer that ran out, and an acceptance nobody approved for days,
        // say so in no entry.
        let mut st = self.db.prepare_cached(&format!(
            "SELECT id, state, updated_ms FROM (
               SELECT DISTINCT d.id, d.state, d.updated_ms, CASE
                 WHEN json_extract(d.state, '$.phase.phase') IN ('withdrawn', 'declined', 'ended') OR json_extract(d.state, '$.paid') IS NOT NULL OR json_extract(d.state, '$.settled')
                   OR (json_extract(d.state, '$.phase.phase') = 'proposed' AND json_extract(d.state, '$.terms.expires_at') < :now / 1000)
                   OR (json_extract(d.state, '$.phase.phase') = 'accepted' AND d.updated_ms < :now - 7 * 86400000) THEN 'over'
                 WHEN json_extract(d.state, '$.phase.phase') = 'proposed'
                   AND NOT EXISTS (SELECT 1 FROM entries e WHERE e.deal = d.id AND e.n = 0 AND (e.person IN (:actor, :person) OR json_extract(d.state, '$.terms.proposer') IN (:actor, :person))) THEN 'offer'
                 ELSE 'under_way' END AS sort
               FROM members m JOIN deals d ON d.id = m.deal WHERE {MAY_READ} AND d.state IS NOT NULL)
             WHERE sort = :sort ORDER BY updated_ms DESC LIMIT :limit",
        ))?;
        for (sort, limit) in [("under_way", most.under_way), ("offer", most.others), ("over", most.others)] {
            let rows = st.query_map(named_params! { ":sort": sort, ":now": int(now_ms), ":limit": int(limit.saturating_add(1)), ":actor": who.actor, ":person": who.person }, |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)? as u64)))?;
            for (n, row) in rows.enumerate() {
                let (deal, state, updated_ms) = row?;
                if n as u64 >= limit {
                    more = true;
                } else if let (true, Ok(state)) = (seen.insert(deal.clone()), serde_json::from_str(&state)) {
                    out.push(Listed { deal, state, updated_ms });
                }
            }
        }
        if self.db.query_row("SELECT EXISTS (SELECT 1 FROM departed WHERE who IN (?1, ?2))", params![who.actor, who.person], |r| r.get(0))? {
            for l in &mut out {
                if let Some((_, state)) = self.departed(&l.deal, who)? {
                    l.state = state;
                }
            }
        }
        out.sort_by(|a, b| b.updated_ms.cmp(&a.updated_ms));
        Ok((out, more))
    }

    /// What `person`, itself or through agents, put in a deal, or in all of
    /// them.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn weight(&self, person: &str, deal: Option<&str>) -> Result<Weight> {
        self.db
            .prepare_cached(
                "SELECT COUNT(*), COALESCE(SUM(length(c.bytes)), 0) FROM (SELECT DISTINCT deal, hash FROM putters WHERE person = ?1 AND (?2 IS NULL OR deal = ?2)) p
                 JOIN content c ON c.deal = p.deal AND c.hash = p.hash",
            )?
            .query_row(params![person, deal], |r| Ok(Weight { pieces: r.get::<_, i64>(0)? as u64, bytes: r.get::<_, i64>(1)? as u64 }))
    }

    /// Whether `person` has this piece there already.
    ///
    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn has_put(&self, deal: &str, hash: &str, person: &str) -> Result<bool> {
        self.db.query_row("SELECT EXISTS (SELECT 1 FROM putters WHERE deal = ?1 AND hash = ?2 AND person = ?3)", params![deal, hash, person], |r| r.get(0))
    }

    /// Keeps content under its hash, and who put it there for whom. The same
    /// content twice is kept once.
    ///
    /// # Errors
    ///
    /// If the database cannot be written.
    pub fn put_content(&mut self, deal: &str, hash: &str, bytes: &[u8], by: Caller<'_>) -> Result<()> {
        let tx = self.db.transaction()?;
        tx.execute("INSERT OR IGNORE INTO content (deal, hash, bytes, by) VALUES (?1, ?2, ?3, ?4)", params![deal, hash, bytes, by.actor])?;
        tx.execute("INSERT OR IGNORE INTO putters (deal, hash, by, person) VALUES (?1, ?2, ?3, ?4)", params![deal, hash, by.actor, by.person])?;
        tx.commit()
    }

    /// # Errors
    ///
    /// If the database cannot be read.
    pub fn content(&self, deal: &str, hash: &str) -> Result<Option<Vec<u8>>> {
        self.db.query_row("SELECT bytes FROM content WHERE deal = ?1 AND hash = ?2", params![deal, hash], |r| r.get(0)).optional()
    }

    /// Takes back what `who` put there, or what an agent acting for it did.
    /// The content goes with the last of those who put it there. The hash
    /// stays in the entry that names it. Says whether there was anything of
    /// `who`'s.
    ///
    /// # Errors
    ///
    /// If the database cannot be written.
    pub fn delete_content(&mut self, deal: &str, hash: &str, who: &str) -> Result<bool> {
        let tx = self.db.transaction()?;
        let theirs = tx.execute("DELETE FROM putters WHERE deal = ?1 AND hash = ?2 AND ?3 IN (by, person)", params![deal, hash, who])?;
        let gone = tx.execute("DELETE FROM content WHERE deal = ?1 AND hash = ?2 AND NOT EXISTS (SELECT 1 FROM putters p WHERE p.deal = ?1 AND p.hash = ?2)", params![deal, hash])?;
        tx.commit()?;
        if gone > 0 {
            self.cut();
        }
        Ok(theirs > 0)
    }
}
