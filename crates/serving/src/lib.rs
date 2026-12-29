//! What one caller may take of a service that others use too: how many
//! answers it has in the making at once, how many of its reads wait, and how
//! much disk is left for what matters most.

use std::collections::HashMap;
use std::hash::Hash;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::body::{Body, Bytes};
use axum::response::Response;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The most callers remembered before those with nothing under way are let go.
const KEPT: usize = 256;
/// An answer is handed on in pieces, so that it counts until it is taken.
const PIECE: usize = 64 * 1024;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Turns: each caller has so many answers in the making, or not yet taken, at
/// once. One more waits for its turn; other callers are not in its way.
pub struct Turns<K> {
    each: usize,
    of: Mutex<HashMap<K, Arc<Semaphore>>>,
}

impl<K: Eq + Hash> Turns<K> {
    #[must_use]
    pub fn new(each: usize) -> Self {
        Self { each: each.max(1), of: Mutex::default() }
    }

    pub async fn turn(&self, who: K) -> Option<OwnedSemaphorePermit> {
        let turns = {
            let mut of = lock(&self.of);
            if of.len() >= KEPT {
                of.retain(|_, t| Arc::strong_count(t) > 1);
            }
            of.entry(who).or_insert_with(|| Arc::new(Semaphore::new(self.each))).clone()
        };
        turns.acquire_owned().await.ok()
    }
}

/// Sends an answer, and gives the turn back once it was taken (or its caller
/// went away).
pub async fn sent<T: Send + 'static>(answer: Response, turn: T) -> Response {
    let (parts, body) = answer.into_parts();
    let Ok(all) = axum::body::to_bytes(body, usize::MAX).await else { return Response::from_parts(parts, Body::empty()) };
    let pieces = futures_util::stream::unfold((all, turn), |(mut left, turn)| async move {
        if left.is_empty() {
            return None;
        }
        let piece = left.split_to(left.len().min(PIECE));
        Some((Ok::<Bytes, std::convert::Infallible>(piece), (left, turn)))
    });
    Response::from_parts(parts, Body::from_stream(pieces))
}

/// Reads that wait, by who waits.
pub struct Waits {
    each: usize,
    all: usize,
    now: Mutex<(usize, HashMap<String, usize>)>,
}

/// One read's place among those that wait, given back when dropped.
pub struct Waiting {
    waits: Arc<Waits>,
    who: String,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let mut now = lock(&self.waits.now);
        now.0 -= 1;
        if let Some(n) = now.1.get_mut(&self.who) {
            *n -= 1;
            if *n == 0 {
                now.1.remove(&self.who);
            }
        }
    }
}

impl Waits {
    #[must_use]
    pub fn new(each: usize, all: usize) -> Arc<Self> {
        Arc::new(Self { each, all, now: Mutex::default() })
    }

    /// A place to listen from; none if this caller, or everyone together, has
    /// as many as may be. Such a read is best answered when its time is up: to
    /// refuse it at once would have it asked again at once.
    #[must_use]
    pub fn listen(self: &Arc<Self>, who: &str) -> Option<Waiting> {
        let mut now = lock(&self.now);
        if now.0 >= self.all || now.1.get(who).is_some_and(|n| *n >= self.each) {
            return None;
        }
        now.0 += 1;
        *now.1.entry(who.to_owned()).or_default() += 1;
        Some(Waiting { waits: self.clone(), who: who.to_owned() })
    }
}

/// How many bytes are free where `at` is. None if that cannot be told.
#[must_use]
pub fn free_bytes(at: &Path) -> Option<u64> {
    let s = rustix::fs::statvfs(at).ok()?;
    Some(s.f_bavail.saturating_mul(s.f_frsize))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn a_turn_is_held_until_its_answer_is_taken() {
        let turns = Turns::new(1);
        let first = sent(Response::new(Body::from(vec![7u8; 3 * PIECE])), turns.turn("ada").await).await;
        let soon = Duration::from_millis(50);
        assert!(tokio::time::timeout(soon, turns.turn("ada")).await.is_err());
        assert!(tokio::time::timeout(soon, turns.turn("bob")).await.is_ok());
        assert_eq!(axum::body::to_bytes(first.into_body(), usize::MAX).await.unwrap().len(), 3 * PIECE);
        assert!(tokio::time::timeout(soon, turns.turn("ada")).await.is_ok());
        // Not taken at all: the caller went away.
        drop(sent(Response::new(Body::from("x")), turns.turn("ada").await).await);
        assert!(tokio::time::timeout(soon, turns.turn("ada")).await.is_ok());
    }

    #[test]
    fn each_waits_so_often_and_all_together_so_often() {
        let waits = Waits::new(2, 3);
        let (a, b) = (waits.listen("ada"), waits.listen("ada"));
        assert!(a.is_some() && b.is_some() && waits.listen("ada").is_none());
        let c = waits.listen("bob");
        assert!(c.is_some() && waits.listen("carol").is_none());
        drop(a);
        assert!(waits.listen("carol").is_some());
        assert!(free_bytes(Path::new("/")).is_some_and(|b| b > 0));
    }
}
