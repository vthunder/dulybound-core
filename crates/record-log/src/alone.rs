//! One process at a time on a data directory.
//!
//! A second one started beside the first would take entries the first is
//! still writing for ones that were lost, and forget them.

use std::fs::{File, TryLockError};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{bail, Context};

/// Waits up to `patience` for the process that has `dir` to end, and keeps
/// others out for as long as what it returns is held. The system lets go of
/// it when the process ends, however it ends.
///
/// # Errors
///
/// If another process still has the directory, or the lock cannot be made.
pub fn alone(dir: &Path, patience: Duration) -> anyhow::Result<File> {
    let path = dir.join("lock");
    let file = File::options().create(true).truncate(false).write(true).open(&path).with_context(|| format!("opening {}", path.display()))?;
    let until = Instant::now() + patience;
    let mut said = false;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) if Instant::now() < until => {
                if !said {
                    tracing::warn!("another process is using {}; waiting for it to end", dir.display());
                    said = true;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(TryLockError::WouldBlock) => bail!("another process is using {}", dir.display()),
            Err(TryLockError::Error(e)) => return Err(e).with_context(|| format!("locking {}", path.display())),
        }
    }
}

/// Waits until the process is asked to stop: by a terminal, or by whatever
/// runs it (a deploy sends SIGTERM).
pub async fn told_to_stop() {
    #[cfg(unix)]
    if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_one_waits_and_gets_in_when_the_first_ends() {
        let dir = tempfile::tempdir().unwrap();
        let first = alone(dir.path(), Duration::ZERO).unwrap();
        assert!(alone(dir.path(), Duration::from_millis(300)).is_err());
        let ends = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(first);
        });
        assert!(alone(dir.path(), Duration::from_secs(10)).is_ok());
        ends.join().unwrap();
    }
}
