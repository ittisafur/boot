//! flock(2) on the same lock files bash uses (`exec 8>"$STATE_DIR/lock-remote"; flock -n 8`), so the bash and Rust
//! implementations exclude each other.
use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant};

/// A held lock; released when dropped (or when the process exits) and no child that inherited it is still running.
pub struct Lock {
    file: File,
}

impl Lock {
    /// The descriptor, for children that must keep the lock held after this process is gone (`Run::inherit_fd`).
    pub fn raw_fd(&self) -> std::os::fd::RawFd {
        self.file.as_raw_fd()
    }
}

/// Opens `path` like `exec 8>path` (create, truncate) and tries LOCK_EX without blocking.
/// Ok(None) when another process holds it.
pub fn try_lock(path: &Path) -> std::io::Result<Option<Lock>> {
    let file = OpenOptions::new().write(true).create(true).truncate(true).open(path)?;
    // SAFETY: flock on a descriptor we own.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(Some(Lock { file }));
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
        Ok(None)
    } else {
        Err(err)
    }
}

/// `flock -w <timeout>`: like `try_lock`, but polls until the lock is free or the deadline passed. Ok(None) on
/// timeout. Polling LOCK_NB (instead of a blocking flock interrupted by an alarm) keeps it free of signals.
pub fn lock_wait(path: &Path, timeout: Duration) -> std::io::Result<Option<Lock>> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(l) = try_lock(path)? {
            return Ok(Some(l));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        std::thread::sleep(left.min(Duration::from_millis(200)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_lock_is_refused_until_release() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("lock-remote");
        let a = try_lock(&p).unwrap();
        assert!(a.is_some());
        assert!(try_lock(&p).unwrap().is_none());
        drop(a);
        assert!(try_lock(&p).unwrap().is_some());
    }

    #[test]
    fn excludes_flock_1() {
        if crate::proc::which("flock").is_none() {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("lock-remote");
        let _held = try_lock(&p).unwrap().unwrap();
        let st = std::process::Command::new("flock").arg("-n").arg(&p).arg("true").status().unwrap();
        assert!(!st.success(), "flock(1) must see the lock bash would see");
    }

    #[test]
    fn lock_wait_times_out_then_gets_the_released_lock() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("lock-works");
        let held = try_lock(&p).unwrap().unwrap();
        let t = Instant::now();
        assert!(lock_wait(&p, Duration::from_millis(300)).unwrap().is_none());
        assert!(t.elapsed() >= Duration::from_millis(300));
        let p2 = p.clone();
        let h = std::thread::spawn(move || lock_wait(&p2, Duration::from_secs(10)).unwrap().is_some());
        std::thread::sleep(Duration::from_millis(300));
        drop(held);
        assert!(h.join().unwrap(), "acquired once released");
        assert!(lock_wait(&p, Duration::ZERO).unwrap().is_some(), "a free lock needs no wait");
    }
}
