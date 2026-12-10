use std::sync::mpsc;
use std::thread;
use std::time::Duration;

pub const DEFAULT_TIMEOUT_SECONDS: u64 = 30;
pub const STUCK_EXIT_CODE: u8 = 3;

#[derive(Debug, PartialEq, Eq)]
pub enum Bounded<T> {
    Done(T),
    TimedOut,
    Failed(String),
}

pub fn run_bounded<T, F>(name: &str, timeout: Duration, work: F) -> Bounded<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    let spawned = thread::Builder::new()
        .name(name.to_string())
        .spawn(move || {
            let _ = tx.send(work());
        });
    if let Err(e) = spawned {
        return Bounded::Failed(format!("cannot start the {name} thread: {e}"));
    }
    match rx.recv_timeout(timeout) {
        Ok(value) => Bounded::Done(value),
        Err(mpsc::RecvTimeoutError::Timeout) => Bounded::TimedOut,
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Bounded::Failed(format!("the {name} thread panicked"))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Instant;

    use super::*;

    #[test]
    fn a_quick_job_returns_its_value() {
        let out = run_bounded("t", Duration::from_secs(5), || 7);
        assert_eq!(out, Bounded::Done(7));
    }

    #[test]
    fn a_blocked_job_times_out_without_a_join() {
        let (tx, rx) = mpsc::channel::<()>();
        let rx = Mutex::new(rx);
        let started = Instant::now();
        let out = run_bounded("t", Duration::from_millis(200), move || {
            let _ = rx.lock().unwrap().recv();
        });
        assert_eq!(out, Bounded::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(3));
        drop(tx);
    }

    #[test]
    fn a_panicking_job_is_reported_as_failed() {
        let out: Bounded<()> = run_bounded("t", Duration::from_secs(5), || panic!("boom"));
        assert!(matches!(out, Bounded::Failed(m) if m.contains("panicked")));
    }
}
