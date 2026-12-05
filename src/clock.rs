use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use nix::time::{ClockId, clock_gettime};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy, PartialEq, Debug)]
pub struct Stamp {
    pub mono_us: u64,
    pub wall_ms: i64,
}

pub trait Clock: Send + Sync {
    fn now(&self) -> Stamp;
}

pub struct RealClock;

impl Clock for RealClock {
    fn now(&self) -> Stamp {
        let ts =
            clock_gettime(ClockId::CLOCK_MONOTONIC).expect("CLOCK_MONOTONIC is always available");
        let mono_us = ts.tv_sec() as u64 * 1_000_000 + ts.tv_nsec() as u64 / 1_000;
        let wall_ms = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_millis() as i64,
            Err(e) => -(e.duration().as_millis() as i64),
        };
        Stamp { mono_us, wall_ms }
    }
}

pub struct FakeClock {
    current: Mutex<Stamp>,
}

impl FakeClock {
    pub fn new(start: Stamp) -> Self {
        Self {
            current: Mutex::new(start),
        }
    }

    pub fn advance_ms(&self, ms: u64) {
        let mut s = self.current.lock().unwrap();
        s.mono_us += ms * 1_000;
        s.wall_ms += ms as i64;
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Stamp {
        *self.current.lock().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_clock_advances_both_clocks() {
        let c = FakeClock::new(Stamp {
            mono_us: 5,
            wall_ms: 1000,
        });
        c.advance_ms(3);
        assert_eq!(
            c.now(),
            Stamp {
                mono_us: 3005,
                wall_ms: 1003
            }
        );
    }
}
