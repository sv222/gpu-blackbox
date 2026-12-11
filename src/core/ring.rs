use std::collections::VecDeque;

use serde::Serialize;

use crate::clock::Stamp;
use crate::event::Part;
use crate::scan::nvidia::NvidiaTable;
use crate::scan::proc::ProcSnapshot;
use crate::scan::ras::RasReading;
use crate::scan::telemetry::GpuTelemetry;

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Pre,
    Post,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct RingEntry {
    pub seq: u64,
    pub at: Stamp,
    pub phase: Phase,
    pub procs: Part<ProcSnapshot>,
    pub nvidia: Part<NvidiaTable>,
    pub ras: Part<RasReading>,
    #[serde(skip_serializing_if = "Part::is_missing")]
    pub telemetry: Part<Vec<GpuTelemetry>>,
}

pub struct Ring {
    capacity: usize,
    entries: VecDeque<RingEntry>,
}

impl Ring {
    pub fn capacity_for(ring_seconds: u64, period_ms: u64) -> usize {
        ((ring_seconds * 1000 / period_ms.max(1)).max(1)) as usize
    }

    pub fn new(capacity: usize) -> Ring {
        let capacity = capacity.max(1);
        Ring {
            capacity,
            entries: VecDeque::new(),
        }
    }

    pub fn push(&mut self, e: RingEntry) {
        if self.entries.len() == self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(e);
    }

    pub fn entries(&self) -> Vec<RingEntry> {
        self.entries.iter().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(seq: u64) -> RingEntry {
        RingEntry {
            seq,
            at: Stamp {
                mono_us: seq * 1_000_000,
                wall_ms: seq as i64 * 1000,
            },
            phase: Phase::Pre,
            procs: Part::Missing,
            nvidia: Part::Missing,
            ras: Part::Missing,
            telemetry: Part::Missing,
        }
    }

    fn seqs(ring: &Ring) -> Vec<u64> {
        ring.entries().iter().map(|e| e.seq).collect()
    }

    #[test]
    fn ring_drops_oldest() {
        let mut ring = Ring::new(3);
        for seq in 1..=5 {
            ring.push(entry(seq));
        }
        assert_eq!(seqs(&ring), vec![3, 4, 5]);
        assert_eq!(ring.len(), 3);
    }

    #[test]
    fn ring_below_capacity_keeps_all() {
        let mut ring = Ring::new(4);
        assert!(ring.is_empty());
        ring.push(entry(1));
        ring.push(entry(2));
        assert_eq!(seqs(&ring), vec![1, 2]);
    }

    #[test]
    fn ring_zero_capacity_holds_one() {
        let mut ring = Ring::new(0);
        ring.push(entry(1));
        ring.push(entry(2));
        assert_eq!(seqs(&ring), vec![2]);
    }

    #[test]
    fn capacity_uses_integer_math_with_minimum_one() {
        assert_eq!(Ring::capacity_for(120, 5000), 24);
        assert_eq!(Ring::capacity_for(12, 5000), 2);
        assert_eq!(Ring::capacity_for(1, 5000), 1);
        assert_eq!(Ring::capacity_for(0, 5000), 1);
        assert_eq!(Ring::capacity_for(10, 0), 10_000);
    }

    #[test]
    fn entry_serializes_phase_and_parts() {
        let json = serde_json::to_value(entry(1)).unwrap();
        assert_eq!(json["phase"], "pre");
        assert_eq!(json["procs"]["state"], "missing");
    }
}
