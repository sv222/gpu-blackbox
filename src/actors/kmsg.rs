use std::io;

use crate::actors::ActorCtx;
use crate::classify::{Role, classify, policy_for};
use crate::event::{Event, PARSE_ERROR_CODE};
use crate::kmsg::cursor::{KmsgCursor, should_skip};
use crate::kmsg::device::{ReadOutcome, RecordSource, open_source};
use crate::kmsg::parse_record;
use crate::schema::v1::SourceState;

const WAIT_MS: i32 = 1000;
const SAVE_EVERY_MS: u64 = 1000;

pub fn run_kmsg(ctx: &ActorCtx) {
    let path = ctx.cfg.kmsg_path.to_string_lossy().into_owned();
    match open_source(&*ctx.fs, &path) {
        Ok(mut source) => follow(ctx, source.as_mut()),
        Err(e) => {
            ctx.send(Event::SourceState(SourceState {
                name: "kmsg".into(),
                state: "unavailable".into(),
                detail: Some(format!("{path}: {e}")),
            }));
        }
    }
}

struct Follower<'a> {
    ctx: &'a ActorCtx,
    cursor: Option<KmsgCursor>,
    last_seq: Option<u64>,
    drained: bool,
    unsaved: Option<u64>,
    last_save_ms: u64,
    save_failed: bool,
    read_failed: bool,
}

impl<'a> Follower<'a> {
    fn new(ctx: &'a ActorCtx) -> Self {
        let cursor = ctx
            .shared
            .state_dir
            .as_deref()
            .and_then(KmsgCursor::load_at_startup);
        Follower {
            ctx,
            cursor,
            last_seq: None,
            drained: false,
            unsaved: None,
            last_save_ms: ctx.now_ms(),
            save_failed: false,
            read_failed: false,
        }
    }

    fn issue(&self, code: &str, detail: String) -> bool {
        self.ctx.send(Event::KmsgIssue {
            code: code.to_string(),
            detail,
        })
    }

    fn drain_complete(&mut self) -> bool {
        if self.drained {
            return true;
        }
        self.drained = true;
        self.ctx.send(Event::KmsgDrainComplete)
    }

    fn record(&mut self, raw: String) -> bool {
        let mut rec = match parse_record(&raw) {
            Ok(rec) => rec,
            Err(_) => return self.issue(PARSE_ERROR_CODE, raw),
        };
        if let Some(prev) = self.last_seq
            && rec.seq > prev.saturating_add(1)
            && !self.issue("kmsg_gap", format!("expected {} got {}", prev + 1, rec.seq))
        {
            return false;
        }
        self.last_seq = Some(rec.seq);
        if should_skip(self.cursor.as_ref(), &self.ctx.shared.boot_id, rec.seq) {
            return true;
        }
        rec.backfilled = !self.drained;
        let trigger = classify(&rec)
            .is_some_and(|c| policy_for(&c.kind, &self.ctx.cfg.policy).role == Role::Trigger);
        let seq = rec.seq;
        if !self.ctx.send(Event::Kmsg(rec)) {
            return false;
        }
        self.unsaved = Some(seq);
        if trigger {
            self.save()
        } else {
            self.save_if_due()
        }
    }

    fn overrun(&self) -> bool {
        let from = self
            .last_seq
            .map_or_else(|| "unknown".to_string(), |s| (s + 1).to_string());
        self.issue("kmsg_overrun", format!("lost_from_seq={from}"))
    }

    fn save_if_due(&mut self) -> bool {
        if self.ctx.now_ms().saturating_sub(self.last_save_ms) >= SAVE_EVERY_MS {
            return self.save();
        }
        true
    }

    fn save(&mut self) -> bool {
        if self.ctx.heartbeat.is_closed() {
            return false;
        }
        let Some(seq) = self.unsaved else {
            return true;
        };
        let Some(dir) = self.ctx.shared.state_dir.as_deref() else {
            self.unsaved = None;
            return true;
        };
        let cursor = KmsgCursor {
            boot_id: self.ctx.shared.boot_id.clone(),
            last_seq: seq,
        };
        match cursor.save(dir) {
            Ok(()) => {
                self.unsaved = None;
                self.last_save_ms = self.ctx.now_ms();
                self.save_failed = false;
                true
            }
            Err(e) if !self.save_failed => {
                self.save_failed = true;
                self.issue("cursor_save_failed", e.to_string())
            }
            Err(_) => true,
        }
    }

    fn read_error(&mut self, e: io::Error) -> bool {
        if self.read_failed {
            return true;
        }
        self.read_failed = true;
        self.issue("read_error", e.to_string())
    }
}

pub fn follow(ctx: &ActorCtx, source: &mut dyn RecordSource) {
    let mut f = Follower::new(ctx);
    loop {
        ctx.beat();
        if ctx.should_exit() {
            break;
        }
        let result = source.next_record();
        if result.is_ok() {
            f.read_failed = false;
        }
        let go_on = match result {
            Ok(ReadOutcome::Record(raw)) => f.record(raw),
            Ok(ReadOutcome::WouldBlock) => {
                let sent = f.drain_complete() && f.save_if_due();
                if sent && source.wait(WAIT_MS).is_err() {
                    ctx.pause(WAIT_MS as u64);
                }
                sent
            }
            Ok(ReadOutcome::Overrun) => f.overrun(),
            Ok(ReadOutcome::Eof) => {
                f.drain_complete();
                false
            }
            Err(e) => {
                let sent = f.read_error(e);
                ctx.pause(WAIT_MS as u64);
                sent
            }
        };
        if !go_on {
            break;
        }
    }
    f.save();
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use tempfile::TempDir;

    use super::*;
    use crate::actors::{TEST_BOOT_ID, test_clock, test_ctx};
    use crate::config::Config;
    use crate::event::Envelope;
    use crate::fs::{FixtureFs, RootFs};
    use crate::scan::testfs::put;
    use std::sync::mpsc;

    enum Step {
        Out(ReadOutcome),
        Check(Box<dyn FnMut() + Send>),
    }

    struct Script(VecDeque<Step>);

    impl Script {
        fn new(steps: Vec<Step>) -> Self {
            Script(steps.into())
        }
    }

    impl RecordSource for Script {
        fn next_record(&mut self) -> io::Result<ReadOutcome> {
            loop {
                match self.0.pop_front() {
                    Some(Step::Out(o)) => return Ok(o),
                    Some(Step::Check(mut f)) => f(),
                    None => return Ok(ReadOutcome::Eof),
                }
            }
        }

        fn wait(&mut self, _timeout_ms: i32) -> io::Result<()> {
            Ok(())
        }
    }

    fn rec(seq: u64, msg: &str) -> Step {
        Step::Out(ReadOutcome::Record(format!(
            "6,{seq},{},-;{msg}\n",
            seq * 1000
        )))
    }

    fn xid79(seq: u64) -> Step {
        Step::Out(ReadOutcome::Record(format!(
            "4,{seq},{},-;NVRM: Xid (PCI:0000:03:00): 79, pid=100, name=python, GPU has fallen off the bus.\n",
            seq * 1000
        )))
    }

    fn fixture(root: &Path) -> Arc<dyn RootFs> {
        Arc::new(FixtureFs::new(root.to_path_buf()))
    }

    fn events(rx: &mpsc::Receiver<Envelope>) -> Vec<Event> {
        rx.try_iter().map(|e| e.event).collect()
    }

    fn summary(events: &[Event]) -> Vec<String> {
        events
            .iter()
            .map(|e| match e {
                Event::Kmsg(r) => format!("kmsg {} {}", r.seq, r.backfilled),
                Event::KmsgDrainComplete => "drain".to_string(),
                Event::KmsgIssue { code, detail } => format!("{code} {detail}"),
                other => format!("{other:?}"),
            })
            .collect()
    }

    fn cursor_seq(dir: &Path) -> Option<u64> {
        KmsgCursor::load(dir).map(|c| c.last_seq)
    }

    #[test]
    fn drain_marks_backfill_then_live() {
        let dir = TempDir::new().unwrap();
        let (ctx, rx) = test_ctx(fixture(dir.path()), test_clock(), Config::default(), None);
        let mut src = Script::new(vec![
            rec(1, "a"),
            Step::Out(ReadOutcome::WouldBlock),
            rec(2, "b"),
            Step::Out(ReadOutcome::WouldBlock),
        ]);
        follow(&ctx, &mut src);
        assert_eq!(
            summary(&events(&rx)),
            vec!["kmsg 1 true", "drain", "kmsg 2 false"]
        );
    }

    #[test]
    fn eof_before_drain_sends_drain_once() {
        let dir = TempDir::new().unwrap();
        let (ctx, rx) = test_ctx(fixture(dir.path()), test_clock(), Config::default(), None);
        follow(&ctx, &mut Script::new(vec![rec(1, "a")]));
        assert_eq!(summary(&events(&rx)), vec!["kmsg 1 true", "drain"]);
    }

    #[test]
    fn parse_error_keeps_raw_text() {
        let dir = TempDir::new().unwrap();
        let (ctx, rx) = test_ctx(fixture(dir.path()), test_clock(), Config::default(), None);
        let raw = "garbage line\n".to_string();
        follow(
            &ctx,
            &mut Script::new(vec![Step::Out(ReadOutcome::Record(raw.clone()))]),
        );
        assert_eq!(
            events(&rx),
            vec![
                Event::KmsgIssue {
                    code: "parse_error".into(),
                    detail: raw,
                },
                Event::KmsgDrainComplete,
            ]
        );
    }

    #[test]
    fn seq_gap_and_overrun_are_reported() {
        let dir = TempDir::new().unwrap();
        let (ctx, rx) = test_ctx(fixture(dir.path()), test_clock(), Config::default(), None);
        follow(
            &ctx,
            &mut Script::new(vec![
                rec(1, "a"),
                rec(4, "b"),
                Step::Out(ReadOutcome::Overrun),
                rec(9, "c"),
            ]),
        );
        assert_eq!(
            summary(&events(&rx)),
            vec![
                "kmsg 1 true",
                "kmsg_gap expected 2 got 4",
                "kmsg 4 true",
                "kmsg_overrun lost_from_seq=5",
                "kmsg_gap expected 5 got 9",
                "kmsg 9 true",
                "drain",
            ]
        );
    }

    #[test]
    fn cursor_skips_seen_records_of_same_boot() {
        let dir = TempDir::new().unwrap();
        let state = TempDir::new().unwrap();
        KmsgCursor {
            boot_id: TEST_BOOT_ID.into(),
            last_seq: 2,
        }
        .save(state.path())
        .unwrap();
        let (ctx, rx) = test_ctx(
            fixture(dir.path()),
            test_clock(),
            Config::default(),
            Some(state.path().to_path_buf()),
        );
        follow(
            &ctx,
            &mut Script::new(vec![rec(1, "a"), rec(2, "b"), rec(3, "c")]),
        );
        assert_eq!(summary(&events(&rx)), vec!["kmsg 3 true", "drain"]);
        assert_eq!(cursor_seq(state.path()), Some(3));
    }

    #[test]
    fn cursor_of_other_boot_is_ignored() {
        let dir = TempDir::new().unwrap();
        let state = TempDir::new().unwrap();
        KmsgCursor {
            boot_id: "other-boot".into(),
            last_seq: 2,
        }
        .save(state.path())
        .unwrap();
        let (ctx, rx) = test_ctx(
            fixture(dir.path()),
            test_clock(),
            Config::default(),
            Some(state.path().to_path_buf()),
        );
        follow(
            &ctx,
            &mut Script::new(vec![rec(1, "a"), rec(2, "b"), rec(3, "c")]),
        );
        assert_eq!(
            summary(&events(&rx)),
            vec!["kmsg 1 true", "kmsg 2 true", "kmsg 3 true", "drain"]
        );
        let saved = KmsgCursor::load(state.path()).unwrap();
        assert_eq!(saved.boot_id, TEST_BOOT_ID);
        assert_eq!(saved.last_seq, 3);
    }

    #[test]
    fn trigger_saves_cursor_at_once_others_at_most_each_second() {
        let dir = TempDir::new().unwrap();
        let state = TempDir::new().unwrap();
        let clock = test_clock();
        let (ctx, rx) = test_ctx(
            fixture(dir.path()),
            clock.clone(),
            Config::default(),
            Some(state.path().to_path_buf()),
        );
        let s = state.path().to_path_buf();
        let check = |expected: Option<u64>| {
            let s = s.clone();
            Step::Check(Box::new(move || assert_eq!(cursor_seq(&s), expected)))
        };
        let c = clock.clone();
        let mut src = Script::new(vec![
            rec(1, "plain"),
            check(None),
            xid79(2),
            check(Some(2)),
            rec(3, "plain"),
            check(Some(2)),
            Step::Check(Box::new(move || c.advance_ms(1000))),
            rec(4, "plain"),
            check(Some(4)),
            rec(5, "plain"),
            check(Some(4)),
        ]);
        follow(&ctx, &mut src);
        assert_eq!(cursor_seq(state.path()), Some(5));
        assert_eq!(events(&rx).len(), 6);
    }

    #[test]
    fn closed_heartbeat_blocks_cursor_writes() {
        let dir = TempDir::new().unwrap();
        let state = TempDir::new().unwrap();
        let before = KmsgCursor {
            boot_id: "other-boot".into(),
            last_seq: 7,
        };
        before.save(state.path()).unwrap();
        let (ctx, rx) = test_ctx(
            fixture(dir.path()),
            test_clock(),
            Config::default(),
            Some(state.path().to_path_buf()),
        );
        let hb = ctx.heartbeat.clone();
        follow(
            &ctx,
            &mut Script::new(vec![
                rec(1, "plain"),
                Step::Check(Box::new(move || hb.close())),
                xid79(2),
                rec(3, "plain"),
            ]),
        );
        assert_eq!(KmsgCursor::load(state.path()), Some(before));
        assert_eq!(summary(&events(&rx)), vec!["kmsg 1 true"]);
    }

    #[test]
    fn closed_heartbeat_blocks_save_after_send() {
        let dir = TempDir::new().unwrap();
        let state = TempDir::new().unwrap();
        let (ctx, _rx) = test_ctx(
            fixture(dir.path()),
            test_clock(),
            Config::default(),
            Some(state.path().to_path_buf()),
        );
        let mut f = Follower::new(&ctx);
        f.unsaved = Some(5);
        ctx.heartbeat.close();
        f.save();
        assert_eq!(KmsgCursor::load(state.path()), None);
    }

    #[test]
    fn stop_ends_follow() {
        let dir = TempDir::new().unwrap();
        let (ctx, rx) = test_ctx(fixture(dir.path()), test_clock(), Config::default(), None);
        let stop = ctx.stop.clone();
        follow(
            &ctx,
            &mut Script::new(vec![
                Step::Check(Box::new(move || stop.store(true, Ordering::Relaxed))),
                Step::Out(ReadOutcome::WouldBlock),
                rec(1, "never"),
            ]),
        );
        assert_eq!(summary(&events(&rx)), vec!["drain"]);
    }

    #[test]
    fn missing_source_reports_unavailable() {
        let dir = TempDir::new().unwrap();
        let (ctx, rx) = test_ctx(fixture(dir.path()), test_clock(), Config::default(), None);
        run_kmsg(&ctx);
        let got = events(&rx);
        let [Event::SourceState(s)] = got.as_slice() else {
            panic!("{got:?}");
        };
        assert_eq!(s.name, "kmsg");
        assert_eq!(s.state, "unavailable");
        assert!(s.detail.as_deref().unwrap().contains("/dev/kmsg"));
    }

    #[test]
    fn reads_fixture_file_to_end() {
        let dir = TempDir::new().unwrap();
        let state = TempDir::new().unwrap();
        let text = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/kmsg/xid79.txt"),
        )
        .unwrap();
        put(dir.path(), "dev/kmsg", &text);
        let (ctx, rx) = test_ctx(
            fixture(dir.path()),
            test_clock(),
            Config::default(),
            Some(state.path().to_path_buf()),
        );
        run_kmsg(&ctx);
        let got = events(&rx);
        assert_eq!(got.len(), 3, "{got:?}");
        assert!(matches!(&got[0], Event::KmsgIssue { code, .. } if code == "parse_error"));
        assert!(matches!(&got[1], Event::Kmsg(r) if r.seq == 2001 && r.backfilled));
        assert_eq!(got[2], Event::KmsgDrainComplete);
        assert_eq!(cursor_seq(state.path()), Some(2001));
    }
}
