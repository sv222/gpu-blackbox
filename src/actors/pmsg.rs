use std::io::Write;

use crate::actors::ActorCtx;
use crate::core::engine::PmsgState;
use crate::event::Event;
use crate::schema::v1::SourceState;

const MAX_LINE_BYTES: usize = 511;

fn render(s: &PmsgState, gpus: usize, incident: &str, truncated: bool) -> String {
    let shown: Vec<(&str, u8)> = s
        .gpus
        .iter()
        .take(gpus)
        .map(|(bdf, state)| (bdf.as_str(), *state))
        .collect();
    let mut line = format!(
        "{{\"v\":1,\"b\":{},\"q\":{},\"t\":{},\"g\":{},\"i\":{},\"w\":{}",
        serde_json::to_string(&s.boot8).unwrap_or_default(),
        s.seq,
        s.unix_s,
        serde_json::to_string(&shown).unwrap_or_default(),
        serde_json::to_string(incident).unwrap_or_default(),
        s.warnings,
    );
    if truncated {
        line.push_str(",\"x\":1");
    }
    line.push_str("}\n");
    line
}

pub fn format_pmsg_line(s: &PmsgState) -> String {
    let full = render(s, s.gpus.len(), &s.open_incident, false);
    if full.len() <= MAX_LINE_BYTES {
        return full;
    }
    let mut count = s.gpus.len();
    while count > 0 {
        count -= 1;
        let line = render(s, count, &s.open_incident, true);
        if line.len() <= MAX_LINE_BYTES {
            return line;
        }
    }
    let mut incident = s.open_incident.clone();
    loop {
        let line = render(s, 0, &incident, true);
        if line.len() <= MAX_LINE_BYTES || incident.is_empty() {
            return line;
        }
        incident.pop();
    }
}

fn unavailable(ctx: &ActorCtx, detail: String) {
    ctx.send(Event::SourceState(SourceState {
        name: "pmsg".into(),
        state: "unavailable".into(),
        detail: Some(detail),
    }));
}

pub fn run_pmsg(ctx: &ActorCtx) {
    if ctx.should_exit() {
        return;
    }
    let path = ctx.cfg.pmsg_path.to_string_lossy().into_owned();
    let mut file = match ctx.fs.open_write_existing(&path) {
        Ok(file) => file,
        Err(e) => {
            ctx.beat();
            unavailable(ctx, format!("{path}: {e}"));
            return;
        }
    };
    ctx.beat();
    while !ctx.should_exit() {
        let line = format_pmsg_line(&ctx.shared.pmsg_snapshot());
        if ctx.heartbeat.is_closed() {
            return;
        }
        if let Err(e) = file.write_all(line.as_bytes()) {
            unavailable(ctx, format!("{path}: {e}"));
            return;
        }
        ctx.beat();
        ctx.pause(ctx.cfg.period_ms);
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    use tempfile::TempDir;

    use super::*;
    use crate::actors::{ActorKind, spawn_actor, test_clock, test_ctx};
    use crate::config::Config;
    use crate::fs::{FixtureFs, RootFs};
    use crate::scan::testfs::put;

    fn state(gpus: Vec<(String, u8)>) -> PmsgState {
        PmsgState {
            boot8: "6f1c2a9e".into(),
            seq: 7,
            unix_s: 1_765_180_800,
            gpus,
            open_incident: String::new(),
            warnings: 0,
        }
    }

    fn ctx_in(
        dir: &TempDir,
        cfg: Config,
    ) -> (ActorCtx, std::sync::mpsc::Receiver<crate::event::Envelope>) {
        let fs: Arc<dyn RootFs> = Arc::new(FixtureFs::new(dir.path().to_path_buf()));
        test_ctx(fs, test_clock(), cfg, None)
    }

    fn fast_cfg() -> Config {
        Config {
            period_ms: 10,
            ..Config::default()
        }
    }

    fn wait_for(cond: impl Fn() -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if cond() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        cond()
    }

    #[test]
    fn line_format_exact() {
        let s = state(vec![("3b:00".into(), 0), ("5e:00".into(), 2)]);
        assert_eq!(
            format_pmsg_line(&s),
            "{\"v\":1,\"b\":\"6f1c2a9e\",\"q\":7,\"t\":1765180800,\"g\":[[\"3b:00\",0],[\"5e:00\",2]],\"i\":\"\",\"w\":0}\n"
        );
    }

    #[test]
    fn line_never_exceeds_511() {
        let gpus = (0..64).map(|i| (format!("{i:02x}:00"), 2)).collect();
        let line = format_pmsg_line(&state(gpus));
        assert!(line.len() <= 511, "{}", line.len());
        assert!(line.ends_with('\n'));
        assert_eq!(line.matches('\n').count(), 1);
        assert!(line.contains("\"x\":1"));
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["v"], 1);
        assert_eq!(v["x"], 1);
        assert!(v["g"].as_array().unwrap().len() < 64);
        assert_eq!(v["g"][0][0], "00:00");
    }

    #[test]
    fn oversized_incident_id_is_truncated_to_fit() {
        let mut s = state(vec![("3b:00".into(), 1)]);
        s.open_incident = "i".repeat(2000);
        let line = format_pmsg_line(&s);
        assert!(line.len() <= 511);
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["x"], 1);
        assert_eq!(v["g"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn fitting_state_has_no_truncation_flag() {
        let line = format_pmsg_line(&state(vec![("3b:00".into(), 1)]));
        assert!(!line.contains("\"x\""));
    }

    #[test]
    fn absent_pmsg_disables() {
        let dir = TempDir::new().unwrap();
        let (ctx, rx) = ctx_in(&dir, Config::default());
        let hb = ctx.heartbeat.clone();
        spawn_actor(ActorKind::Pmsg, ctx).join().unwrap();
        assert!(hb.is_closed());
        let got: Vec<Event> = rx.try_iter().map(|e| e.event).collect();
        let [Event::SourceState(s)] = got.as_slice() else {
            panic!("expected one event, got {got:?}");
        };
        assert_eq!(s.name, "pmsg");
        assert_eq!(s.state, "unavailable");
        assert!(!dir.path().join("dev/pmsg0").exists());
    }

    #[test]
    fn writes_one_line_per_period_from_shared_state() {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "dev/pmsg0", "");
        let (ctx, rx) = ctx_in(&dir, fast_cfg());
        ctx.shared.set_pmsg(state(vec![("3b:00".into(), 1)]));
        let stop = ctx.stop.clone();
        let handle = spawn_actor(ActorKind::Pmsg, ctx);
        let target = dir.path().join("dev/pmsg0");
        assert!(wait_for(|| {
            fs::read_to_string(&target).is_ok_and(|t| t.lines().count() >= 3)
        }));
        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();
        let text = fs::read_to_string(&target).unwrap();
        assert!(text.ends_with('\n'));
        for line in text.lines() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(v["b"], "6f1c2a9e");
            assert_eq!(v["g"][0][1], 1);
        }
        assert_eq!(rx.try_iter().count(), 0);
    }

    #[test]
    fn closed_heartbeat_before_start_writes_nothing() {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "dev/pmsg0", "");
        let (ctx, rx) = ctx_in(&dir, fast_cfg());
        ctx.heartbeat.close();
        spawn_actor(ActorKind::Pmsg, ctx).join().unwrap();
        assert_eq!(fs::metadata(dir.path().join("dev/pmsg0")).unwrap().len(), 0);
        assert_eq!(rx.try_iter().count(), 0);
    }

    #[test]
    fn device_node_is_opened_without_creating_a_file() {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "dev/pmsg0.rdev", "249:0\n");
        let (ctx, rx) = ctx_in(&dir, fast_cfg());
        let hb = ctx.heartbeat.clone();
        let stop = ctx.stop.clone();
        let handle = spawn_actor(ActorKind::Pmsg, ctx);
        assert!(wait_for(|| hb.last() > 0));
        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();
        assert!(!dir.path().join("dev/pmsg0").exists());
        assert_eq!(rx.try_iter().count(), 0);
    }

    #[test]
    fn closed_heartbeat_stops_writes() {
        let dir = TempDir::new().unwrap();
        put(dir.path(), "dev/pmsg0", "");
        let (ctx, _rx) = ctx_in(&dir, fast_cfg());
        let hb = ctx.heartbeat.clone();
        let handle = spawn_actor(ActorKind::Pmsg, ctx);
        let target = dir.path().join("dev/pmsg0");
        assert!(wait_for(|| fs::metadata(&target).is_ok_and(|m| m.len() > 0)));
        hb.close();
        handle.join().unwrap();
        let size = fs::metadata(&target).unwrap().len();
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(fs::metadata(&target).unwrap().len(), size);
    }
}
