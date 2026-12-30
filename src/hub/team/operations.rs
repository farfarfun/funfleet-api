//! Installation aggregates. Never expose identities, paths or per-room data.
use super::*;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

pub(super) struct Monitor {
    started: Instant,
    writes: AtomicU64,
    errors: AtomicU64,
    last: AtomicU64,
    peak: AtomicU64,
    lock_count: AtomicU64,
    lock_wait_us: AtomicU64,
    lock_peak_us: AtomicU64,
    runners: Mutex<HashMap<String, Instant>>,
}
impl Monitor {
    pub(super) fn new() -> Self {
        Self {
            started: Instant::now(),
            writes: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            last: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            lock_count: AtomicU64::new(0),
            lock_wait_us: AtomicU64::new(0),
            lock_peak_us: AtomicU64::new(0),
            runners: Mutex::new(HashMap::new()),
        }
    }
    pub(super) fn lock_acquired(&self, start: Instant) {
        let us = start.elapsed().as_micros() as u64;
        self.lock_count.fetch_add(1, Relaxed);
        self.lock_wait_us.fetch_add(us, Relaxed);
        self.lock_peak_us.fetch_max(us, Relaxed);
    }
    pub(super) fn write(&self, start: Instant, failed: bool) {
        if failed {
            self.errors.fetch_add(1, Relaxed);
        } else {
            self.writes.fetch_add(1, Relaxed);
        }
        let elapsed = start.elapsed().as_millis() as u64;
        self.last.store(elapsed, Relaxed);
        self.peak.fetch_max(elapsed, Relaxed);
    }
    pub(super) fn heartbeat(&self, resource: &str) {
        if let Ok(mut runners) = self.runners.lock() {
            runners.insert(resource.to_owned(), Instant::now());
        }
    }
    fn runner_counts(&self, db: &Connection) -> Res<(usize, usize)> {
        let mut runners = self.runners.lock().map_err(|_| INTERNAL)?;
        runners.retain(|_, seen| seen.elapsed().as_secs() < 60);
        let mut stmt = db
            .prepare("SELECT id FROM project_resources WHERE enabled")
            .map_err(sql)?;
        let ids = stmt.query_map([], |r| r.get::<_, String>(0)).map_err(sql)?;
        let (mut online, mut offline) = (0, 0);
        for row in ids {
            if runners.contains_key(&row.map_err(sql)?) {
                online += 1;
            } else {
                offline += 1;
            }
        }
        Ok((online, offline))
    }
}

#[cfg(target_os = "linux")]
fn available(file: &std::fs::File) -> Option<u64> {
    use std::os::fd::AsRawFd;
    let mut buffer = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: the database descriptor stays open throughout the call. On
    // success fstatvfs initializes the supplied statvfs structure in full.
    let info = unsafe {
        if libc::fstatvfs(file.as_raw_fd(), buffer.as_mut_ptr()) != 0 {
            return None;
        }
        buffer.assume_init()
    };
    (info.f_bavail as u64).checked_mul(info.f_frsize as u64)
}
#[cfg(not(target_os = "linux"))]
fn available(_: &std::fs::File) -> Option<u64> {
    None
}

pub(super) async fn health(State(team): State<Arc<Team>>, a: Actor) -> Reply {
    if a.space != "default" || a.role != "owner" {
        return Err(FORBIDDEN);
    }
    team.read(&a, |db| {
        require_recent(db,&a)?;
        let monitor=&team.monitor;
        let (active,offline)=monitor.runner_counts(db)?;
        let mut summary=db.query_row(
          "SELECT json_object(
            'unresolved_tasks',(SELECT count(*) FROM team_tasks WHERE state IN ('stopping','unknown')),
            'queued_tasks',(SELECT count(*) FROM team_tasks WHERE state='queued'),
            'active_discussions',(SELECT count(*) FROM im_discussions WHERE status IN ('queued','running','stopping')),
            'discussion_tokens_hour',(SELECT coalesce(sum(coalesce(used,reserved)),0) FROM im_turns WHERE started>unixepoch()-3600),
            'pending_deliveries',count(*) FILTER(WHERE state IN ('pending','retry','recall','sending','recalling')),
            'oldest_pending_seconds',max(0,coalesce(unixepoch()-min(created) FILTER(WHERE state IN ('pending','retry','recall','sending','recalling')),0)),
            'failed_deliveries',count(*) FILTER(WHERE state='failed'),
            'unknown_deliveries',count(*) FILTER(WHERE state='unknown'),
            'deliveries_hour',count(*) FILTER(WHERE created>unixepoch()-3600),
            'failures_hour',count(*) FILTER(WHERE created>unixepoch()-3600 AND state='failed')
          ) FROM channel_deliveries",[],|row|row.get::<_,String>(0)).map_err(sql)
          .and_then(|text|serde_json::from_str::<Value>(&text).map_err(|_|INTERNAL))?;
        let counts=summary.as_object_mut().ok_or(INTERNAL)?;
        counts.insert("available_bytes".into(),json!(available(&team.file)));
        for (k,v) in [
            ("uptime_seconds",monitor.started.elapsed().as_secs()),
            ("database_bytes",team.file.metadata().map_err(|_|INTERNAL)?.len()),
            ("writes",monitor.writes.load(Relaxed)),
            ("write_errors",monitor.errors.load(Relaxed)),
            ("last_write_ms",monitor.last.load(Relaxed)),
            ("max_write_ms",monitor.peak.load(Relaxed)),
            ("db_lock_count",monitor.lock_count.load(Relaxed)),
            ("db_lock_wait_us",monitor.lock_wait_us.load(Relaxed)),
            ("max_db_lock_wait_us",monitor.lock_peak_us.load(Relaxed)),
            ("active_runners",active as u64),("offline_runners",offline as u64),
        ]{
            counts.insert(k.to_owned(),json!(v));
        }
        Ok(Json(summary))
    })
}
