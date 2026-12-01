//! Background recorder: runs from boot (scheduled task as SYSTEM), aggregates per minute in
//! memory and writes to SQLite every 5 s. Makes no network connections and opens no ports.

use crate::capture::{self, Dir};
use crate::db::{self, Key};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_ROWS_PER_APP_MINUTE: usize = 300;
const MAX_PENDING: usize = 200_000;
/// Host name for traffic folded together once a program passes the per-minute row limit.
pub const OTHER: &str = "(many other addresses)";
/// (minute, program) -> the distinct (host, port, protocol) rows it has used that minute.
type Seen = HashMap<(i64, Arc<str>), HashSet<(Arc<str>, u16, u8)>>;

/// Held open with no sharing while the recorder runs. Lives in the admin-only data folder, with
/// no user access at all (set at install), so another account can't hold it to stop recording.
pub fn lock_path() -> std::path::PathBuf {
    db::data_dir().join("recorder.lock")
}

pub fn run() -> Result<(), String> {
    use std::os::windows::fs::OpenOptionsExt;
    if !db::data_dir().is_dir() {
        return Err("NetStop is not installed (run: netstop install)".into());
    }
    let _lock = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .share_mode(0)
        .open(lock_path())
        .map_err(|e| format!("recorder is already running ({e})"))?;
    let mut conn = db::open_rw().map_err(|e| format!("open database: {e}"))?;
    let _ = db::prune(&conn);

    let pending: Arc<Mutex<HashMap<Key, (u64, u64)>>> = Arc::default();
    // Distinct (host, port) rows per (minute, app) so far. Spoofed UDP sources would otherwise add
    // a row each and grow the database without limit.
    let seen: Arc<Mutex<Seen>> = Arc::default();
    let other: Arc<str> = Arc::from(OTHER);
    let (p, s) = (pending.clone(), seen.clone());
    let _trace = capture::start(
        "NetStop-Recorder",
        Arc::new(move |e| {
            let mut k = Key { minute: e.unix_ms / 60_000, app: e.app.clone(), host: e.host_or_ip(), port: e.port, proto: e.proto };
            cap(s.lock().unwrap_or_else(|e| e.into_inner()).entry((k.minute, k.app.clone())).or_default(), &mut k, &other);
            let mut m = p.lock().unwrap_or_else(|e| e.into_inner());
            let v = m.entry(k).or_default();
            match e.dir {
                Dir::Up => v.0 += e.bytes as u64,
                Dir::Down => v.1 += e.bytes as u64,
            }
        }),
    )?;

    // The browser bridge reads a copy (see db::publish_view), refreshed on its own thread so a user
    // stalling the copy can't stall this loop.
    std::thread::spawn(|| {
        loop {
            let t = Instant::now();
            if let Err(e) = db::open_ro().map_err(|e| e.to_string()).and_then(|c| db::publish_view(&c)) {
                eprintln!("netstop: browser copy not updated: {e}");
            }
            // Copying holds a read lock that makes commits wait; keep it to ~3% of the time on big databases.
            std::thread::sleep(Duration::from_secs(60).max(t.elapsed() * 30));
        }
    });
    let (ask, done) = spawn_labeler(crate::procinfo::label);
    let mut asked: HashSet<Arc<str>> = HashSet::new();
    let mut ready: Vec<(Arc<str>, String)> = Vec::new();
    let mut last_prune = Instant::now();
    loop {
        // shortcut: up to 5 s of counts are lost if the PC loses power; shorter flushes cost more disk writes.
        std::thread::sleep(Duration::from_secs(5));
        // Before the flush: a full database fails every flush, and only pruning frees space again.
        if last_prune.elapsed() >= Duration::from_secs(3600) {
            let _ = db::prune(&conn);
            last_prune = Instant::now();
            asked.clear(); // prune drops labels of programs gone for 7 days; write them again if they return
        }
        let batch = std::mem::take(&mut *pending.lock().unwrap_or_else(|e| e.into_inner()));
        let now_min = chrono::Utc::now().timestamp() / 60;
        seen.lock().unwrap_or_else(|e| e.into_inner()).retain(|(m, _), _| *m >= now_min - 2);
        for k in batch.keys() {
            // A full queue means the labeler is stuck; the app is asked again on a later flush.
            if !asked.contains(&k.app) && ask.try_send(k.app.clone()).is_ok() {
                asked.insert(k.app.clone());
            }
        }
        ready.extend(done.try_iter());
        if let Err(e) = db::flush(&mut conn, &batch, &ready) {
            if db::is_full(&e) {
                let _ = db::make_room(&conn);
            }
            // Put the counts back so a locked database doesn't lose them.
            let mut m = pending.lock().unwrap_or_else(|e| e.into_inner());
            if m.len() + batch.len() > MAX_PENDING {
                eprintln!("netstop: write failed and backlog is full, dropping {} rows: {e}", batch.len());
                continue; // a long outage (disk full) must not grow SYSTEM's memory forever
            }
            for (k, (u, d)) in batch {
                let v = m.entry(k).or_default();
                v.0 += u;
                v.1 += d;
            }
            eprintln!("netstop: write failed, will retry: {e}");
            continue;
        }
        ready.clear();
    }
}

/// Program names are read on their own thread: reading an exe's version info opens a file a user
/// controls and can hang (e.g. they hold an oplock on it), and the flush loop must never wait on that.
fn spawn_labeler(label: fn(&str) -> String) -> (std::sync::mpsc::SyncSender<Arc<str>>, std::sync::mpsc::Receiver<(Arc<str>, String)>) {
    let (ask, asked) = std::sync::mpsc::sync_channel::<Arc<str>>(1000);
    let (tell, done) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for app in asked {
            let l = label(&app);
            if tell.send((app, l)).is_err() {
                break;
            }
        }
    });
    (ask, done)
}

/// Keeps at most MAX_ROWS_PER_APP_MINUTE distinct (host, port, proto) rows per program per minute;
/// anything past that is folded into one OTHER row. `seen` is that program's rows this minute.
fn cap(seen: &mut HashSet<(Arc<str>, u16, u8)>, k: &mut Key, other: &Arc<str>) {
    let row = (k.host.clone(), k.port, k.proto);
    if seen.contains(&row) {
        return;
    }
    if seen.len() < MAX_ROWS_PER_APP_MINUTE {
        seen.insert(row);
    } else {
        (k.host, k.port) = (other.clone(), 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn caps_rows_per_minute() {
        let other: Arc<str> = Arc::from(OTHER);
        let mut seen = HashSet::new();
        let key = |i: u32| Key { minute: 1, app: Arc::from("a"), host: Arc::from(format!("10.0.{}.{}", i / 256, i % 256)), port: 53, proto: 17 };
        for i in 0..MAX_ROWS_PER_APP_MINUTE as u32 {
            let mut k = key(i);
            cap(&mut seen, &mut k, &other);
            assert_ne!(&*k.host, OTHER);
        }
        let mut k = key(5); // already seen: keeps its own row
        cap(&mut seen, &mut k, &other);
        assert_eq!(&*k.host, "10.0.0.5");
        let mut k = key(9999); // one too many: folded
        cap(&mut seen, &mut k, &other);
        assert_eq!((&*k.host, k.port), (OTHER, 0));
        assert_eq!(seen.len(), MAX_ROWS_PER_APP_MINUTE);
    }

    #[test]
    fn stuck_label_never_blocks() {
        fn hang(_: &str) -> String {
            loop {
                std::thread::park();
            }
        }
        let (ask, done) = spawn_labeler(hang);
        let t = Instant::now();
        for i in 0..2000 {
            let _ = ask.try_send(Arc::from(format!("app{i}"))); // fills, then fails instead of waiting
        }
        assert_eq!(done.try_iter().count(), 0);
        assert!(t.elapsed() < Duration::from_secs(1));
    }
}
