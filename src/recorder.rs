//! Background recorder: runs from boot (scheduled task as SYSTEM), aggregates per minute in
//! memory and writes to SQLite every 5 s. Makes no network connections and opens no ports.

use crate::capture::{self, Dir};
use crate::db::{self, Key};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_ROWS_PER_APP_MINUTE: usize = 300;
/// New rows per hour, in bytes on disk (an upper bound, see `row_cost`). 168 hours of this is
/// under the 1 GiB cap, so no flood (e.g. many exe copies, which the per-program limit can't stop)
/// ever reaches the cap within the 7 days history is kept, and real history is never pushed out.
/// Normal use writes about 1% of it.
const MAX_BYTES_PER_HOUR: usize = 6 << 20;
const MAX_PENDING: usize = 200_000;
/// Host name for traffic folded together once a program passes the per-minute row limit.
pub const OTHER: &str = "(many other addresses)";
/// Program name for traffic folded together once the hour's budget for new rows is spent.
pub const OVER_BUDGET: &str = "(too much new traffic this hour)";
#[derive(Default)]
struct Seen {
    /// (minute, program) -> the distinct (host, port, protocol) rows it has used that minute.
    rows: HashMap<(i64, Arc<str>), HashSet<(Arc<str>, u16, u8)>>,
    /// The current hour and the estimated bytes of new rows written in it.
    hour: (i64, usize),
    /// Programs whose name and label were already counted in that hour.
    labeled: HashSet<Arc<str>>,
}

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
    let (other, over): (Arc<str>, Arc<str>) = (Arc::from(OTHER), Arc::from(OVER_BUDGET));
    let (p, s) = (pending.clone(), seen.clone());
    let _trace = capture::start(
        "NetStop-Recorder",
        Arc::new(move |e| {
            let mut k = Key { minute: e.unix_ms / 60_000, app: e.app.clone(), host: e.host_or_ip(), port: e.port, proto: e.proto };
            cap(&mut s.lock().unwrap_or_else(|e| e.into_inner()), &mut k, &other, &over);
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
        seen.lock().unwrap_or_else(|e| e.into_inner()).rows.retain(|(m, _), _| *m >= now_min - 2);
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
pub(crate) fn spawn_labeler(label: fn(&str) -> String) -> (std::sync::mpsc::SyncSender<Arc<str>>, std::sync::mpsc::Receiver<(Arc<str>, String)>) {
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

/// Keeps at most MAX_ROWS_PER_APP_MINUTE distinct (host, port, proto) rows per program per minute,
/// folding the rest into the program's OTHER row, and at most MAX_BYTES_PER_HOUR of new rows in
/// total, folding the rest into one OVER_BUDGET row. Bytes are always counted, only detail is lost.
fn cap(seen: &mut Seen, k: &mut Key, other: &Arc<str>, over: &Arc<str>) {
    let rows = seen.rows.entry((k.minute, k.app.clone())).or_default();
    if rows.contains(&(k.host.clone(), k.port, k.proto)) {
        return;
    }
    if rows.len() >= MAX_ROWS_PER_APP_MINUTE {
        (k.host, k.port) = (other.clone(), 0);
        if rows.contains(&(k.host.clone(), k.port, k.proto)) {
            return;
        }
    }
    if seen.hour.0 != k.minute / 60 {
        seen.hour = (k.minute / 60, 0);
        seen.labeled.clear();
    }
    let mut cost = row_cost(&k.app, &k.host);
    if !seen.labeled.contains(&k.app) {
        cost += 4 * (k.app.len() + 832); // its row in `apps`: a label is up to 200 characters, so 800 bytes
    }
    if seen.hour.1 + cost > MAX_BYTES_PER_HOUR {
        (k.app, k.host, k.port) = (over.clone(), other.clone(), 0);
        return;
    }
    seen.hour.1 += cost;
    seen.labeled.insert(k.app.clone());
    rows.insert((k.host.clone(), k.port, k.proto));
}

/// Upper bound on the disk bytes one new traffic row takes: it is stored three times (table + two
/// indexes), each copy holding both strings plus ~64 bytes of numbers and record overhead, and
/// B-tree pages can be only a third full. Past ~1000 bytes SQLite also moves the rest of each copy
/// to 4 KB overflow pages of its own. Checked against real SQLite in the tests.
fn row_cost(app: &str, host: &str) -> usize {
    let len = app.len() + host.len();
    let overflow = if len > 900 { 3 * 4096 * (len / 4092 + 1) } else { 0 };
    3 * (3 * len + 64) + overflow
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn caps_rows_per_minute() {
        let (other, over): (Arc<str>, Arc<str>) = (Arc::from(OTHER), Arc::from(OVER_BUDGET));
        let mut seen = Seen::default();
        let key = |i: u32| Key { minute: 1, app: Arc::from("a"), host: Arc::from(format!("10.0.{}.{}", i / 256, i % 256)), port: 53, proto: 17 };
        for i in 0..MAX_ROWS_PER_APP_MINUTE as u32 {
            let mut k = key(i);
            cap(&mut seen, &mut k, &other, &over);
            assert_ne!(&*k.host, OTHER);
        }
        let mut k = key(5); // already seen: keeps its own row
        cap(&mut seen, &mut k, &other, &over);
        assert_eq!(&*k.host, "10.0.0.5");
        let mut k = key(9999); // one too many: folded
        cap(&mut seen, &mut k, &other, &over);
        assert_eq!((&*k.app, &*k.host, k.port), ("a", OTHER, 0));
        assert_eq!(seen.rows[&(1, Arc::from("a"))].len(), MAX_ROWS_PER_APP_MINUTE + 1); // + the OTHER row
    }

    #[test]
    fn row_cost_is_an_upper_bound_on_real_disk_use() {
        assert!(MAX_BYTES_PER_HOUR * 168 < 1 << 30, "a week of the budget must fit the 1 GiB cap");
        // Short, typical and long rows (up to and past the overflow point), in random order like real traffic.
        for (app_len, host_len) in [(8, 7), (60, 25), (260, 253), (640, 253), (744, 253), (985, 13), (5000, 253)] {
            let mut c = rusqlite::Connection::open_in_memory().unwrap();
            c.execute_batch(db::SCHEMA).unwrap();
            let pages = |c: &rusqlite::Connection| c.pragma_query_value(None, "page_count", |r| r.get::<_, i64>(0)).unwrap() as usize;
            let start = pages(&c);
            let (mut cost, mut x) = (0, 2_463_534_242u32);
            for minute in 0..60 {
                let batch: HashMap<Key, (u64, u64)> = (0..300)
                    .map(|_| {
                        x ^= x << 13;
                        x ^= x >> 17;
                        x ^= x << 5;
                        let app = format!(r"C:\p{}\{}", x % 50, x % 7);
                        let host = format!("{}", x % 1_000_000);
                        let pad = |s: String, n: usize| format!("{s}{}", "a".repeat(n.saturating_sub(s.len())));
                        (Key { minute, app: Arc::from(pad(app, app_len)), host: Arc::from(pad(host, host_len)), port: (x % 65_000) as u16, proto: 6 }, (u64::MAX / 2, u64::MAX / 2))
                    })
                    .collect();
                cost += batch.keys().map(|k| row_cost(&k.app, &k.host)).sum::<usize>();
                db::flush(&mut c, &batch, &[]).unwrap();
            }
            let used = (pages(&c) - start) * 4096;
            assert!(used <= cost, "rows of {app_len}+{host_len} chars: {used} bytes on disk, estimated {cost}");
        }
    }

    #[test]
    fn hourly_budget_covers_new_programs_and_their_labels() {
        // Names in falling order fill pages worst; every row is a new program with the longest label.
        let (other, over): (Arc<str>, Arc<str>) = (Arc::from(OTHER), Arc::from(OVER_BUDGET));
        for (app_len, label_len) in [(30, 800), (60, 800), (150, 800), (190, 800), (210, 800), (260, 800), (500, 800), (500, 0), (770, 0), (887, 0)] {
            let mut c = rusqlite::Connection::open_in_memory().unwrap();
            c.execute_batch(db::SCHEMA).unwrap();
            let pages = |c: &rusqlite::Connection| c.pragma_query_value(None, "page_count", |r| r.get::<_, i64>(0)).unwrap() as usize;
            let (start, mut seen, mut n, mut cost) = (pages(&c), Seen::default(), 900, 0);
            for minute in 0..60 {
                let (mut batch, mut labels) = (HashMap::new(), Vec::new());
                for _ in 0..10 {
                    n -= 1;
                    let app: Arc<str> = Arc::from(format!(r"C:\{n:06}{}", "a".repeat(app_len - 9)));
                    let mut k = Key { minute, app: app.clone(), host: Arc::from("93.184.216.34"), port: 443, proto: 6 };
                    if label_len > 0 {
                        cap(&mut seen, &mut k, &other, &over);
                        assert_eq!(k.app, app, "the test must stay under the budget");
                        labels.push((app, "x".repeat(label_len)));
                    } else {
                        cost += row_cost(&k.app, &k.host);
                    }
                    batch.insert(k, (u64::MAX / 2, u64::MAX / 2));
                }
                db::flush(&mut c, &batch, &labels).unwrap();
            }
            let (used, cost) = ((pages(&c) - start) * 4096, cost + seen.hour.1);
            assert!(used <= cost, "{app_len}-byte paths, {label_len}-byte labels: {used} bytes on disk, estimated {cost}");
        }
    }

    #[test]
    fn many_programs_cant_flood_past_the_hourly_budget() {
        let (other, over): (Arc<str>, Arc<str>) = (Arc::from(OTHER), Arc::from(OVER_BUDGET));
        let mut seen = Seen::default();
        let (mut kept, mut folded) = (0usize, 0usize);
        // The bug: 1000 exe copies x 300 rows each were all admitted, filling the 1 GB cap within hours.
        for copy in 0..1000 {
            for i in 0..300u32 {
                let mut k = Key { minute: 60, app: Arc::from(format!(r"C:\Users\u\copy{copy}\flood.exe")), host: Arc::from(format!("192.0.2.{}", i % 256)), port: i as u16, proto: 17 };
                cap(&mut seen, &mut k, &other, &over);
                if &*k.app == OVER_BUDGET { folded += 1 } else { kept += 1 }
            }
        }
        assert!(seen.hour.1 <= MAX_BYTES_PER_HOUR);
        assert!(kept < 30_000 && folded > 250_000, "kept {kept}, folded {folded}");
        // A new hour starts a fresh budget.
        let mut k = Key { minute: 120, app: Arc::from(r"C:\a.exe"), host: Arc::from("example.com"), port: 443, proto: 6 };
        cap(&mut seen, &mut k, &other, &over);
        assert_eq!(&*k.app, r"C:\a.exe");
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
