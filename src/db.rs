//! Local SQLite store: per-minute traffic per (program, host, port, protocol), kept for 7 days.

use rusqlite::{Connection, OpenFlags, params};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

pub fn data_dir() -> PathBuf {
    crate::winutil::program_data().join("NetStop")
}

pub fn db_path() -> PathBuf {
    data_dir().join("traffic.db")
}

pub(crate) const SCHEMA: &str = "
PRAGMA journal_mode=DELETE;
CREATE TABLE IF NOT EXISTS traffic(
  minute INTEGER NOT NULL, app TEXT NOT NULL, host TEXT NOT NULL,
  port INTEGER NOT NULL, proto INTEGER NOT NULL,
  up INTEGER NOT NULL DEFAULT 0, down INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(minute, app, host, port, proto)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS apps(app TEXT PRIMARY KEY, label TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS names(app TEXT PRIMARY KEY, name TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS traffic_app ON traffic(app, minute);
CREATE INDEX IF NOT EXISTS traffic_host ON traffic(host, minute);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v INTEGER NOT NULL) WITHOUT ROWID;
";

/// Read-write; creates the schema. Used by install, the recorder and the (elevated) window.
/// Never creates the folder: only `install` does, with locked-down permissions.
pub fn open_rw() -> rusqlite::Result<Connection> {
    check_dir()?;
    let c = Connection::open_with_flags(db_path(), OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    c.busy_timeout(Duration::from_secs(5))?;
    c.execute_batch(SCHEMA)?;
    // Hard size cap (~1 GB at 4 KB pages) so traffic floods can't fill the system drive.
    c.pragma_update(None, "max_page_count", 262_144)?;
    Ok(c)
}

/// Read-only. Used by the (elevated) window and the recorder's copier.
pub fn open_ro() -> rusqlite::Result<Connection> {
    open_read(&db_path())
}

/// The installing user may read only this subfolder (set at install), never traffic.db itself: a
/// reader's lock on the live file would block the recorder's commits.
pub fn view_dir() -> PathBuf {
    data_dir().join("view")
}

fn view_path() -> PathBuf {
    view_dir().join("traffic.db")
}

/// Read-only copy for the browser extension's host, which runs as the user without admin rights.
/// Up to about a minute old (see `publish_view`).
pub fn open_view() -> rusqlite::Result<Connection> {
    open_read(&view_path())
}

/// Rollback-journal mode (not WAL) so a reader never needs write access to the folder.
fn open_read(path: &std::path::Path) -> rusqlite::Result<Connection> {
    check_dir()?;
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    c.busy_timeout(Duration::from_secs(5))?;
    Ok(c)
}

/// Replaces the user-readable copy with a fresh snapshot of `c`. The snapshot is written in the
/// admin-only folder, where no user can open or lock it, then moved into view\. Run it off the
/// recorder's write loop: a user can hold the old copy open (the move then fails until they let
/// go) or oplock it (the move then waits), and neither may stop recording.
pub fn publish_view(c: &Connection) -> Result<(), String> {
    publish(c, &data_dir().join("view.tmp"), &view_path())
}

fn publish(c: &Connection, tmp: &std::path::Path, dst: &std::path::Path) -> Result<(), String> {
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::Security::Authorization::{SE_FILE_OBJECT, SetNamedSecurityInfoW};
    use windows::Win32::Security::{ACL, ACL_REVISION, DACL_SECURITY_INFORMATION, InitializeAcl, UNPROTECTED_DACL_SECURITY_INFORMATION};
    use windows::Win32::Storage::FileSystem::{MOVEFILE_REPLACE_EXISTING, MoveFileExW};
    use windows::core::HSTRING;
    let _ = std::fs::remove_file(tmp); // left by a failed move; VACUUM INTO needs a new file
    c.execute("VACUUM INTO ?1", [tmp.to_string_lossy()]).map_err(|e| format!("snapshot: {e}"))?;
    unsafe {
        MoveFileExW(&HSTRING::from(tmp.as_os_str()), &HSTRING::from(dst.as_os_str()), MOVEFILE_REPLACE_EXISTING).map_err(|e| format!("replace {}: {e}", dst.display()))?;
        // A moved file keeps the ACL it was made with (admins only); inherit the view folder's instead.
        let mut empty = ACL::default();
        InitializeAcl(&mut empty, size_of::<ACL>() as u32, ACL_REVISION).map_err(|e| e.to_string())?;
        let info = DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION;
        let r = SetNamedSecurityInfoW(&HSTRING::from(dst.as_os_str()), SE_FILE_OBJECT, info, None, None, Some(&empty as *const ACL), None);
        if r != ERROR_SUCCESS {
            return Err(format!("permissions of {}: {r:?}", dst.display()));
        }
    }
    Ok(())
}

/// Any account can create C:\ProgramData\NetStop before NetStop is installed (or after an uninstall),
/// so the window run without install would read a planted database. Open it only when the folder
/// exists, is a real folder owned by Administrators or SYSTEM, and NetStop is installed.
fn check_dir() -> rusqlite::Result<()> {
    let dir = data_dir();
    match crate::install::data_dir_trusted(&dir) {
        Ok(true) if crate::install::installed() => Ok(()), // false when missing: never one lookup for trust and another for existence
        _ => Err(rusqlite::Error::InvalidPath(dir)),
    }
}

#[derive(Hash, PartialEq, Eq, Clone)]
pub struct Key {
    pub minute: i64,
    pub app: std::sync::Arc<str>,
    pub host: std::sync::Arc<str>,
    pub port: u16,
    pub proto: u8,
}

/// Adds the counts to whatever is already stored for that minute.
pub fn flush(c: &mut Connection, rows: &HashMap<Key, (u64, u64)>, labels: &[(std::sync::Arc<str>, String)]) -> rusqlite::Result<()> {
    let tx = c.transaction()?;
    {
        let mut st = tx.prepare_cached(
            "INSERT INTO traffic(minute,app,host,port,proto,up,down) VALUES(?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT DO UPDATE SET up=up+excluded.up, down=down+excluded.down",
        )?;
        for (k, (up, down)) in rows {
            st.execute(params![k.minute, &*k.app, &*k.host, k.port, k.proto, *up as i64, *down as i64])?;
        }
        let mut st = tx.prepare_cached("INSERT INTO apps(app,label) VALUES(?1,?2) ON CONFLICT DO UPDATE SET label=excluded.label")?;
        for (app, label) in labels {
            st.execute(params![&**app, label])?;
        }
        tx.execute("INSERT INTO meta(k,v) VALUES('last_write',?1) ON CONFLICT DO UPDATE SET v=excluded.v", [chrono::Utc::now().timestamp()])?;
    }
    tx.commit()
}

/// Keeps today plus the 6 days before it (local time); everything older is deleted.
pub fn prune(c: &Connection) -> rusqlite::Result<usize> {
    let cutoff = crate::report::local_midnight_days_ago(6) / 60;
    c.execute("DELETE FROM traffic WHERE minute < ?1", [cutoff])
        .and_then(|n| c.execute("DELETE FROM apps WHERE app NOT IN (SELECT DISTINCT app FROM traffic)", []).map(|_| n))
}

/// True when a write failed because the size cap (or the disk) is full.
pub fn is_full(e: &rusqlite::Error) -> bool {
    matches!(e, rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::DiskFull)
}

/// At the size cap, deletes the oldest hour of traffic even if it is under 7 days old. Prune is
/// age-only, so a flood of new rows would otherwise fail every write for days. Only at our own cap:
/// a full disk (which any user can cause) is not fixed by deleting history, so then nothing is deleted.
pub fn make_room(c: &Connection) -> rusqlite::Result<usize> {
    let pages = |p: &str| c.pragma_query_value(None, p, |r| r.get::<_, i64>(0));
    // A failed write rolled back, so the file sits a batch below the cap, not at it.
    if pages("page_count")? < pages("max_page_count")? / 10 * 9 {
        return Ok(0);
    }
    c.execute("DELETE FROM traffic WHERE minute < (SELECT MIN(minute) FROM traffic) + 60", [])
}

pub fn set_name(c: &Connection, app: &str, name: &str) -> rusqlite::Result<()> {
    let name = name.trim();
    if name.is_empty() {
        c.execute("DELETE FROM names WHERE app=?1", [app])?;
    } else {
        c.execute("INSERT INTO names(app,name) VALUES(?1,?2) ON CONFLICT DO UPDATE SET name=excluded.name", [app, name])?;
    }
    Ok(())
}

pub fn names(c: &Connection) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Ok(mut st) = c.prepare("SELECT app, name FROM names")
        && let Ok(rows) = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
    {
        out.extend(rows.flatten());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn full_database_makes_room() {
        let mut c = Connection::open_in_memory().unwrap();
        c.execute_batch(SCHEMA).unwrap();
        c.pragma_update(None, "max_page_count", 1024).unwrap(); // 4 MB; one batch is ~1-2% of it, as in real use
        let batch = |m: i64, n: u32| {
            (0..n)
                .map(|i| (Key { minute: m, app: Arc::from(format!(r"C:\Users\u\copy{}\x.exe", i % 50)), host: Arc::from(format!("10.0.{}.{}", i / 256, i % 256)), port: 443, proto: 6 }, (1, 1)))
                .collect::<HashMap<_, _>>()
        };
        // The bug: recent rows alone reach the cap, age-based prune frees nothing, every flush fails.
        let mut m = chrono::Utc::now().timestamp() / 60 - 600;
        // Below the cap (e.g. a full disk, not a full database) nothing is deleted.
        flush(&mut c, &batch(m, 5), &[]).unwrap();
        assert_eq!(make_room(&c).unwrap(), 0);
        // The same map is retried below: a rebuilt one has another row order, which can pack tighter and fit.
        let (err, rows) = loop {
            let rows = batch(m, 300);
            if let Err(e) = flush(&mut c, &rows, &[]) {
                break (e, rows);
            }
            m += 1;
            assert!(m < chrono::Utc::now().timestamp() / 60, "cap never reached");
        };
        assert!(is_full(&err), "{err}");
        assert_eq!(prune(&c).unwrap(), 0);
        assert!(flush(&mut c, &rows, &[]).is_err());
        // The fix: dropping the oldest hour lets recording go on.
        assert!(make_room(&c).unwrap() > 0);
        flush(&mut c, &batch(m, 10), &[]).unwrap();
    }

    #[test]
    fn reader_lock_never_blocks_recorder() {
        let dir = std::env::temp_dir().join(format!("netstop-view-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let (live, tmp, dst) = (dir.join("traffic.db"), dir.join("view.tmp"), dir.join("copy.db"));
        let mut w = Connection::open(&live).unwrap();
        w.execute_batch(SCHEMA).unwrap();
        w.busy_timeout(Duration::ZERO).unwrap();
        let row = |m| HashMap::from([(Key { minute: m, app: "a".into(), host: "h".into(), port: 1, proto: 6 }, (1, 1))]);
        flush(&mut w, &row(1), &[]).unwrap();
        let ro = |p: &std::path::Path| Connection::open_with_flags(p, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let hold = |c: &Connection| {
            c.execute_batch("BEGIN").unwrap();
            c.query_row("SELECT count(*) FROM traffic", [], |r| r.get::<_, i64>(0)).unwrap()
        };

        // The bug: a reader holding the live file blocks every commit.
        let reader = ro(&live);
        hold(&reader);
        assert!(flush(&mut w, &row(2), &[]).is_err());
        drop(reader);

        // The fix: readers get a copy; holding it blocks nothing.
        publish(&ro(&live), &tmp, &dst).unwrap();
        let reader = ro(&dst);
        assert_eq!(hold(&reader), 1);
        flush(&mut w, &row(2), &[]).unwrap();
        // Replacing a copy that is still open fails at once (no wait) and recording goes on.
        assert!(publish(&ro(&live), &tmp, &dst).is_err());
        flush(&mut w, &row(3), &[]).unwrap();
        drop(reader);
        publish(&ro(&live), &tmp, &dst).unwrap();
        assert_eq!(hold(&ro(&dst)), 3);
        drop(w);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
