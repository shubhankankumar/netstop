//! Who is PID x? Turns process IDs into stable app keys ("C:\path\app.exe", or
//! "C:\..\svchost.exe|service" for Windows services), plus window/version lookups.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, HWND, LPARAM};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};
use windows::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, GetUnicastIpAddressTable, MIB_IF_TABLE2, MIB_UNICASTIPADDRESS_TABLE};
use windows::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW, SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE,
    SERVICE_ACTIVE, SERVICE_WIN32,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW};
use windows::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowTextLengthW, GetWindowThreadProcessId, IsWindowVisible};
use windows::core::{BOOL, HSTRING, PCWSTR, PWSTR};

/// PID -> app key. An entry is replaced when Windows reports a new process with that PID
/// (`started`), so a reused PID never keeps the old name. svchost entries are re-checked
/// because services move in and out of shared hosts.
pub struct Resolver {
    cache: HashMap<u32, (Arc<str>, Option<Instant>)>,
    services: HashMap<u32, Vec<String>>,
    services_at: Option<Instant>,
}

impl Resolver {
    pub fn new() -> Self {
        Resolver { cache: HashMap::new(), services: HashMap::new(), services_at: None }
    }

    pub fn resolve(&mut self, pid: u32) -> Arc<str> {
        let now = Instant::now();
        if let Some((k, recheck)) = self.cache.get(&pid)
            && recheck.is_none_or(|t| now < t)
        {
            return k.clone();
        }
        self.lookup(pid, None, now)
    }

    /// A process just started. `nt_image` is its kernel path, used if it has already exited.
    pub fn started(&mut self, pid: u32, nt_image: &str) {
        self.lookup(pid, Some(nt_image), Instant::now());
    }

    fn lookup(&mut self, pid: u32, nt_image: Option<&str>, now: Instant) -> Arc<str> {
        let (key, recheck): (Arc<str>, Option<Instant>) = match pid {
            0 | 4 => (Arc::from("System"), None),
            _ => match image_path(pid).or_else(|| nt_image.and_then(dos_path)) {
                Some(p) if p.to_ascii_lowercase().ends_with("\\svchost.exe") => {
                    if !self.services.contains_key(&pid) && self.services_at.is_none_or(|t| now.duration_since(t) > Duration::from_secs(2)) {
                        self.services = service_pids();
                        self.services_at = Some(now);
                    }
                    match self.services.get(&pid) {
                        Some(s) => (Arc::from(format!("{p}|{}", s.join(","))), Some(now + Duration::from_secs(60))),
                        None => (Arc::from(p), Some(now + Duration::from_secs(5))),
                    }
                }
                Some(p) => (Arc::from(p), None),
                None => (Arc::from(format!("pid:{pid}")), None),
            },
        };
        // shortcut: wipe at 16k PIDs instead of tracking exits; only names of long-ended processes are lost.
        if self.cache.len() > 16_384 {
            self.cache.clear();
        }
        self.cache.insert(pid, (key.clone(), recheck));
        key
    }
}

/// `\Device\HarddiskVolume3\x\a.exe` -> `C:\x\a.exe` (kernel paths from process-start events).
fn dos_path(nt: &str) -> Option<String> {
    use windows::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};
    let drives = unsafe { GetLogicalDrives() };
    (0..26u8).filter(|i| drives & (1 << i) != 0).find_map(|i| {
        let letter = format!("{}:", (b'A' + i) as char);
        let mut buf = [0u16; 512];
        let n = unsafe { QueryDosDeviceW(&HSTRING::from(letter.as_str()), Some(&mut buf)) } as usize;
        let dev = String::from_utf16_lossy(buf[..n].split(|&c| c == 0).next()?);
        let rest = nt.strip_prefix(dev.as_str()).filter(|r| !dev.is_empty() && r.starts_with('\\'))?;
        Some(format!("{letter}{rest}"))
    })
}

pub fn image_path(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 32 * 1024]; // long-path limit
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len).is_ok();
        let _ = CloseHandle(h);
        ok.then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }
}

/// PID -> running service short names, for splitting svchost.exe into real services.
fn service_pids() -> HashMap<u32, Vec<String>> {
    let mut out: HashMap<u32, Vec<String>> = HashMap::new();
    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) else { return out };
        // u64 buffer so the structs read out of it are aligned.
        let mut buf = vec![0u64; 32 * 1024];
        let (mut needed, mut count, mut resume) = (0u32, 0u32, 0u32);
        loop {
            let bytes = std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, buf.len() * 8);
            let r = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, Some(bytes), &mut needed, &mut count, Some(&mut resume), PCWSTR::null());
            let items = std::slice::from_raw_parts(buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW, count as usize);
            for it in items {
                let pid = it.ServiceStatusProcess.dwProcessId;
                if pid != 0 {
                    out.entry(pid).or_default().push(it.lpServiceName.to_string().unwrap_or_default());
                }
            }
            // Only ERROR_MORE_DATA means "grow and continue from `resume`"; any other error ends it.
            match r {
                Err(e) if e.code() == ERROR_MORE_DATA.to_hresult() && buf.len() < 1024 * 1024 => {
                    buf.resize(buf.len().max(needed as usize / 8 + 1), 0);
                }
                _ => break,
            }
        }
        let _ = CloseServiceHandle(scm);
    }
    out
}

/// The exe's "File description" through Windows' own API, which opens the file by name. Kept only
/// to check `description_from` against it.
#[cfg(test)]
fn file_description(path: &str) -> Option<String> {
    use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
    let wpath = crate::winutil::wide(path);
    unsafe {
        let size = GetFileVersionInfoSizeW(PCWSTR(wpath.as_ptr()), None);
        if size == 0 || size > 16 * 1024 * 1024 {
            return None;
        }
        let mut data = vec![0u8; size as usize];
        GetFileVersionInfoW(PCWSTR(wpath.as_ptr()), None, size, data.as_mut_ptr() as _).ok()?;
        let mut p: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        let q = crate::winutil::wide(r"\VarFileInfo\Translation");
        if !VerQueryValueW(data.as_ptr() as _, PCWSTR(q.as_ptr()), &mut p, &mut len).as_bool() || len < 4 {
            return None;
        }
        let lang = *(p as *const u16);
        let cp = *(p as *const u16).add(1);
        let q = crate::winutil::wide(&format!(r"\StringFileInfo\{lang:04x}{cp:04x}\FileDescription"));
        if !VerQueryValueW(data.as_ptr() as _, PCWSTR(q.as_ptr()), &mut p, &mut len).as_bool() || len == 0 {
            return None;
        }
        let s = std::slice::from_raw_parts(p as *const u16, len as usize);
        let s = String::from_utf16_lossy(s.split(|&c| c == 0).next().unwrap_or(s));
        Some(s.trim().to_string()).filter(|s| !s.is_empty())
    }
}

/// The exe's "File description" (e.g. "Antimalware Service Executable"), read from an already open
/// file: the PE resource table leads to the version resource, which is then walked for the
/// description. The file is a user's, so every offset and length is checked; nothing here can
/// panic or read outside what was read in.
fn description_from(f: &std::fs::File) -> Option<String> {
    use std::os::windows::fs::FileExt;
    let at = |off: u64, len: usize| -> Option<Vec<u8>> {
        let mut b = vec![0u8; len];
        let mut n = 0;
        while n < len {
            let r = f.seek_read(&mut b[n..], off.checked_add(n as u64)?).ok()?;
            if r == 0 {
                return None;
            }
            n += r;
        }
        Some(b)
    };
    let u16_at = |o: u64| at(o, 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |o: u64| at(o, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    if at(0, 2)? != b"MZ" {
        return None;
    }
    let pe = u64::from(u32_at(0x3c)?);
    if at(pe, 4)? != b"PE\0\0" {
        return None;
    }
    let sections = u64::from(u16_at(pe + 6)?).min(96);
    let opt = pe + 24;
    let dirs = opt + if u16_at(opt)? == 0x20b { 112 } else { 96 }; // PE32+ / PE32 data directories
    let rsrc = u32_at(dirs + 2 * 8)?; // entry 2: resources
    let table = opt + u64::from(u16_at(pe + 20)?);
    // A resource address (RVA) to its offset in the file, through the section table.
    let file_off = |rva: u32| -> Option<u64> {
        (0..sections).find_map(|i| {
            let s = table + i * 40;
            let (va, size, raw) = (u32_at(s + 12)?, u32_at(s + 8)?.max(u32_at(s + 16)?), u32_at(s + 20)?);
            (rva >= va && rva - va < size).then(|| u64::from(raw) + u64::from(rva - va))
        })
    };
    let root = file_off(rsrc)?;
    // Resource directory: 16-byte header (named count at 12, id count at 14), then 8-byte entries of
    // (id, offset from root; high bit = another directory).
    let entry = |dir: u64, id: Option<u32>| -> Option<u32> {
        let n = (u64::from(u16_at(dir + 12)?) + u64::from(u16_at(dir + 14)?)).min(4096);
        (0..n).find_map(|i| {
            let e = dir + 16 + i * 8;
            (id.is_none_or(|id| u32_at(e) == Some(id))).then(|| u32_at(e + 4)).flatten()
        })
    };
    let sub = |off: u32| (off & 0x8000_0000 != 0).then(|| root + u64::from(off & 0x7fff_ffff));
    let names = sub(entry(root, Some(16))?)?; // RT_VERSION
    let langs = sub(entry(names, None)?)?;
    let leaf = entry(langs, None)?;
    if leaf & 0x8000_0000 != 0 {
        return None;
    }
    let data = root + u64::from(leaf);
    let len = u32_at(data + 4)? as usize;
    if len > 1 << 20 {
        return None;
    }
    let ver = at(file_off(u32_at(data)?)?, len)?;
    version_description(&ver)
}

/// One node of a VS_VERSIONINFO tree at `off`: its key, value bytes and where its children lie.
fn ver_node(d: &[u8], off: usize) -> Option<(String, &[u8], std::ops::Range<usize>)> {
    let word = |o: usize| d.get(o..o.checked_add(2)?).map(|b| usize::from(u16::from_le_bytes([b[0], b[1]])));
    let (len, vlen, text) = (word(off)?, word(off + 2)?, word(off + 4)? == 1);
    let end = off.checked_add(len)?;
    if len < 6 || end > d.len() {
        return None;
    }
    let mut key = Vec::new();
    let mut p = off + 6;
    loop {
        let c = word(p)? as u16;
        p += 2;
        if c == 0 {
            break;
        }
        key.push(c);
        if p >= end {
            return None;
        }
    }
    let p = ((p + 3) & !3).min(end);
    let vend = p.saturating_add(if text { vlen * 2 } else { vlen }).min(end);
    Some((String::from_utf16_lossy(&key), &d[p..vend], ((vend + 3) & !3).min(end)..end))
}

/// The nodes in `r`, one after another (each starts on a 4-byte boundary).
fn ver_children(d: &[u8], r: std::ops::Range<usize>) -> Vec<(String, &[u8], std::ops::Range<usize>)> {
    let mut out = Vec::new();
    let mut off = r.start;
    while off + 6 <= r.end && out.len() < 1024 {
        let Some(node) = ver_node(d, off) else { break };
        let len = usize::from(u16::from_le_bytes([d[off], d[off + 1]]));
        out.push(node);
        off = (off + len + 3) & !3;
    }
    out
}

/// FileDescription from a version resource: from the string table its Translation names (as
/// Windows' VerQueryValue lookup does), else from the first table that has one.
fn version_description(d: &[u8]) -> Option<String> {
    let (key, _, kids) = ver_node(d, 0)?;
    if key != "VS_VERSION_INFO" {
        return None;
    }
    let top = ver_children(d, kids);
    let want = top.iter().filter(|(k, ..)| k == "VarFileInfo").flat_map(|(_, _, r)| ver_children(d, r.clone())).find(|(k, v, _)| k == "Translation" && v.len() >= 4).map(|(_, v, _)| {
        format!("{:04x}{:04x}", u16::from_le_bytes([v[0], v[1]]), u16::from_le_bytes([v[2], v[3]]))
    });
    let tables: Vec<_> = top.iter().filter(|(k, ..)| k == "StringFileInfo").flat_map(|(_, _, r)| ver_children(d, r.clone())).collect();
    let desc = |(_, _, r): &(String, &[u8], std::ops::Range<usize>)| {
        ver_children(d, r.clone()).into_iter().find(|(k, ..)| k == "FileDescription").and_then(|(_, v, _)| {
            let w: Vec<u16> = v.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect();
            Some(String::from_utf16_lossy(&w).trim().to_string()).filter(|s| !s.is_empty())
        })
    };
    let preferred = want.and_then(|w| tables.iter().find(|t| t.0.eq_ignore_ascii_case(&w)).and_then(desc));
    preferred.or_else(|| tables.iter().find_map(desc))
}

/// Opens each folder on the way to `path` (from the drive root down) and then the file, without
/// following links, and returns None if any of them is a link or junction. The handles deny delete
/// sharing, so while they are held nothing on the path can be renamed, deleted or replaced. The
/// last handle is the file itself, open for reading. (A non-empty folder can't become a link.)
fn pin_local(path: &str) -> Option<Vec<std::os::windows::io::OwnedHandle>> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::{Component, Path};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
        FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING,
    };
    let p = Path::new(path);
    if p.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return None;
    }
    let mut parts: Vec<&Path> = p.ancestors().collect();
    parts.reverse();
    let last = parts.len() - 1;
    let mut held = Vec::new();
    for (i, part) in parts.into_iter().enumerate().skip(1) {
        // Folders also share write (others may be adding files to them); the exe shares read only,
        // so its contents can't change while it is read.
        let (access, share) = if i == last { (FILE_GENERIC_READ.0, FILE_SHARE_READ) } else { (FILE_READ_ATTRIBUTES.0, FILE_SHARE_READ | FILE_SHARE_WRITE) };
        let h = unsafe { CreateFileW(&HSTRING::from(part.as_os_str()), access, share, None, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, None) }.ok()?;
        let h = unsafe { OwnedHandle::from_raw_handle(h.0) };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        unsafe { GetFileInformationByHandle(HANDLE(h.as_raw_handle()), &mut info) }.ok()?;
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            return None;
        }
        held.push(h);
    }
    Some(held)
}

/// Plain name for an app key, using the exe's description as a fallback.
pub fn label(key: &str) -> String {
    let path = key.split('|').next().unwrap_or(key);
    // Never open a network path (\\host\share\x.exe, or a drive letter mapped to a share): the
    // recorder is SYSTEM and would send the PC's credentials to that host.
    let local = path.as_bytes().get(1..3) == Some(b":\\".as_slice())
        && matches!(unsafe { windows::Win32::Storage::FileSystem::GetDriveTypeW(&windows::core::HSTRING::from(&path[..3])) }, 2 | 3); // removable, fixed
    // Links and junctions on the path are refused, and the version info is read from that open
    // file, never by name again.
    let desc = if local { pin_local(path).and_then(|mut held| description_from(&std::fs::File::from(held.pop()?))) } else { None };
    // Capped so a huge version string can't push the browser bridge's reply past Chrome's 1 MB limit.
    crate::names::plain(key, desc.as_deref()).chars().take(200).collect()
}

/// Exe paths that own a visible, titled window. Matched by program, not PID: browsers send
/// from a windowless network-service child process.
pub fn windowed_exes() -> HashSet<String> {
    unsafe extern "system" fn cb(h: HWND, l: LPARAM) -> BOOL {
        unsafe {
            if IsWindowVisible(h).as_bool() && GetWindowTextLengthW(h) > 0 {
                let mut pid = 0;
                GetWindowThreadProcessId(h, Some(&mut pid));
                (*(l.0 as *mut HashSet<u32>)).insert(pid);
            }
        }
        BOOL(1)
    }
    let mut set = HashSet::new();
    unsafe {
        let _ = EnumWindows(Some(cb), LPARAM(&mut set as *mut _ as isize));
    }
    set.into_iter().filter_map(image_path).collect()
}

/// This machine's own IP addresses (to tell local from remote, and skip PC-to-itself traffic).
pub fn local_ips() -> HashSet<IpAddr> {
    let mut set = HashSet::new();
    unsafe {
        let mut t: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        if GetUnicastIpAddressTable(AF_UNSPEC, &mut t).is_ok() && !t.is_null() {
            let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), (*t).NumEntries as usize);
            for r in rows {
                let a = &r.Address;
                if a.si_family == AF_INET {
                    set.insert(IpAddr::from(a.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()));
                } else if a.si_family == AF_INET6 {
                    set.insert(IpAddr::from(a.Ipv6.sin6_addr.u.Byte));
                }
            }
            FreeMibTable(t as _);
        }
    }
    set
}

/// Total bytes (in, out) on physical Wi-Fi / Ethernet / mobile adapters that are up.
/// Headers, ARP, ping etc. are included here but not in per-program counts.
pub fn adapter_totals() -> (u64, u64) {
    let (mut rx, mut tx) = (0, 0);
    unsafe {
        let mut t: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut t).is_ok() && !t.is_null() {
            let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), (*t).NumEntries as usize);
            for r in rows {
                let f = r.InterfaceAndOperStatusFlags._bitfield;
                let hardware = f & 1 != 0 && f & 2 == 0; // physical, not a filter-driver layer (would double count)
                let kind_ok = matches!(r.Type, 6 | 71 | 243); // Ethernet, Wi-Fi, mobile broadband
                if hardware && kind_ok && r.OperStatus.0 == 1 {
                    rx += r.InOctets;
                    tx += r.OutOctets;
                }
            }
            FreeMibTable(t as _);
        }
    }
    (rx, tx)
}

#[cfg(test)]
mod tests {
    #[test]
    fn pin_local_refuses_links() {
        let dir = std::env::temp_dir().join(format!("netstop-pin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("real")).unwrap();
        std::fs::write(dir.join("real").join("a.exe"), b"x").unwrap();
        let real = dir.join("real").join("a.exe");
        assert!(super::pin_local(real.to_str().unwrap()).is_some());
        // The bug: a link on the path (here a junction; a symlink to \host\share works the same) was followed.
        let link = dir.join("link");
        let ok = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(dir.join("real")).output().unwrap().status.success();
        assert!(ok, "could not create a junction");
        assert!(super::pin_local(link.join("a.exe").to_str().unwrap()).is_none());
        assert!(super::pin_local(&format!(r"{}\..\real\a.exe", link.display())).is_none());
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod version_tests {
    #[test]
    fn reads_the_same_description_as_windows() {
        let sys = crate::winutil::system32("");
        let mut checked = 0;
        for exe in ["notepad.exe", "cmd.exe", "svchost.exe", "explorer.exe", "taskmgr.exe", "msiexec.exe", "whoami.exe", "icacls.exe", "schtasks.exe", "kernel32.dll", "shell32.dll", "ntdll.dll"] {
            let path = sys.join(exe);
            let Some(want) = super::file_description(path.to_str().unwrap()) else { continue };
            let held = super::pin_local(path.to_str().unwrap()).map(|mut h| h.pop().unwrap());
            let got = held.and_then(|h| super::description_from(&std::fs::File::from(h)));
            assert_eq!(got.as_deref(), Some(want.as_str()), "{exe}");
            checked += 1;
        }
        assert!(checked >= 8, "only {checked} system files had a description");
    }

    #[test]
    fn junk_files_give_no_description() {
        let dir = std::env::temp_dir().join(format!("netstop-ver-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Truncations of a real exe at many points, and corrupted headers: never a panic.
        let real = std::fs::read(crate::winutil::system32("notepad.exe")).unwrap();
        let mut cases: Vec<Vec<u8>> = (0..real.len()).step_by(real.len() / 200 + 1).map(|n| real[..n].to_vec()).collect();
        cases.push(b"MZ".to_vec());
        let mut bad = real.clone();
        bad[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        cases.push(bad);
        for (i, data) in cases.iter().enumerate() {
            let p = dir.join(format!("{i}.exe"));
            std::fs::write(&p, data).unwrap();
            let f = std::fs::File::open(&p).unwrap();
            let _ = super::description_from(&f);
        }
        // Fuzz the version block parser directly.
        for seed in 0..2000u32 {
            let mut x = seed.wrapping_mul(2_654_435_761);
            let d: Vec<u8> = (0..(seed % 300) as usize).map(|_| { x ^= x << 13; x ^= x >> 17; x ^= x << 5; x as u8 }).collect();
            let _ = super::version_description(&d);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
