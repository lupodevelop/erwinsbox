//! What the kernel says about a process: its executable, its arguments as separate elements, its
//! user and its start time. Nothing here parses a flattened command line.
//!
//! An answer is `Gone` only when the system reports that the process does not exist. A failed,
//! denied or unavailable query is `Unknown`, as is anything ambiguous. Supported: macOS (libproc and
//! `KERN_PROCARGS2`) and Linux (`/proc`). Elsewhere every query is `Unknown`, so nothing that
//! depends on it is ever signalled or deleted.
use std::path::PathBuf;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Info {
    pub pid: u32,
    /// The kernel's start time, as text: equal values mean the same process, unless the pid was
    /// reused within the clock's resolution.
    pub started: String,
    pub uid: u32,
    pub exe: PathBuf,
    pub argv: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Query {
    Gone,
    Is(Info),
    Unknown,
}

/// 0 and values above `i32::MAX` would address a process group or every process.
pub fn pid_t(pid: u32) -> Option<libc::pid_t> {
    (pid != 0 && pid <= i32::MAX as u32).then_some(pid as libc::pid_t)
}

/// Every pid a listing call reports. `list(buffer, capacity)` fills at most `capacity` pids and
/// returns how many it wrote (the unit is pids, as `proc_listallpids` counts them), or <= 0 on an
/// error; `capacity` 0 asks only for a count. A buffer the call filled completely may have been cut
/// short, so it is retried larger, a bounded number of times: a list that cannot be shown to be
/// complete is None, never a shorter list taken for the whole.
pub fn collect_pids(list: &mut dyn FnMut(&mut [libc::pid_t]) -> i32) -> Option<Vec<libc::pid_t>> {
    let mut capacity = list(&mut []);
    if capacity <= 0 {
        return None;
    }
    for _ in 0..6 {
        capacity = capacity.checked_add(capacity / 4 + 64)?; // room for processes that start meanwhile
        let mut pids = vec![0 as libc::pid_t; capacity as usize];
        let got = list(&mut pids);
        if got <= 0 || got > capacity {
            return None; // an error, or a call that wrote past what it was given
        }
        if got < capacity {
            pids.truncate(got as usize);
            return Some(pids);
        }
        capacity = capacity.checked_mul(2)?; // completely filled: possibly cut short
    }
    None
}

/// A process of ours whose arguments cannot be read is left out of a scan only when its executable
/// can be read and could not be Tor: whatever its arguments are, it is not the one we look for. If
/// even the executable is unknown, or it may be Tor, the scan is not complete.
pub fn skippable(exe: Option<&std::path::Path>, may_be_tor: &dyn Fn(&std::path::Path) -> bool) -> bool {
    exe.is_some_and(|e| !may_be_tor(e))
}

/// `KERN_PROCARGS2` layout: argc (native int), the executable path and its NULs, then argc
/// NUL-terminated arguments, then the environment. -> (executable path, arguments). A buffer that
/// does not hold argc arguments is refused: an empty first argument is not told from padding.
pub fn parse_procargs2(buf: &[u8]) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    let argc = i32::from_ne_bytes(buf.get(..4)?.try_into().ok()?);
    if !(0..=65_536).contains(&argc) {
        return None;
    }
    let rest = &buf[4..];
    let end = rest.iter().position(|&b| b == 0)?;
    let path = rest[..end].to_vec();
    let mut i = end;
    while rest.get(i) == Some(&0) {
        i += 1;
    }
    let mut argv = Vec::new();
    for _ in 0..argc {
        let s = rest.get(i..)?;
        let e = s.iter().position(|&b| b == 0)?;
        argv.push(s[..e].to_vec());
        i += e + 1;
    }
    Some((path, argv))
}

/// `/proc/<pid>/cmdline`: arguments each ended by a NUL. An empty one (a zombie, a kernel thread)
/// says nothing.
pub fn parse_cmdline(buf: &[u8]) -> Option<Vec<Vec<u8>>> {
    let body = buf.strip_suffix(&[0])?;
    Some(body.split(|&b| b == 0).map(<[u8]>::to_vec).collect())
}

/// Field 22 of `/proc/<pid>/stat`, counted after the last `)` which ends the free-text name.
pub fn parse_starttime(stat: &str) -> Option<u64> {
    let after = &stat[stat.rfind(')')? + 1..];
    after.split_whitespace().nth(19)?.parse().ok()
}

#[cfg(target_os = "macos")]
mod sys {
    use super::*;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    fn errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum Fail {
        Gone,
        /// Not allowed to look: another user's process, or one that is changing state.
        Denied,
        Unknown,
    }

    fn fail() -> Fail {
        classify(errno())
    }

    /// Only ESRCH says that the process does not exist.
    fn classify(errno: i32) -> Fail {
        match errno {
            libc::ESRCH => Fail::Gone,
            libc::EPERM => Fail::Denied,
            _ => Fail::Unknown,
        }
    }

    /// What `proc_pidinfo` returned for a structure of `size` bytes: all of it, nothing (and then
    /// errno says why), or part of it, which is not the structure that was asked for.
    fn answer(got: libc::c_int, size: libc::c_int, errno: i32) -> Result<(), Fail> {
        if got == size {
            Ok(())
        } else if got <= 0 {
            Err(classify(errno))
        } else {
            Err(Fail::Unknown)
        }
    }

    pub fn bsdinfo(pid: libc::pid_t) -> Result<libc::proc_bsdinfo, Fail> {
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let got = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, &mut info as *mut _ as *mut libc::c_void, size) };
        answer(got, size, errno()).map(|_| info)
    }

    fn path(pid: libc::pid_t) -> Result<PathBuf, Fail> {
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
        if n <= 0 {
            return Err(fail());
        }
        buf.truncate(n as usize);
        Ok(PathBuf::from(OsString::from_vec(buf)))
    }

    fn args(pid: libc::pid_t) -> Result<Vec<Vec<u8>>, Fail> {
        procargs(pid).map(|(_, argv)| argv)
    }

    /// The executable path the kernel recorded at exec, and the arguments.
    fn procargs(pid: libc::pid_t) -> Result<(PathBuf, Vec<Vec<u8>>), Fail> {
        for _ in 0..2 {
            let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
            let mut len = 0usize;
            if unsafe { libc::sysctl(mib.as_mut_ptr(), 3, std::ptr::null_mut(), &mut len, std::ptr::null_mut(), 0) } != 0 {
                return Err(fail());
            }
            let mut buf = vec![0u8; len];
            if unsafe { libc::sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr() as *mut libc::c_void, &mut len, std::ptr::null_mut(), 0) } != 0 {
                if errno() == libc::ENOMEM {
                    continue; // the arguments grew between the two calls
                }
                return Err(fail());
            }
            buf.truncate(len);
            return parse_procargs2(&buf).map(|(exe, argv)| (PathBuf::from(OsString::from_vec(exe)), argv)).ok_or(Fail::Unknown);
        }
        Err(Fail::Unknown)
    }

    fn info(pid: u32, p: libc::pid_t, bsd: &libc::proc_bsdinfo) -> Query {
        if bsd.pbi_status == libc::SZOMB {
            return Query::Unknown; // nothing left to read, but it is not gone yet
        }
        let exe = match path(p) {
            Ok(e) => e,
            Err(Fail::Gone) => return Query::Gone,
            Err(_) => return Query::Unknown,
        };
        let argv = match args(p) {
            Ok(a) => a,
            Err(Fail::Gone) => return Query::Gone,
            Err(_) => return Query::Unknown,
        };
        Query::Is(Info { pid, started: format!("{}.{:06}", bsd.pbi_start_tvsec, bsd.pbi_start_tvusec), uid: bsd.pbi_uid, exe, argv })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn only_esrch_means_no_such_process() {
            assert_eq!(classify(libc::ESRCH), Fail::Gone);
            assert_eq!(classify(libc::EPERM), Fail::Denied);
            for e in [libc::EINVAL, libc::EIO, libc::ENOMEM, libc::EACCES, libc::EFAULT, 0] {
                assert_eq!(classify(e), Fail::Unknown, "errno {e}");
            }
        }

        #[test]
        fn a_short_or_empty_answer_is_not_the_structure() {
            assert_eq!(answer(100, 100, 0), Ok(()));
            assert_eq!(answer(0, 100, libc::ESRCH), Err(Fail::Gone));
            assert_eq!(answer(-1, 100, libc::EPERM), Err(Fail::Denied));
            assert_eq!(answer(40, 100, libc::ESRCH), Err(Fail::Unknown), "a partial answer, whatever errno holds");
            assert_eq!(answer(0, 100, libc::EINVAL), Err(Fail::Unknown));
        }
    }

    pub fn query(pid: u32) -> Query {
        let Some(p) = pid_t(pid) else { return Query::Unknown };
        match bsdinfo(p) {
            Ok(bsd) => info(pid, p, &bsd),
            Err(Fail::Gone) => Query::Gone,
            Err(_) => Query::Unknown,
        }
    }

    enum Owner {
        Gone,
        User(u32),
        Unknown,
    }

    /// The user of a process we are not allowed to inspect (another user's, or a protected one),
    /// from `ps`, which prints a bare number here and nothing, with status 1, for no such process.
    fn owner_of_uninspectable(pid: libc::pid_t) -> Owner {
        let Ok(out) = std::process::Command::new("/bin/ps").args(["-p", &pid.to_string(), "-o", "uid="]).env("LC_ALL", "C").output() else {
            return Owner::Unknown;
        };
        let text = String::from_utf8_lossy(&out.stdout);
        match (out.status.success(), text.trim().parse()) {
            (true, Ok(u)) => Owner::User(u),
            (false, _) if text.trim().is_empty() && out.status.code() == Some(1) => Owner::Gone,
            _ => Owner::Unknown,
        }
    }

    enum Verdict {
        Skip,
        Keep(Info),
        Unreadable,
    }

    /// One process of the scan: not ours or not running (skip), ours (keep), or unreadable. A
    /// process this user may not inspect is not one of this user's own, but only a confirmed
    /// different owner (or a confirmed absence) says so.
    fn judge(p: libc::pid_t, uid: u32, may_be_tor: &dyn Fn(&std::path::Path) -> bool) -> Verdict {
        match bsdinfo(p) {
            Err(Fail::Gone) => Verdict::Skip,
            Err(Fail::Denied) => match owner_of_uninspectable(p) {
                Owner::Gone => Verdict::Skip,
                Owner::User(o) if o != uid => Verdict::Skip,
                _ => Verdict::Unreadable,
            },
            Err(Fail::Unknown) => Verdict::Unreadable,
            Ok(bsd) if bsd.pbi_uid != uid => Verdict::Skip,
            // An ended process that nobody has collected yet runs nothing.
            Ok(bsd) if bsd.pbi_status == libc::SZOMB => Verdict::Skip,
            Ok(bsd) => match info(p as u32, p, &bsd) {
                Query::Is(i) => Verdict::Keep(i),
                Query::Gone => Verdict::Skip,
                // proc_pidpath refuses some processes of ours; the path the kernel recorded at exec
                // is enough to say that one is not Tor (never to say that it is).
                Query::Unknown if super::skippable(path(p).ok().or_else(|| procargs(p).ok().map(|(e, _)| e)).as_deref(), may_be_tor) => Verdict::Skip,
                Query::Unknown => Verdict::Unreadable,
            },
        }
    }

    /// Every process of `uid`; None if one of them stays unreadable. A process that is starting or
    /// ending can be unreadable for a moment, so each one is tried a few times.
    pub fn scan(uid: u32, may_be_tor: &dyn Fn(&std::path::Path) -> bool) -> Option<Vec<Info>> {
        // proc_listallpids takes its buffer size in bytes and returns a number of pids.
        let size = std::mem::size_of::<libc::pid_t>();
        let pids = super::collect_pids(&mut |buf: &mut [libc::pid_t]| unsafe {
            if buf.is_empty() {
                libc::proc_listallpids(std::ptr::null_mut(), 0)
            } else {
                libc::proc_listallpids(buf.as_mut_ptr() as *mut libc::c_void, (buf.len() * size) as libc::c_int)
            }
        })?;
        let mut out = Vec::new();
        for p in pids.into_iter().filter(|&p| p > 0) {
            let mut v = judge(p, uid, may_be_tor);
            for _ in 0..5 {
                if !matches!(v, Verdict::Unreadable) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(40));
                v = judge(p, uid, may_be_tor);
            }
            match v {
                Verdict::Skip => {}
                Verdict::Keep(i) => out.push(i),
                Verdict::Unreadable => return None,
            }
        }
        Some(out)
    }
}

#[cfg(target_os = "linux")]
mod sys {
    use super::*;
    use std::io::ErrorKind;
    use std::os::unix::fs::MetadataExt;

    fn proc_mounted() -> bool {
        std::fs::metadata("/proc/self").is_ok()
    }

    pub fn query(pid: u32) -> Query {
        if pid_t(pid).is_none() {
            return Query::Unknown;
        }
        let dir = format!("/proc/{pid}");
        let meta = match std::fs::metadata(&dir) {
            Ok(m) => m,
            // A missing entry means "gone" only where /proc is there at all.
            Err(e) if e.kind() == ErrorKind::NotFound && proc_mounted() => return Query::Gone,
            Err(_) => return Query::Unknown,
        };
        let read = |name: &str| std::fs::read(format!("{dir}/{name}"));
        let (Ok(stat), Ok(cmdline), Ok(exe)) = (std::fs::read_to_string(format!("{dir}/stat")), read("cmdline"), std::fs::read_link(format!("{dir}/exe"))) else {
            return Query::Unknown; // also while it is exiting, or not ours to read
        };
        let (Some(started), Some(argv)) = (parse_starttime(&stat), parse_cmdline(&cmdline)) else { return Query::Unknown };
        Query::Is(Info { pid, started: started.to_string(), uid: meta.uid(), exe, argv })
    }

    pub fn scan(uid: u32, _may_be_tor: &dyn Fn(&std::path::Path) -> bool) -> Option<Vec<Info>> {
        let mut out = Vec::new();
        for e in std::fs::read_dir("/proc").ok()?.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
            match std::fs::metadata(e.path()) {
                Ok(m) if m.uid() != uid => continue,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(_) => return None,
                Ok(_) => {}
            }
            // A process that is starting or ending can be unreadable for a moment.
            let mut q = query(pid);
            for _ in 0..5 {
                if q != Query::Unknown {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(40));
                q = query(pid);
            }
            match q {
                Query::Is(i) => out.push(i),
                Query::Gone => {}
                Query::Unknown => return None,
            }
        }
        Some(out)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod sys {
    use super::*;
    pub fn query(_: u32) -> Query {
        Query::Unknown
    }
    pub fn scan(_: u32, _: &dyn Fn(&std::path::Path) -> bool) -> Option<Vec<Info>> {
        None
    }
}

/// The process `pid`, as the kernel describes it.
pub fn query(pid: u32) -> Query {
    sys::query(pid)
}

/// Every process of `uid`, completely or not at all.
pub fn scan(uid: u32, may_be_tor: &dyn Fn(&std::path::Path) -> bool) -> Option<Vec<Info>> {
    sys::scan(uid, may_be_tor)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn procargs(argc: i32, path: &str, pad: usize, rest: &[&str]) -> Vec<u8> {
        let mut b = argc.to_ne_bytes().to_vec();
        b.extend(path.as_bytes());
        b.extend(std::iter::repeat(0).take(1 + pad));
        for r in rest {
            b.extend(r.as_bytes());
            b.push(0);
        }
        b
    }

    /// A listing call over `pids`, as `proc_listallpids` behaves: pids written, never past the buffer.
    fn fake(pids: Vec<libc::pid_t>) -> impl FnMut(&mut [libc::pid_t]) -> i32 {
        move |buf: &mut [libc::pid_t]| {
            if buf.is_empty() {
                return pids.len() as i32; // a count only
            }
            let n = pids.len().min(buf.len());
            buf[..n].copy_from_slice(&pids[..n]);
            n as i32
        }
    }

    /// The real listing on this machine: every process we own must be in it, among all the others.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_native_listing_contains_our_own_processes() {
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let size = std::mem::size_of::<libc::pid_t>();
        let pids = collect_pids(&mut |buf: &mut [libc::pid_t]| unsafe {
            if buf.is_empty() {
                libc::proc_listallpids(std::ptr::null_mut(), 0)
            } else {
                libc::proc_listallpids(buf.as_mut_ptr() as *mut libc::c_void, (buf.len() * size) as libc::c_int)
            }
        });
        let _ = child.kill();
        let _ = child.wait();
        let pids = pids.expect("the native listing did not complete");
        assert!(pids.contains(&(child.id() as libc::pid_t)), "a process we started is missing from {} pids", pids.len());
        assert!(pids.contains(&(std::process::id() as libc::pid_t)), "this process is missing");
    }

    #[test]
    fn an_unreadable_process_is_left_out_only_if_its_executable_is_known_and_not_tor() {
        use std::path::Path;
        let may = |p: &Path| p.file_name().is_some_and(|n| n == "tor");
        assert!(skippable(Some(Path::new("/usr/bin/node")), &may));
        assert!(!skippable(Some(Path::new("/usr/bin/tor")), &may), "a possible Tor must stop the scan");
        assert!(!skippable(None, &may), "an unknown executable must stop the scan");
    }

    #[test]
    fn a_listing_keeps_every_pid_with_the_one_we_look_for_last() {
        let all: Vec<libc::pid_t> = (1..=823).collect();
        let got = collect_pids(&mut fake(all.clone())).unwrap();
        assert_eq!(got, all, "pids were dropped");
    }

    #[test]
    fn a_buffer_filled_completely_is_retried_larger() {
        // The first size query says 100, then 300 processes exist: the first fill is saturated.
        let mut calls = 0;
        let all: Vec<libc::pid_t> = (1..=300).collect();
        let mut f = |buf: &mut [libc::pid_t]| {
            calls += 1;
            if buf.is_empty() {
                return 100;
            }
            let n = all.len().min(buf.len());
            buf[..n].copy_from_slice(&all[..n]);
            n as i32
        };
        assert_eq!(collect_pids(&mut f).unwrap(), all);
        assert!(calls >= 3, "no retry ({calls} calls)");
    }

    #[test]
    fn a_listing_that_never_fits_is_not_taken_for_complete() {
        // Always as many pids as the buffer holds: completeness can never be shown.
        let mut f = |buf: &mut [libc::pid_t]| if buf.is_empty() { 10 } else { buf.len() as i32 };
        assert_eq!(collect_pids(&mut f), None);
    }

    #[test]
    fn errors_and_empty_listings_are_not_a_scan() {
        assert_eq!(collect_pids(&mut |_: &mut [libc::pid_t]| -1), None);
        assert_eq!(collect_pids(&mut |_: &mut [libc::pid_t]| 0), None);
        // Fails on the fill after a good size query.
        let mut f = |buf: &mut [libc::pid_t]| if buf.is_empty() { 50 } else { -1 };
        assert_eq!(collect_pids(&mut f), None);
        // A fill that finds no process at all: a machine always has some, so this is not a scan.
        let mut f = |buf: &mut [libc::pid_t]| if buf.is_empty() { 50 } else { 0 };
        assert_eq!(collect_pids(&mut f), None);
        // A failing size query is not an answer, even if a fill would work.
        let mut f = |buf: &mut [libc::pid_t]| {
            if buf.is_empty() {
                return -1;
            }
            buf[0] = 1;
            1
        };
        assert_eq!(collect_pids(&mut f), None);
    }

    #[test]
    fn a_call_that_claims_more_than_it_was_given_is_refused_not_retried() {
        // Broken once, honest afterwards: a retry would hide that the first answer cannot be trusted.
        let mut fills = 0;
        let mut f = |buf: &mut [libc::pid_t]| {
            if buf.is_empty() {
                return 5;
            }
            fills += 1;
            if fills == 1 { buf.len() as i32 + 7 } else { 3 }
        };
        assert_eq!(collect_pids(&mut f), None);
    }

    #[test]
    fn procargs2_gives_the_path_and_exactly_argc_arguments() {
        let b = procargs(3, "/usr/bin/tor", 3, &["tor", "-f", "/a b/torrc", "HOME=/x", "PATH=/bin"]);
        let (path, argv) = parse_procargs2(&b).unwrap();
        assert_eq!(path, b"/usr/bin/tor");
        assert_eq!(argv, vec![b"tor".to_vec(), b"-f".to_vec(), b"/a b/torrc".to_vec()], "environment strings are not arguments");
    }

    #[test]
    fn procargs2_refuses_what_it_cannot_read_exactly() {
        assert_eq!(parse_procargs2(&[]), None);
        assert_eq!(parse_procargs2(&[1, 0]), None);
        assert_eq!(parse_procargs2(&procargs(-1, "/x", 0, &["x"])), None, "negative argc");
        assert_eq!(parse_procargs2(&procargs(3, "/x", 0, &["x", "-f"])), None, "fewer arguments than argc");
        assert_eq!(parse_procargs2(&procargs(1, "/x", 0, &[])), None, "no argument at all");
        let mut unterminated = procargs(1, "/x", 0, &["x"]);
        unterminated.pop();
        assert_eq!(parse_procargs2(&unterminated), None);
    }

    #[test]
    fn cmdline_splits_on_nul_and_keeps_spaces() {
        assert_eq!(parse_cmdline(b"tor\0-f\0/a b/torrc\0"), Some(vec![b"tor".to_vec(), b"-f".to_vec(), b"/a b/torrc".to_vec()]));
        assert_eq!(parse_cmdline(b"x\0\0y\0"), Some(vec![b"x".to_vec(), b"".to_vec(), b"y".to_vec()]), "an empty argument stays one");
        assert_eq!(parse_cmdline(b""), None);
        assert_eq!(parse_cmdline(b"no-terminator"), None);
    }

    #[test]
    fn starttime_is_field_22_even_when_the_name_has_parentheses_and_spaces() {
        let fields: Vec<String> = (3..=52).map(|n| if n == 22 { "987654".into() } else if n == 3 { "S".into() } else { n.to_string() }).collect();
        let stat = format!("4242 (a) b (c d) {}", fields.join(" "));
        assert_eq!(parse_starttime(&stat), Some(987_654));
        assert_eq!(parse_starttime("1 (x) S 1 2"), None);
        assert_eq!(parse_starttime("no parenthesis"), None);
    }

    #[test]
    fn pids_that_address_groups_or_everything_are_not_pids() {
        for bad in [0, u32::MAX, i32::MAX as u32 + 1] {
            assert_eq!(pid_t(bad), None);
            assert_eq!(query(bad), Query::Unknown, "{bad}");
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn this_process_is_described_exactly() {
        let Query::Is(me) = query(std::process::id()) else { panic!("own process not described") };
        assert_eq!(me.uid, unsafe { libc::geteuid() });
        assert_eq!(me.exe.canonicalize().unwrap(), std::env::current_exe().unwrap().canonicalize().unwrap());
        let args: Vec<Vec<u8>> = {
            use std::os::unix::ffi::OsStrExt;
            std::env::args_os().map(|a| a.as_bytes().to_vec()).collect()
        };
        assert_eq!(me.argv, args, "arguments as separate elements");
        assert_eq!(query(std::process::id()), Query::Is(me.clone()), "stable between two looks");
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn an_ended_and_reaped_process_is_gone() {
        let mut c = std::process::Command::new("true").spawn().unwrap();
        let pid = c.id();
        c.wait().unwrap();
        assert_eq!(query(pid), Query::Gone);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_process_that_cannot_be_read_is_not_gone() {
        // pid 1 belongs to the system: it exists, and whatever the platform lets us read of it,
        // the answer is never "gone".
        assert_ne!(query(1), Query::Gone);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn the_scan_of_our_processes_has_this_one_and_only_ours() {
        let uid = unsafe { libc::geteuid() };
        let all = scan(uid, &|exe| exe.file_name().is_some_and(|n| n == "tor")).expect("the scan of every process of ours completes");
        assert!(all.iter().any(|p| p.pid == std::process::id()));
        assert!(all.iter().all(|p| p.uid == uid));
    }
}
