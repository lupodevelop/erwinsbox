//! Onion directories: a fresh private one for every run, and the cleanup of those left behind by
//! a server that was killed.
//!
//! A run never reuses a directory: the name carries the server's pid and a random nonce, the
//! directory is created exclusively with mode 0700, and a path that already exists is an error.
//! So a reused pid cannot bring back an earlier onion identity.
//!
//! SIGKILL cannot run cleanup, so the next `--onion` start sweeps. If no server is ever started
//! again, nothing sweeps and the keys stay in the temporary directory. The sweep removes only what
//! it can prove is ours and dead, and keeps everything it cannot decide:
//! - a candidate is a real directory (opened without following links) owned by this user with mode
//!   0700, named exactly `PREFIX<pid>-<16 hex>`, whose server pid is confirmed dead (a probe that
//!   fails is not a dead process);
//! - a Tor still running from that directory is found by the recorded identity (pid, start time,
//!   user, executable) or, when the record is missing or damaged, by a scan of this user's
//!   processes. A process is our Tor only if its executable is named `tor` (or is the configured
//!   one) and its arguments, read from the kernel as separate elements, are exactly
//!   `[argv0, "-f", "<dir>/torrc"]`. If the scan fails, or a process cannot be read, the directory
//!   stays;
//! - the identity is checked again before every signal;
//! - deletion works from the directory's file descriptor and stops if the path no longer names the
//!   directory that was checked.
//!
//! Limits: a pid and its start time are not a kernel handle, so a replaced process between the last
//! check and the signal is narrowed, not excluded. Directories made before the nonce existed are
//! not recognised and are left alone. The temporary directory itself is trusted.
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const PREFIX: &str = "erwinsbox-onion-";
/// File in the onion directory describing the Tor process the server started.
pub const TOR_PID: &str = "tor.pid";
const NONCE_HEX: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Life {
    Alive,
    Dead,
    Unknown,
}

/// A process as the kernel describes it: executable, separate arguments, user, start time.
pub use crate::procinfo::Info as Proc;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Seen {
    Gone,
    Is(Proc),
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sig {
    Term,
    Kill,
}

/// What the sweep needs from the machine; tests replace it.
pub trait Host {
    fn uid(&self) -> u32;
    fn life(&self, pid: u32) -> Life;
    fn look(&self, pid: u32) -> Seen;
    /// Every process, or None if the list could not be read completely.
    fn all(&self) -> Option<Vec<Proc>>;
    fn signal(&self, pid: u32, sig: Sig);
    /// The Tor program the server was told to use (ERWINSBOX_TOR), if any.
    fn tor_program(&self) -> Option<String>;
    fn pause(&self) {
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub struct System {
    pub tor: Option<String>,
    /// Where process information comes from; tests put a failing one here.
    pub query: fn(u32) -> crate::procinfo::Query,
    pub scan: fn(u32, &dyn Fn(&std::path::Path) -> bool) -> Option<Vec<Proc>>,
}

impl System {
    pub fn from_env() -> Self {
        Self::with_tor(std::env::var("ERWINSBOX_TOR").ok())
    }

    pub fn with_tor(tor: Option<String>) -> Self {
        System { tor, query: crate::procinfo::query, scan: crate::procinfo::scan }
    }
}

impl Host for System {
    fn uid(&self) -> u32 {
        unsafe { libc::geteuid() }
    }

    /// kill(pid, 0): success or EPERM mean the process exists, ESRCH that it does not. Anything
    /// else is not an answer. A zombie still exists.
    fn life(&self, pid: u32) -> Life {
        let Some(p) = crate::procinfo::pid_t(pid) else { return Life::Unknown };
        if unsafe { libc::kill(p, 0) } == 0 {
            return Life::Alive;
        }
        match io::Error::last_os_error().raw_os_error() {
            Some(libc::ESRCH) => Life::Dead,
            Some(libc::EPERM) => Life::Alive,
            _ => Life::Unknown,
        }
    }

    fn look(&self, pid: u32) -> Seen {
        match (self.query)(pid) {
            crate::procinfo::Query::Gone => Seen::Gone,
            crate::procinfo::Query::Is(p) => Seen::Is(p),
            crate::procinfo::Query::Unknown => Seen::Unknown,
        }
    }

    fn all(&self) -> Option<Vec<Proc>> {
        (self.scan)(self.uid(), &|exe| exe_may_be_tor(exe, self.tor.as_deref()))
    }

    fn signal(&self, pid: u32, sig: Sig) {
        if let Some(p) = crate::procinfo::pid_t(pid) {
            unsafe { libc::kill(p, if sig == Sig::Term { libc::SIGTERM } else { libc::SIGKILL }) };
        }
    }

    fn tor_program(&self) -> Option<String> {
        self.tor.clone()
    }
}

/// True if `p` is the Tor of the directory whose configuration file is `torrc`: its executable is
/// named `tor` or is the configured program (compared as resolved paths), and its arguments are
/// exactly `[argv0, "-f", torrc]`, each a whole element.
fn is_our_tor(p: &Proc, torrc: &str, configured: Option<&str>) -> bool {
    args_name_torrc(p, torrc) && exe_is_tor(&p.exe, configured) == Some(true)
}

/// The arguments are exactly `[argv0, "-f", torrc]`, each a whole element.
fn args_name_torrc(p: &Proc, torrc: &str) -> bool {
    p.argv.len() == 3 && p.argv[1] == b"-f" && p.argv[2] == torrc.as_bytes()
}

/// An executable that could be the server's Tor: it is one, or it cannot be told. Only a sure
/// "no" lets a scan leave a process out.
fn exe_may_be_tor(exe: &std::path::Path, configured: Option<&str>) -> bool {
    exe_is_tor(exe, configured) != Some(false)
}

/// Whether `exe` is the server's Tor: named `tor`, or the configured program, compared as resolved
/// paths and resolved the way the server starts it. None if that cannot be decided: a configured
/// program that is not found, or an executable that cannot be resolved.
fn exe_is_tor(exe: &std::path::Path, configured: Option<&str>) -> Option<bool> {
    exe_is_tor_in(exe, configured, std::env::var_os("PATH").as_deref(), &std::env::current_dir().ok()?)
}

fn exe_is_tor_in(exe: &std::path::Path, configured: Option<&str>, path: Option<&std::ffi::OsStr>, base: &std::path::Path) -> Option<bool> {
    if exe.file_name().is_some_and(|n| n == "tor") {
        return Some(true);
    }
    let Some(configured) = configured else { return Some(false) };
    let wanted = resolve_program(configured, path, base)?;
    match std::fs::canonicalize(exe) {
        Ok(found) => Some(wanted == found),
        // Not there, or not reachable: undecided. A program deleted or replaced after it started
        // keeps running, so a missing file does not say that nothing runs from it.
        Err(_) => None,
    }
}

/// The file `Command::new(name)` would run: a name with a `/` is a path (relative to the working
/// directory `base`), any other name is looked up in `path`, first match first. None if it is not
/// found.
pub fn resolve_program(name: &str, path: Option<&std::ffi::OsStr>, base: &std::path::Path) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let runnable = |p: &std::path::Path| std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
    if name.contains('/') {
        let p = base.join(name);
        return runnable(&p).then(|| std::fs::canonicalize(&p).ok()).flatten();
    }
    std::env::split_paths(path?).map(|d| if d.as_os_str().is_empty() { base.join(name) } else { d.join(name) }).find(|p| runnable(p)).and_then(|p| std::fs::canonicalize(p).ok())
}

#[derive(Debug, PartialEq, Eq)]
pub enum Record {
    /// Written before Tor is started: a crash right after may leave a Tor nobody recorded.
    Starting,
    Tor(Proc),
}

pub fn format_record(r: &Record) -> String {
    match r {
        Record::Starting => "starting\n".into(),
        Record::Tor(p) => format!("tor\t{}\t{}\t{}\t{}\n", p.pid, p.started, p.uid, p.exe.display()),
    }
}

pub fn parse_record(s: &str) -> Option<Record> {
    let s = s.strip_suffix('\n').unwrap_or(s);
    if s == "starting" {
        return Some(Record::Starting);
    }
    let mut f = s.splitn(5, '\t');
    if f.next()? != "tor" {
        return None;
    }
    let (pid, started, uid, exe) = (f.next()?.parse().ok()?, f.next()?.to_string(), f.next()?.parse().ok()?, f.next()?);
    // The arguments are not recorded: they are checked against the live process each time.
    (!exe.is_empty() && !exe.contains('\n')).then(|| Record::Tor(Proc { pid, started, uid, exe: exe.into(), argv: vec![] }))
}

/// Replace the record in `dir` atomically.
pub fn write_record(dir: &Path, r: &Record) -> io::Result<()> {
    use std::io::Write;
    if matches!(r, Record::Tor(p) if p.exe.as_os_str().as_bytes().iter().any(|&b| b == b'\n' || b == b'\t')) {
        return Err(io::Error::other("the executable path cannot be written to a record"));
    }
    let tmp = dir.join(format!("{TOR_PID}.new"));
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(format_record(r).as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, dir.join(TOR_PID))
}

/// Record the Tor just started, if it is recognisably ours. Otherwise the `Starting` record stays
/// and a later sweep falls back to scanning for the command.
pub fn record_tor(host: &dyn Host, dir: &Path, pid: u32) -> io::Result<()> {
    let torrc = dir.join("torrc").display().to_string();
    if let Seen::Is(p) = host.look(pid) {
        if p.uid == host.uid() && is_our_tor(&p, &torrc, host.tor_program().as_deref()) {
            return write_record(dir, &Record::Tor(p));
        }
    }
    Ok(())
}

struct Fd(RawFd);
impl Drop for Fd {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

fn cstr(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

fn check(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

fn openat_dir(parent: RawFd, name: &CStr) -> io::Result<Fd> {
    check(unsafe { libc::openat(parent, name.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW) }).map(Fd)
}

fn fstat(fd: RawFd) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    check(unsafe { libc::fstat(fd, &mut st) }).map(|_| st)
}

fn stat_at(parent: RawFd, name: &CStr) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    check(unsafe { libc::fstatat(parent, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }).map(|_| st)
}

fn same_object(a: &libc::stat, b: &libc::stat) -> bool {
    (a.st_dev as u64, a.st_ino as u64) == (b.st_dev as u64, b.st_ino as u64)
}

fn is_dir(st: &libc::stat) -> bool {
    st.st_mode as u32 & libc::S_IFMT as u32 == libc::S_IFDIR as u32
}

fn private_and_ours(st: &libc::stat, uid: u32) -> bool {
    st.st_uid == uid && st.st_mode as u32 & 0o777 == 0o700
}

/// Remove everything below the directory `fd`, without following links and without using paths.
fn empty_dir(fd: RawFd) -> io::Result<()> {
    let dup = check(unsafe { libc::dup(fd) })?;
    let d = unsafe { libc::fdopendir(dup) };
    if d.is_null() {
        let e = io::Error::last_os_error();
        unsafe { libc::close(dup) };
        return Err(e);
    }
    let mut names = Vec::new();
    loop {
        let e = unsafe { libc::readdir(d) };
        if e.is_null() {
            break;
        }
        let n = unsafe { CStr::from_ptr((*e).d_name.as_ptr()) }.to_owned();
        if n.to_bytes() != b"." && n.to_bytes() != b".." {
            names.push(n);
        }
    }
    unsafe { libc::closedir(d) };
    for n in names {
        if is_dir(&stat_at(fd, &n)?) {
            empty_dir(openat_dir(fd, &n)?.0)?;
            check(unsafe { libc::unlinkat(fd, n.as_ptr(), libc::AT_REMOVEDIR) })?;
        } else {
            check(unsafe { libc::unlinkat(fd, n.as_ptr(), 0) })?;
        }
    }
    Ok(())
}

/// Delete the directory `name` of `parent` if, before and after emptying it, the path still names
/// the object `id` that was checked.
fn remove_verified(parent: RawFd, name: &CStr, dir: &Fd, id: &libc::stat) -> io::Result<()> {
    let still = || stat_at(parent, name).is_ok_and(|s| same_object(&s, id));
    let replaced = || io::Error::other("the directory was replaced after it was checked");
    if !still() {
        return Err(replaced());
    }
    empty_dir(dir.0)?;
    #[cfg(test)]
    tests::after_emptying();
    if !still() {
        return Err(replaced());
    }
    check(unsafe { libc::unlinkat(parent, name.as_ptr(), libc::AT_REMOVEDIR) }).map(|_| ())
}

fn read_record(dir: RawFd) -> Option<Record> {
    let name = CString::new(TOR_PID).ok()?;
    let fd = unsafe { libc::openat(dir, name.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW) };
    if fd < 0 {
        return None;
    }
    let mut s = String::new();
    unsafe { File::from_raw_fd(fd) }.take(4096).read_to_string(&mut s).ok()?;
    parse_record(&s)
}

/// `PREFIX<pid>-<16 lowercase hex>` -> the pid.
fn server_pid(name: &str) -> Option<u32> {
    let (pid, nonce) = name.strip_prefix(PREFIX)?.split_once('-')?;
    let hex = nonce.len() == NONCE_HEX && nonce.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (hex && !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit())).then(|| pid.parse().ok()).flatten()
}

/// The Tor processes that run from this directory; None if that cannot be decided.
fn tors_of(dir: &Fd, torrc: &str, host: &dyn Host) -> Option<Vec<Proc>> {
    let configured = host.tor_program();
    match read_record(dir.0) {
        Some(Record::Tor(rec)) => match host.look(rec.pid) {
            Seen::Unknown => None,
            Seen::Gone => Some(vec![]),
            Seen::Is(p) => {
                // Another pid owner: the start time differs, so the recorded process is gone.
                if (&p.started, p.uid) != (&rec.started, rec.uid) {
                    return Some(vec![]);
                }
                // The recorded process, if its executable and arguments are what was recorded and what
                // this directory's Tor is started with. The configuration of the moment plays no part:
                // the record is what identifies it. Anything else about the same pid and start time (a
                // moved or replaced executable, other arguments) is not told from "the process is ours"
                // or "it is not": nothing is decided.
                if p.uid == host.uid() && p.exe == rec.exe && args_name_torrc(&p, torrc) {
                    Some(vec![p])
                } else {
                    None
                }
            }
        },
        // No usable record: only a complete scan can show that no Tor runs from here. A process
        // started with this directory's configuration whose program cannot be told from ours (it
        // was deleted or moved while running, or the configured program does not resolve) leaves
        // the question open: the directory stays.
        _ => {
            let mut found = Vec::new();
            for p in host.all()? {
                if p.uid != host.uid() || !args_name_torrc(&p, torrc) {
                    continue;
                }
                match exe_is_tor(&p.exe, configured.as_deref()) {
                    Some(true) => found.push(p),
                    Some(false) => {}
                    None => return None,
                }
            }
            Some(found)
        }
    }
}

/// Stop `p`: TERM, wait, then KILL. The process is looked at again before each signal and the
/// signal is not sent unless it is still the same one. -> true if it is gone.
fn stop(host: &dyn Host, p: &Proc) -> bool {
    for (sig, ticks) in [(Sig::Term, 50), (Sig::Kill, 10)] {
        match host.look(p.pid) {
            Seen::Gone => return true,
            Seen::Unknown => return false,
            Seen::Is(q) if &q != p => return true, // the pid now belongs to another process
            Seen::Is(_) => {}
        }
        host.signal(p.pid, sig);
        for _ in 0..ticks {
            match host.life(p.pid) {
                Life::Dead => return true,
                Life::Unknown => return false,
                Life::Alive => host.pause(),
            }
        }
    }
    false
}

/// Remove the directories of servers that are gone. -> the directories removed.
pub fn sweep_onion_dirs(tmp: &Path, host: &dyn Host) -> Vec<PathBuf> {
    let mut removed = Vec::new();
    let Ok(entries) = std::fs::read_dir(tmp) else { return removed };
    let Ok(parent) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY).open(tmp) else { return removed };
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(pid) = name.to_str().and_then(server_pid) else { continue };
        let Ok(cname) = cstr(&name) else { continue };
        let Ok(dir) = openat_dir(parent.as_raw_fd(), &cname) else { continue };
        let Ok(id) = fstat(dir.0) else { continue };
        if !private_and_ours(&id, host.uid()) || host.life(pid) != Life::Dead {
            continue;
        }
        let path = tmp.join(&name);
        let Some(tors) = tors_of(&dir, &path.join("torrc").display().to_string(), host) else { continue };
        if tors.iter().all(|p| stop(host, p)) && remove_verified(parent.as_raw_fd(), &cname, &dir, &id).is_ok() {
            removed.push(path);
        }
    }
    removed
}

/// The sweep on the temporary directory, with the real system.
pub fn sweep_stale() -> Vec<PathBuf> {
    sweep_onion_dirs(&std::env::temp_dir(), &System::from_env())
}

/// Create the private directory `path` (and its `hs`), which must not exist: a path that is there,
/// a link included, is an error and is not touched.
pub fn fresh_dir_at(path: &Path) -> io::Result<()> {
    std::fs::DirBuilder::new().mode(0o700).create(path)?;
    let c = cstr(path.as_os_str())?;
    let fd = Fd(check(unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW) })?);
    // The umask can only remove bits, but a mode other than 0700 is not what was asked for.
    if !private_and_ours(&fstat(fd.0)?, unsafe { libc::geteuid() }) {
        return Err(io::Error::other("the new onion directory is not private"));
    }
    std::fs::DirBuilder::new().mode(0o700).create(path.join("hs"))
}

/// A new private directory for this run in `tmp`.
pub fn fresh_dir(tmp: &Path) -> io::Result<PathBuf> {
    let mut nonce = [0u8; NONCE_HEX / 2];
    File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let path = tmp.join(format!("{PREFIX}{}-{hex}", std::process::id()));
    fresh_dir_at(&path).map(|_| path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};

    thread_local! {
        static AFTER_EMPTYING: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    }

    /// Called by the sweep between emptying a directory and removing it.
    pub(super) fn after_emptying() {
        if let Some(f) = AFTER_EMPTYING.with(|h| h.borrow_mut().take()) {
            f();
        }
    }

    const NONCE: &str = "0123456789abcdef";
    const STARTED: &str = "1700000000.000000";

    struct Fixture {
        root: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            static N: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!("erwinsbox-sweep-test-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).unwrap();
            Fixture { root }
        }
        fn path(&self, pid: u32) -> PathBuf {
            self.root.join(format!("{PREFIX}{pid}-{NONCE}"))
        }
        /// A directory as `start_onion` leaves it.
        fn onion(&self, pid: u32) -> PathBuf {
            let d = self.path(pid);
            std::fs::create_dir_all(d.join("hs")).unwrap();
            std::fs::write(d.join("torrc"), "x").unwrap();
            std::fs::write(d.join("hs/hostname"), "abc.onion").unwrap();
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
            d
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// A host with chosen answers. Unlisted pids are dead and gone.
    struct Fake {
        uid: u32,
        lives: RefCell<HashMap<u32, Life>>,
        seen: RefCell<HashMap<u32, Seen>>,
        all: RefCell<Option<Vec<Proc>>>,
        signals: RefCell<Vec<(u32, Sig)>>,
        dies_on: Option<Sig>,
        hook: RefCell<Option<Box<dyn FnOnce()>>>,
        on_term: RefCell<Option<(u32, Seen)>>,
        probes: std::cell::Cell<u32>,
        tor: RefCell<Option<String>>,
    }

    impl Fake {
        fn new() -> Self {
            Fake {
                uid: unsafe { libc::geteuid() },
                lives: Default::default(),
                seen: Default::default(),
                all: RefCell::new(Some(vec![])),
                signals: Default::default(),
                dies_on: Some(Sig::Term),
                hook: Default::default(),
                on_term: Default::default(),
                probes: Default::default(),
                tor: Default::default(),
            }
        }
        fn run(&self, pid: u32, p: Proc) {
            self.lives.borrow_mut().insert(pid, Life::Alive);
            self.seen.borrow_mut().insert(pid, Seen::Is(p));
        }
        fn signals(&self) -> Vec<(u32, Sig)> {
            self.signals.borrow().clone()
        }
    }

    impl Host for Fake {
        fn uid(&self) -> u32 {
            self.uid
        }
        fn life(&self, pid: u32) -> Life {
            self.probes.set(self.probes.get() + 1);
            if let Some(h) = self.hook.borrow_mut().take() {
                h();
            }
            self.lives.borrow().get(&pid).copied().unwrap_or(Life::Dead)
        }
        fn look(&self, pid: u32) -> Seen {
            self.seen.borrow().get(&pid).cloned().unwrap_or(Seen::Gone)
        }
        fn all(&self) -> Option<Vec<Proc>> {
            self.all.borrow().clone()
        }
        fn signal(&self, pid: u32, sig: Sig) {
            self.signals.borrow_mut().push((pid, sig));
            if self.dies_on == Some(sig) {
                self.lives.borrow_mut().insert(pid, Life::Dead);
                self.seen.borrow_mut().insert(pid, Seen::Gone);
            }
            if sig == Sig::Term {
                if let Some((p, s)) = self.on_term.borrow().clone() {
                    if p == pid {
                        self.seen.borrow_mut().insert(pid, s);
                    }
                }
            }
        }
        fn tor_program(&self) -> Option<String> {
            self.tor.borrow().clone()
        }
        fn pause(&self) {}
    }

    fn args(a: &[&str]) -> Vec<Vec<u8>> {
        a.iter().map(|s| s.as_bytes().to_vec()).collect()
    }

    fn proc_with(pid: u32, exe: &str, a: &[&str]) -> Proc {
        Proc { pid, started: STARTED.into(), uid: unsafe { libc::geteuid() }, exe: exe.into(), argv: args(a) }
    }

    fn tor_proc(pid: u32, dir: &Path) -> Proc {
        proc_with(pid, "/usr/bin/tor", &["tor", "-f", &dir.join("torrc").display().to_string()])
    }

    /// A directory whose server (pid `server`) is dead and whose Tor (pid `tor`) runs, recorded.
    fn orphan(f: &Fixture, fake: &Fake, server: u32, tor: u32) -> (PathBuf, Proc) {
        let d = f.onion(server);
        let p = tor_proc(tor, &d);
        write_record(&d, &Record::Tor(p.clone())).unwrap();
        fake.run(tor, p.clone());
        (d, p)
    }

    fn sweep(f: &Fixture, fake: &Fake) -> Vec<PathBuf> {
        sweep_onion_dirs(&f.root, fake)
    }

    // --- which directories are ours

    #[test]
    fn a_directory_of_a_dead_server_without_any_tor_is_removed() {
        let f = Fixture::new();
        let fake = Fake::new();
        let d = f.onion(4_000_001);
        assert_eq!(sweep(&f, &fake), vec![d.clone()]);
        assert!(!d.exists());
    }

    #[test]
    fn a_server_that_is_alive_or_not_confirmed_dead_keeps_its_directory() {
        for life in [Life::Alive, Life::Unknown] {
            let f = Fixture::new();
            let fake = Fake::new();
            let d = f.onion(4_000_002);
            fake.lives.borrow_mut().insert(4_000_002, life);
            assert!(sweep(&f, &fake).is_empty(), "{life:?}");
            assert!(d.join("hs/hostname").exists(), "{life:?}");
        }
    }

    #[test]
    fn names_that_are_not_ours_are_kept() {
        let f = Fixture::new();
        let names = [
            "erwinsbox-onion-4000003".to_string(),
            "erwinsbox-onion-4000003-".to_string(),
            "erwinsbox-onion-4000003-0123456789ABCDEF".to_string(),
            "erwinsbox-onion-4000003-0123456789abcde".to_string(),
            "erwinsbox-onion-4000003-0123456789abcdef0".to_string(),
            "erwinsbox-onion-4000003-0123456789abcdeg".to_string(),
            "erwinsbox-onion-+4000003-0123456789abcdef".to_string(),
            "erwinsbox-onion--5-0123456789abcdef".to_string(),
            "erwinsbox-onion-x-0123456789abcdef".to_string(),
            "erwinsbox-onion--0123456789abcdef".to_string(),
            "erwinsbox-app-4000003-0123456789abcdef".to_string(),
            "erwinsbox-onion-99999999999999999999-0123456789abcdef".to_string(),
        ];
        for n in &names {
            let d = f.root.join(n);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert!(sweep(&f, &Fake::new()).is_empty());
        assert!(names.iter().all(|n| f.root.join(n).exists()));
    }

    #[test]
    fn a_symlink_with_our_name_is_neither_followed_nor_removed() {
        let f = Fixture::new();
        let target = f.root.join("precious");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("data"), "keep").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = f.path(4_000_004);
        symlink(&target, &link).unwrap();
        // Where the platform lets a link carry a mode, give it 0700 too, so that only the type of
        // the entry can exclude it.
        #[cfg(target_os = "macos")]
        {
            let c = CString::new(link.as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::lchmod(c.as_ptr(), 0o700) }, 0);
        }
        #[cfg(not(target_os = "macos"))]
        eprintln!("note: this platform has no lchmod, the link keeps its default mode");
        let fake = Fake::new();
        assert!(sweep(&f, &fake).is_empty());
        assert_eq!(fake.probes.get(), 0, "a link was treated as a candidate");
        assert!(target.join("data").exists() && link.symlink_metadata().is_ok());
    }

    #[test]
    fn a_file_with_our_name_is_kept() {
        let f = Fixture::new();
        let p = f.path(4_000_005);
        std::fs::write(&p, "x").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(sweep(&f, &Fake::new()).is_empty() && p.exists());
    }

    #[test]
    fn a_directory_with_the_wrong_mode_or_owner_is_kept() {
        let f = Fixture::new();
        let loose = f.onion(4_000_006);
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(sweep(&f, &Fake::new()).is_empty() && loose.exists());
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut other = Fake::new();
        other.uid += 1;
        assert!(sweep(&f, &other).is_empty() && loose.exists(), "someone else's directory was removed");
    }

    // --- finding the Tor of a directory

    #[test]
    fn an_orphaned_tor_is_stopped_before_its_directory_goes() {
        let f = Fixture::new();
        let fake = Fake::new();
        let (d, _) = orphan(&f, &fake, 4_000_007, 4_000_100);
        assert_eq!(sweep(&f, &fake), vec![d.clone()]);
        assert_eq!(fake.signals(), vec![(4_000_100, Sig::Term)]);
        assert!(!d.exists());
    }

    #[test]
    fn a_tor_that_will_not_stop_is_killed_and_if_it_still_stays_the_directory_stays() {
        let f = Fixture::new();
        let mut fake = Fake::new();
        fake.dies_on = None;
        let (d, _) = orphan(&f, &fake, 4_000_008, 4_000_101);
        assert!(sweep(&f, &fake).is_empty() && d.exists());
        assert_eq!(fake.signals(), vec![(4_000_101, Sig::Term), (4_000_101, Sig::Kill)]);
    }

    #[test]
    fn a_tor_that_dies_only_to_kill_is_removed_after_it() {
        let f = Fixture::new();
        let mut fake = Fake::new();
        fake.dies_on = Some(Sig::Kill);
        let (d, _) = orphan(&f, &fake, 4_000_009, 4_000_102);
        assert_eq!(sweep(&f, &fake), vec![d]);
        assert_eq!(fake.signals().len(), 2);
    }

    #[test]
    fn the_pid_is_looked_at_again_before_the_kill() {
        let f = Fixture::new();
        let mut fake = Fake::new();
        fake.dies_on = None;
        let (d, p) = orphan(&f, &fake, 4_000_010, 4_000_103);
        // After the TERM the pid belongs to a different process: no KILL may follow.
        *fake.on_term.borrow_mut() = Some((4_000_103, Seen::Is(Proc { started: "1800000000.000000".into(), ..p })));
        assert_eq!(sweep(&f, &fake), vec![d]);
        assert_eq!(fake.signals(), vec![(4_000_103, Sig::Term)]);
    }

    #[test]
    fn a_record_whose_pid_is_now_another_program_stops_nobody() {
        let f = Fixture::new();
        let fake = Fake::new();
        let d = f.onion(4_000_011);
        let rec = tor_proc(4_000_104, &d);
        write_record(&d, &Record::Tor(rec.clone())).unwrap();
        fake.run(4_000_104, Proc { started: "1800000000.000000".into(), ..rec });
        assert_eq!(sweep(&f, &fake), vec![d]);
        assert!(fake.signals().is_empty());
    }

    #[test]
    fn a_record_whose_executable_differs_stops_nobody() {
        let f = Fixture::new();
        let fake = Fake::new();
        let d = f.onion(4_000_018);
        let rec = tor_proc(4_000_106, &d);
        write_record(&d, &Record::Tor(rec.clone())).unwrap();
        // Same pid, start time and user, another executable path (a moved or replaced file, or another
        // program): not provably the recorded one, and not provably another process. Nothing is decided.
        fake.run(4_000_106, Proc { exe: "/opt/other/tor".into(), ..rec });
        assert!(sweep(&f, &fake).is_empty() && d.exists(), "the directory was removed on an undecided identity");
        assert!(fake.signals().is_empty());
    }

    #[test]
    fn a_record_that_matches_the_process_is_enough_whatever_the_configuration_is_now() {
        // The server was started with one program and is swept with another configuration (or none):
        // the recorded process is the one that runs from this directory, and it is stopped.
        for (exe, now) in [("/usr/bin/tor", Some("/somewhere/else/my-tor")), ("/opt/my-tor-program", None), ("/opt/my-tor-program", Some("other-name"))] {
            let f = Fixture::new();
            let fake = Fake::new();
            *fake.tor.borrow_mut() = now.map(String::from);
            let d = f.onion(4_000_700);
            let rec = Proc { exe: exe.into(), ..tor_proc(4_000_701, &d) };
            write_record(&d, &Record::Tor(rec.clone())).unwrap();
            fake.run(4_000_701, rec);
            assert_eq!(sweep(&f, &fake), vec![d.clone()], "{exe} / {now:?}: the Tor was not recognised through its record");
            assert_eq!(fake.signals(), vec![(4_000_701, Sig::Term)], "{exe} / {now:?}");
        }
    }

    #[test]
    fn a_recorded_process_of_another_user_is_not_ours_to_stop() {
        let f = Fixture::new();
        let fake = Fake::new();
        let d = f.onion(4_000_704);
        // The directory is ours; the recorded process (and the live one) belong to another user.
        let rec = Proc { uid: fake.uid + 1, ..tor_proc(4_000_705, &d) };
        write_record(&d, &Record::Tor(rec.clone())).unwrap();
        fake.run(4_000_705, rec);
        assert!(sweep(&f, &fake).is_empty() && d.exists());
        assert!(fake.signals().is_empty(), "a process of another user was signalled");
    }

    #[test]
    fn a_recorded_process_whose_arguments_are_not_ours_is_undecided() {
        let f = Fixture::new();
        let fake = Fake::new();
        let d = f.onion(4_000_702);
        let rec = tor_proc(4_000_703, &d);
        write_record(&d, &Record::Tor(rec.clone())).unwrap();
        fake.run(4_000_703, Proc { argv: args(&["tor", "-f", "/another/torrc"]), ..rec });
        assert!(sweep(&f, &fake).is_empty() && d.exists());
        assert!(fake.signals().is_empty());
    }

    #[test]
    fn a_tor_that_cannot_be_looked_at_keeps_the_directory() {
        let f = Fixture::new();
        let fake = Fake::new();
        let (d, _) = orphan(&f, &fake, 4_000_012, 4_000_105);
        fake.seen.borrow_mut().insert(4_000_105, Seen::Unknown);
        assert!(sweep(&f, &fake).is_empty() && d.exists());
        assert!(fake.signals().is_empty());
    }

    #[test]
    fn without_a_usable_record_only_a_complete_scan_allows_removal() {
        // missing, starting, damaged, empty
        for content in [None, Some("starting\n"), Some("not a record\n"), Some(""), Some("tor\t1\ta\tb\n")] {
            let f = Fixture::new();
            let fake = Fake::new();
            let d = f.onion(4_000_013);
            if let Some(c) = content {
                std::fs::write(d.join(TOR_PID), c).unwrap();
            }
            *fake.all.borrow_mut() = None; // the process list could not be read
            assert!(sweep(&f, &fake).is_empty() && d.exists(), "kept when the scan fails ({content:?})");
            *fake.all.borrow_mut() = Some(vec![]);
            assert_eq!(sweep(&f, &fake), vec![d.clone()], "removed when the scan shows no Tor ({content:?})");
        }
    }

    #[test]
    fn without_a_record_the_scan_finds_and_stops_the_tor_of_this_directory_only() {
        let f = Fixture::new();
        let fake = Fake::new();
        let d = f.onion(4_000_014);
        let other = f.onion(4_000_015); // a second directory, live server: not a candidate
        fake.lives.borrow_mut().insert(4_000_015, Life::Alive);
        let mine = tor_proc(4_000_200, &d);
        let torrc = d.join("torrc").display().to_string();
        let impostors = vec![
            proc_with(4_000_201, "/bin/other", &["other", "-f", &format!("{torrc}.bak")]),
            proc_with(4_000_202, "/usr/bin/tor", &["tor", "-n", "1", "-f", &torrc]),
            proc_with(4_000_203, "/usr/bin/tail", &["tail", "-n", "1", &torrc]),
            proc_with(4_000_204, "/usr/bin/tor", &["tor", "-f", &format!("{torrc}.bak")]),
            proc_with(4_000_207, "/bin/other", &["other", "-f", &torrc]),
            // tail, with a file that is called tor among its arguments (a flattened command line
            // ends the same way as Tor's)
            proc_with(4_000_208, "/usr/bin/tail", &["tail", "/some/path/tor", "-f", &torrc]),
            proc_with(4_000_209, "/usr/bin/tail", &["/usr/bin/tail /some/path/tor", "-f", &torrc]),
            proc_with(4_000_210, "/usr/bin/tor", &["tor", "-f", &torrc, "extra"]),
            proc_with(4_000_211, "/usr/bin/tor", &["tor", "-f"]),
            proc_with(4_000_212, "/usr/bin/tor", &["-f", &torrc]),
            Proc { uid: fake.uid + 1, ..tor_proc(4_000_205, &d) },
            tor_proc(4_000_206, &other),
        ];
        let mut all = impostors.clone();
        all.push(mine.clone());
        *fake.all.borrow_mut() = Some(all);
        fake.run(4_000_200, mine);
        for p in &impostors {
            fake.run(p.pid, p.clone()); // running, so that signalling one would show
        }
        assert_eq!(sweep(&f, &fake), vec![d]);
        assert_eq!(fake.signals(), vec![(4_000_200, Sig::Term)], "only the exact Tor of this directory is signalled");
    }

    #[test]
    fn a_tor_that_is_not_recognisable_leaves_the_starting_record() {
        let f = Fixture::new();
        let d = f.onion(4_000_020);
        write_record(&d, &Record::Starting).unwrap();
        let fake = Fake::new();
        fake.seen.borrow_mut().insert(4_000_300, Seen::Is(proc_with(4_000_300, "/bin/other", &["other", "-f", "x"])));
        record_tor(&fake, &d, 4_000_300).unwrap(); // not `<tor> -f <this dir>/torrc`
        record_tor(&fake, &d, 4_000_301).unwrap(); // not there at all
        assert_eq!(std::fs::read_to_string(d.join(TOR_PID)).unwrap(), "starting\n");
        fake.run(4_000_302, tor_proc(4_000_302, &d));
        record_tor(&fake, &d, 4_000_302).unwrap();
        assert!(matches!(parse_record(&std::fs::read_to_string(d.join(TOR_PID)).unwrap()), Some(Record::Tor(p)) if p.pid == 4_000_302));
    }

    // --- the directory is deleted only if it is still the one that was checked

    #[test]
    fn a_directory_replaced_after_the_check_is_not_deleted() {
        let f = Fixture::new();
        let fake = Fake::new();
        let d = f.onion(4_000_016);
        let moved = f.root.join("moved");
        let (d2, moved2) = (d.clone(), moved.clone());
        // Runs inside the server-liveness probe, after the directory was opened and checked.
        *fake.hook.borrow_mut() = Some(Box::new(move || {
            std::fs::rename(&d2, &moved2).unwrap();
            std::fs::create_dir(&d2).unwrap();
            std::fs::set_permissions(&d2, std::fs::Permissions::from_mode(0o700)).unwrap();
        }));
        assert!(sweep(&f, &fake).is_empty());
        assert!(d.is_dir(), "the replacement was removed");
        assert!(moved.join("hs/hostname").exists(), "the checked directory was emptied through a replaced path");
    }

    #[test]
    fn a_directory_replaced_after_it_was_emptied_is_not_removed() {
        let f = Fixture::new();
        let d = f.onion(4_000_017);
        let moved = f.root.join("moved");
        let (d2, moved2) = (d.clone(), moved.clone());
        AFTER_EMPTYING.with(|h| {
            *h.borrow_mut() = Some(Box::new(move || {
                std::fs::rename(&d2, &moved2).unwrap();
                std::fs::create_dir(&d2).unwrap();
            }));
        });
        assert!(sweep(&f, &Fake::new()).is_empty());
        assert!(d.is_dir(), "the replacement was removed");
    }

    // --- primitives on real processes

    struct Spawned {
        pid: u32,
        reaper: Option<std::thread::JoinHandle<std::process::ExitStatus>>,
    }

    impl Spawned {
        /// One process (no shell, so no child of its own), reaped as soon as it ends, as a parent
        /// would. argv0 is `exe` as given.
        fn run(exe: &Path, args: &[&OsStr]) -> Self {
            let mut c = Command::new(exe).args(args).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
            let pid = c.id();
            Spawned { pid, reaper: Some(std::thread::spawn(move || c.wait().unwrap())) }
        }
        fn finish(mut self) -> std::process::ExitStatus {
            self.reaper.take().unwrap().join().unwrap()
        }
    }

    impl Drop for Spawned {
        /// Also when a test fails halfway: nothing is left running.
        fn drop(&mut self) {
            if let Some(r) = self.reaper.take() {
                unsafe { libc::kill(self.pid as i32, libc::SIGKILL) };
                let _ = r.join();
            }
        }
    }

    /// A harmless program that sleeps and ignores its arguments, built once from a few lines of Rust.
    /// (Copies of system programs are not used: macOS kills a copy of a signed binary on launch.)
    fn sleeper() -> &'static Path {
        static BUILT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        BUILT.get_or_init(|| {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/server-test-helpers");
            std::fs::create_dir_all(&dir).unwrap();
            let (src, out) = (dir.join(format!("sleeper-{}.rs", std::process::id())), dir.join("sleeper"));
            std::fs::write(&src, "fn main() { std::thread::sleep(std::time::Duration::from_secs(600)); }\n").unwrap();
            let tmp = dir.join(format!("sleeper-{}", std::process::id()));
            let ok = Command::new(std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into())).arg("-o").arg(&tmp).arg(&src).status().expect("rustc").success();
            assert!(ok, "the helper did not build");
            std::fs::rename(&tmp, &out).unwrap();
            let _ = std::fs::remove_file(&src);
            out
        })
    }

    /// A host that reports what the real one says but sends no signal: it records them.
    struct Watching<'a> {
        inner: &'a System,
        signals: std::cell::RefCell<Vec<(u32, Sig)>>,
    }

    impl Host for Watching<'_> {
        fn uid(&self) -> u32 {
            self.inner.uid()
        }
        fn life(&self, pid: u32) -> Life {
            self.inner.life(pid)
        }
        fn look(&self, pid: u32) -> Seen {
            self.inner.look(pid)
        }
        fn all(&self) -> Option<Vec<Proc>> {
            self.inner.all()
        }
        fn signal(&self, pid: u32, sig: Sig) {
            self.signals.borrow_mut().push((pid, sig));
        }
        fn tor_program(&self) -> Option<String> {
            self.inner.tor_program()
        }
        fn pause(&self) {}
    }

    thread_local! { static TARGET: std::cell::Cell<u32> = const { std::cell::Cell::new(0) }; }

    /// A scan that sees exactly the process under test, with its real process information: the
    /// outcome then does not depend on what else runs on the machine.
    fn only_the_target(_: u32, _: &dyn Fn(&Path) -> bool) -> Option<Vec<Proc>> {
        match crate::procinfo::query(TARGET.get()) {
            crate::procinfo::Query::Is(i) => Some(vec![i]),
            _ => None,
        }
    }

    /// The helper under another name, in `dir`.
    fn helper_named(dir: &Path, name: &str) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let p = dir.join(name);
        std::fs::copy(sleeper(), &p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    /// A program that the kernel reports as `<dir>/tor`.
    fn tor_copy(dir: &Path) -> PathBuf {
        helper_named(dir, "tor")
    }

    fn dead_pid() -> u32 {
        let mut c = Command::new("true").spawn().unwrap();
        let pid = c.id();
        c.wait().unwrap();
        pid
    }

    #[test]
    fn the_life_probe_has_three_answers() {
        let sys = System::with_tor(None);
        assert_eq!(sys.life(std::process::id()), Life::Alive);
        assert_eq!(sys.life(dead_pid()), Life::Dead);
        assert_eq!(sys.life(1), Life::Alive, "EPERM or success: it exists");
        for bad in [0, u32::MAX, i32::MAX as u32 + 1] {
            assert_eq!(sys.life(bad), Life::Unknown, "{bad}");
            assert_eq!(sys.look(bad), Seen::Unknown, "{bad}");
        }
    }

    #[test]
    fn a_failed_or_unavailable_query_is_unknown_and_keeps_the_directory() {
        use crate::procinfo::Query;
        let f = Fixture::new();
        let failing = System { query: |_| Query::Unknown, scan: |_, _| None, ..System::with_tor(None) };
        assert_eq!(failing.look(std::process::id()), Seen::Unknown, "a failed query is not `gone`");
        assert!(failing.all().is_none());
        // A recorded Tor whose pid cannot be queried, and a directory with no record whose scan fails.
        let with_record = f.onion(dead_pid());
        write_record(&with_record, &Record::Tor(tor_proc(4_000_400, &with_record))).unwrap();
        let without = f.onion(dead_pid());
        assert!(sweep_onion_dirs(&f.root, &failing).is_empty());
        assert!(with_record.exists() && without.exists());
        // Only an explicit "no such process" releases a recorded directory.
        let gone = System { query: |_| Query::Gone, scan: |_, _| Some(vec![]), ..System::with_tor(None) };
        assert_eq!(gone.look(1), Seen::Gone);
        assert_eq!(sweep_onion_dirs(&f.root, &gone).len(), 2);
    }

    #[test]
    fn look_reports_executable_arguments_user_and_start_and_that_a_process_is_gone() {
        let f = Fixture::new();
        let torrc = f.root.join("torrc");
        std::fs::write(&torrc, "x").unwrap();
        let tor = tor_copy(&f.root.join("a dir with spaces"));
        let sys = System::with_tor(None);
        let s = Spawned::run(&tor, &[OsStr::new("-f"), torrc.as_os_str()]);
        let Seen::Is(p) = sys.look(s.pid) else { panic!("not seen") };
        assert_eq!((p.pid, p.uid), (s.pid, sys.uid()));
        assert_eq!(p.exe.canonicalize().unwrap(), tor.canonicalize().unwrap(), "the executable, not an argument");
        assert_eq!(p.argv, vec![tor.as_os_str().as_bytes().to_vec(), b"-f".to_vec(), torrc.as_os_str().as_bytes().to_vec()]);
        assert!(!p.started.is_empty());
        assert_eq!(sys.look(s.pid), Seen::Is(p), "two looks agree");
        let pid = s.pid;
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        s.finish();
        assert_eq!(sys.look(pid), Seen::Gone);
        assert!(sys.all().unwrap().iter().all(|q| q.pid != pid));
    }

    #[test]
    fn the_process_list_contains_this_process() {
        let me = System::with_tor(None).all().expect("the list is readable");
        assert!(me.iter().any(|p| p.pid == std::process::id()));
    }

    #[test]
    fn a_real_orphan_is_recognised_stopped_and_its_directory_removed() {
        let f = Fixture::new();
        let d = f.onion(dead_pid());
        let tor = tor_copy(&f.root.join("bin"));
        let sys = System::with_tor(None);
        let s = Spawned::run(&tor, &[OsStr::new("-f"), d.join("torrc").as_os_str()]);
        write_record(&d, &Record::Starting).unwrap();
        record_tor(&sys, &d, s.pid).unwrap();
        let dfd = openat_dir(libc::AT_FDCWD, &cstr(d.as_os_str()).unwrap()).unwrap();
        assert!(matches!(read_record(dfd.0), Some(Record::Tor(_))));
        assert_eq!(sweep_onion_dirs(&f.root, &sys), vec![d.clone()]);
        assert!(!d.exists());
        assert_eq!(s.finish().signal(), Some(libc::SIGTERM));
    }

    #[test]
    fn without_a_record_the_scan_stops_a_real_tor_whose_paths_have_spaces() {
        let f = Fixture::new();
        let root = f.root.join("with some spaces");
        std::fs::create_dir_all(&root).unwrap();
        let d = root.join(format!("{PREFIX}{}-{NONCE}", dead_pid()));
        std::fs::create_dir_all(d.join("hs")).unwrap();
        std::fs::write(d.join("torrc"), "x").unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        let tor = tor_copy(&root.join("my bin"));
        let s = Spawned::run(&tor, &[OsStr::new("-f"), d.join("torrc").as_os_str()]);
        assert_eq!(sweep_onion_dirs(&root, &System::with_tor(None)), vec![d]);
        assert_eq!(s.finish().signal(), Some(libc::SIGTERM));
    }

    #[test]
    fn a_program_is_found_the_way_the_server_starts_it() {
        let f = Fixture::new();
        let (a, b) = (f.root.join("a"), f.root.join("b"));
        let in_b = helper_named(&b, "my-tor");
        let path = std::env::join_paths([&a, &b]).unwrap();
        std::fs::create_dir_all(&a).unwrap();
        let resolved = |n: &str, p: Option<&std::ffi::OsStr>| resolve_program(n, p, &f.root);
        assert_eq!(resolved("my-tor", Some(&path)), Some(std::fs::canonicalize(&in_b).unwrap()), "not found through PATH");
        // The first match wins, as in a shell.
        let in_a = helper_named(&a, "my-tor");
        assert_eq!(resolved("my-tor", Some(&path)), Some(std::fs::canonicalize(&in_a).unwrap()));
        // A file that cannot run is not a match.
        std::fs::set_permissions(&in_a, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(resolved("my-tor", Some(&path)), Some(std::fs::canonicalize(&in_b).unwrap()));
        assert_eq!(resolved("not-there", Some(&path)), None);
        assert_eq!(resolved("my-tor", None), None, "no PATH, no lookup");
        // A name with a slash is a path from the working directory, never searched in PATH.
        assert_eq!(resolved("b/my-tor", Some(&path)), Some(std::fs::canonicalize(&in_b).unwrap()));
        assert_eq!(resolved("./my-tor", Some(&path)), None);
    }

    #[test]
    fn a_program_deleted_or_moved_while_it_runs_keeps_its_directory() {
        for how in ["deleted", "renamed"] {
            let f = Fixture::new();
            let bin = f.root.join("bin");
            let prog = helper_named(&bin, "my-configured");
            let configured = prog.display().to_string();
            let d = f.onion(dead_pid());
            let torrc = d.join("torrc");
            let s = Spawned::run(&prog, &[OsStr::new("-f"), torrc.as_os_str()]);
            let sys = System::with_tor(Some(configured.clone()));
            assert_eq!(sys.life(s.pid), Life::Alive);
            let exe = std::fs::canonicalize(&prog).unwrap();
            if how == "deleted" { std::fs::remove_file(&prog).unwrap() } else { std::fs::rename(&prog, bin.join("moved-away")).unwrap() }
            // What identity can still be established: the program we configured no longer resolves.
            assert_eq!(exe_is_tor_in(&exe, Some(&configured), None, &f.root), None, "{how}: a running program's missing file was taken for an answer");
            // The sweep, seeing this process among the others, keeps the directory and leaves it running.
            TARGET.set(s.pid);
            let sys = System { scan: only_the_target, ..sys };
            let watching = Watching { inner: &sys, signals: Default::default() };
            // (The system itself may end a process whose file was removed: what is checked is that we
            // decide nothing and signal nothing, not that it is still alive.)
            assert!(sweep_onion_dirs(&f.root, &watching).is_empty(), "{how}: the directory was removed while its Tor runs");
            assert!(d.exists());
            assert!(watching.signals.borrow().is_empty(), "{how}: a signal was sent on an undecided identity: {:?}", watching.signals.borrow());
            drop(s); // kills it: the test owns the process
        }
    }

    #[test]
    fn a_scan_leaves_out_only_what_is_surely_not_tor() {
        let f = Fixture::new();
        let bin = f.root.join("bin");
        let configured = helper_named(&bin, "my-tor");
        let other = helper_named(&bin, "other-program");
        let c = Some(configured.to_str().unwrap());
        assert!(exe_may_be_tor(&configured, c), "the configured program");
        assert!(exe_may_be_tor(Path::new("/usr/bin/tor"), None), "a program named tor");
        assert!(!exe_may_be_tor(&other, c), "another program, surely not");
        assert!(!exe_may_be_tor(&other, None), "no configuration, another name");
        assert!(exe_may_be_tor(&f.root.join("gone"), c), "an executable that cannot be resolved is undecided, so it may be Tor");
        assert!(exe_may_be_tor(&other, Some("not-found-anywhere")), "a configured program that does not resolve leaves everything undecided");
    }

    #[test]
    fn a_missing_executable_is_undecided_even_when_the_configured_program_resolves() {
        let f = Fixture::new();
        let (a, b) = (f.root.join("a"), f.root.join("b"));
        let started_from = helper_named(&a, "copy");
        let configured = helper_named(&b, "configured");
        let exe = std::fs::canonicalize(&started_from).unwrap();
        std::fs::remove_file(&started_from).unwrap(); // the running copy was deleted
        assert_eq!(exe_is_tor_in(&exe, Some(&configured.display().to_string()), None, &f.root), None);
    }

    #[test]
    fn a_configured_name_found_in_path_is_our_tor_and_a_missing_one_is_undecided() {
        let f = Fixture::new();
        let bin = f.root.join("bin");
        let mine = helper_named(&bin, "my-tor");
        let other = helper_named(&bin, "other-program");
        let path = std::env::join_paths([&bin]).unwrap();
        let is = |exe: &Path, configured: Option<&str>| exe_is_tor_in(exe, configured, Some(&path), &f.root);
        assert_eq!(is(&mine, Some("my-tor")), Some(true), "the configured program was excluded");
        assert_eq!(is(&other, Some("my-tor")), Some(false));
        assert_eq!(is(&mine, None), Some(false));
        assert_eq!(is(Path::new("/usr/bin/tor"), None), Some(true));
        // Not found, or not resolvable: undecided, never "no".
        assert_eq!(is(&mine, Some("no-such-program")), None);
        assert_eq!(is(&f.root.join("gone"), Some("my-tor")), None, "a file that is not there says nothing");
        // A path that cannot be looked into is undecided, not "no".
        let sealed = f.root.join("sealed");
        std::fs::create_dir_all(&sealed).unwrap();
        std::fs::write(sealed.join("x"), "x").unwrap();
        std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o000)).unwrap();
        let hidden = is(&sealed.join("x"), Some("my-tor"));
        std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(hidden, None);
    }

    #[test]
    fn a_configured_program_is_recognised_by_its_resolved_path_and_another_program_is_not() {
        let f = Fixture::new();
        let prog = helper_named(&f.root.join("bin"), "my-onion-program");
        let link = f.root.join("configured");
        symlink(&prog, &link).unwrap();
        let d = f.onion(dead_pid());
        let torrc = d.join("torrc");
        // Without the configuration it is just a program with some other name.
        let s = Spawned::run(&prog, &[OsStr::new("-f"), torrc.as_os_str()]);
        assert_eq!(sweep_onion_dirs(&f.root, &System::with_tor(None)), vec![d.clone()]);
        assert_eq!(System::with_tor(None).life(s.pid), Life::Alive, "an unconfigured program was stopped");
        drop(s);
        // With ERWINSBOX_TOR pointing at another program, it is not.
        let other = helper_named(&f.root.join("bin"), "another-program");
        let d = f.onion(dead_pid());
        let torrc = d.join("torrc");
        let s = Spawned::run(&prog, &[OsStr::new("-f"), torrc.as_os_str()]);
        TARGET.set(s.pid);
        let sees_only_it = |tor: String| System { scan: only_the_target, ..System::with_tor(Some(tor)) };
        assert_eq!(sweep_onion_dirs(&f.root, &sees_only_it(other.display().to_string())), vec![d.clone()]);
        assert_eq!(System::with_tor(None).life(s.pid), Life::Alive, "a program other than the configured one was stopped");
        drop(s);
        // With ERWINSBOX_TOR pointing at it (here through a link), it is the Tor.
        let d = f.onion(dead_pid());
        let torrc = d.join("torrc");
        let s = Spawned::run(&prog, &[OsStr::new("-f"), torrc.as_os_str()]);
        TARGET.set(s.pid);
        assert_eq!(sweep_onion_dirs(&f.root, &sees_only_it(link.display().to_string())), vec![d]);
        assert_eq!(s.finish().signal(), Some(libc::SIGTERM));
    }

    #[test]
    fn other_programs_that_mention_the_path_are_left_running() {
        let f = Fixture::new();
        let d = f.onion(dead_pid());
        let torrc = d.join("torrc");
        let bak = d.join("torrc.bak");
        std::fs::write(&bak, "x").unwrap();
        let bin = f.root.join("path with spaces");
        let tor = tor_copy(&bin);
        let sys = System::with_tor(None);
        let f_ = OsStr::new("-f");
        let procs = [
            // A program called tor, with an extra argument before and after.
            Spawned::run(&tor, &[OsStr::new("-n"), OsStr::new("1"), f_, torrc.as_os_str()]),
            Spawned::run(&tor, &[f_, torrc.as_os_str(), OsStr::new("-n")]),
            // A neighbouring file.
            Spawned::run(&tor, &[f_, bak.as_os_str()]),
            // Another program, given a path that ends in /tor, then the exact flag and file: a
            // flattened command line would end like Tor's.
            Spawned::run(&helper_named(&bin, "tail"), &[tor.as_os_str(), f_, torrc.as_os_str()]),
        ];
        assert_eq!(sweep_onion_dirs(&f.root, &sys), vec![d.clone()], "no Tor of ours runs from it");
        for (i, s) in procs.iter().enumerate() {
            assert_eq!(sys.life(s.pid), Life::Alive, "an unrelated process ({i}) was signalled");
        }
    }

    #[test]
    fn a_recorded_identity_that_no_longer_matches_is_not_signalled() {
        let f = Fixture::new();
        let d = f.onion(dead_pid());
        let tor = tor_copy(&f.root.join("bin"));
        let sys = System::with_tor(None);
        let s = Spawned::run(&tor, &[OsStr::new("-f"), d.join("torrc").as_os_str()]);
        let Seen::Is(mut p) = sys.look(s.pid) else { panic!() };
        p.started = "1.000000".into(); // as if the pid had been reused
        write_record(&d, &Record::Tor(p)).unwrap();
        assert_eq!(sweep_onion_dirs(&f.root, &sys), vec![d]);
        assert_eq!(sys.life(s.pid), Life::Alive);
    }

    #[test]
    fn what_makes_a_process_our_tor() {
        let torrc = "/tmp/a b/erwinsbox-onion-1-0123456789abcdef/torrc";
        let ok = |exe: &str, a: &[&str], configured: Option<&str>| is_our_tor(&proc_with(1, exe, a), torrc, configured);
        assert!(ok("/usr/bin/tor", &["tor", "-f", torrc], None));
        assert!(ok("/opt/my dir/tor", &["/opt/my dir/tor", "-f", torrc], None), "spaces are part of the path, not a separator");
        assert!(ok("/usr/bin/tor", &["anything", "-f", torrc], None), "argv0 is whatever the caller passed");
        for (exe, a) in [
            ("/usr/bin/tail", vec!["tail", "/some/path/tor", "-f", torrc]),
            ("/usr/bin/tail", vec!["/usr/bin/tail /some/path/tor", "-f", torrc]),
            ("/usr/bin/tail", vec!["tail", "-f", torrc]),
            ("/usr/bin/tor", vec!["tor", "x", "-f", torrc]),
            ("/usr/bin/tor", vec!["tor", "-f", torrc, "x"]),
            ("/usr/bin/tor", vec!["tor", "-f", "/tmp/a b/erwinsbox-onion-1-0123456789abcdef/torrc.bak"]),
            ("/usr/bin/tor", vec!["tor", "-f", "/other/torrc"]),
            ("/usr/bin/tor", vec!["tor", "-F", torrc]),
            ("/usr/bin/tor", vec!["-f", torrc]),
            ("/usr/bin/tor", vec!["tor", "-f"]),
            ("/usr/bin/tor", vec![]),
            ("/usr/bin/tor-gaidin", vec!["tor", "-f", torrc]),
            ("/usr/bin/xtor", vec!["tor", "-f", torrc]),
        ] {
            assert!(!ok(exe, &a, None), "{exe} {a:?}");
        }
        assert!(!ok("/usr/bin/tail", &["tail", "-f", torrc], Some("/definitely/not/there")), "an unresolvable configuration matches nothing");
    }

    // --- records and fresh directories

    #[test]
    fn records_round_trip_and_damaged_ones_are_refused() {
        let p = Proc { pid: 7, started: STARTED.into(), uid: 501, exe: "/opt/a b/tor".into(), argv: vec![] };
        assert_eq!(parse_record(&format_record(&Record::Tor(p.clone()))), Some(Record::Tor(p)));
        assert_eq!(parse_record(&format_record(&Record::Starting)), Some(Record::Starting));
        for bad in ["", "tor", "tor\t7\tx\t1", "tor\tx\ty\t1\t/x/tor", "tor\t7\ty\tz\t/x/tor", "tor\t7\ty\t1\t", "start"] {
            assert_eq!(parse_record(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_fresh_directory_is_private_new_and_never_an_existing_path() {
        let f = Fixture::new();
        let a = fresh_dir(&f.root).unwrap();
        let b = fresh_dir(&f.root).unwrap();
        assert_ne!(a, b);
        for d in [&a, &b] {
            assert_eq!(std::fs::metadata(d).unwrap().permissions().mode() & 0o777, 0o700);
            assert_eq!(std::fs::metadata(d.join("hs")).unwrap().permissions().mode() & 0o777, 0o700);
            assert!(server_pid(d.file_name().unwrap().to_str().unwrap()).is_some(), "the sweep must recognise it");
        }
        // An existing directory with an old identity in it.
        let old = f.path(std::process::id());
        std::fs::create_dir_all(old.join("hs")).unwrap();
        std::fs::write(old.join("hs/hostname"), "old.onion").unwrap();
        assert_eq!(fresh_dir_at(&old).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(old.join("hs/hostname")).unwrap(), "old.onion");
        // A link at the path, to a directory that already holds an identity.
        let target = f.root.join("elsewhere");
        std::fs::create_dir_all(target.join("hs")).unwrap();
        std::fs::write(target.join("hs/hostname"), "linked.onion").unwrap();
        let link = f.root.join("link");
        symlink(&target, &link).unwrap();
        assert_eq!(fresh_dir_at(&link).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(target.join("hs/hostname")).unwrap(), "linked.onion");
    }

    /// The umask only removes bits, but a directory that did not come out private must be refused.
    /// The umask is process-wide, so the check runs in a child process of its own.
    #[test]
    fn a_fresh_directory_that_is_not_private_is_refused() {
        const CHILD: &str = "ERWINSBOX_TEST_UMASK_CHILD";
        let f = Fixture::new();
        if let Ok(root) = std::env::var(CHILD) {
            unsafe { libc::umask(0o377) }; // a requested 0700 becomes 0400
            // Refused for its mode, not merely because `hs` cannot be made inside it afterwards.
            let r = fresh_dir_at(&Path::new(&root).join("onion"));
            assert!(r.as_ref().is_err_and(|e| e.to_string().contains("not private")), "a directory with mode 0400 was not refused for its mode: {r:?}");
            return;
        }
        let me = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "onion_dirs::tests::a_fresh_directory_that_is_not_private_is_refused", "--nocapture"])
            .env(CHILD, &f.root)
            .output()
            .unwrap();
        assert!(me.status.success(), "{}", String::from_utf8_lossy(&me.stdout));
        let mode = std::fs::metadata(f.root.join("onion")).map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
        assert_ne!(mode, 0o700, "the child did not run under the narrower umask");
    }

    // --- start_onion: a fresh identity every time

    fn stand_in(f: &Fixture, body: &str) -> String {
        stand_in_named(f, "tor", body)
    }

    fn stand_in_named(f: &Fixture, name: &str, body: &str) -> String {
        let p = f.root.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p.display().to_string()
    }

    fn old_identity(f: &Fixture) -> PathBuf {
        let old = f.path(std::process::id());
        std::fs::create_dir_all(old.join("hs")).unwrap();
        std::fs::write(old.join("hs/hostname"), "old.onion").unwrap();
        old
    }

    #[tokio::test]
    async fn a_tor_that_fails_does_not_inherit_an_earlier_hostname() {
        let f = Fixture::new();
        let old = old_identity(&f);
        // An older, plain pid-named directory too: the grammar of earlier versions.
        let legacy = f.root.join(format!("{PREFIX}{}", std::process::id()));
        std::fs::create_dir_all(legacy.join("hs")).unwrap();
        std::fs::write(legacy.join("hs/hostname"), "legacy.onion").unwrap();
        let tor = stand_in(&f, "exit 1");
        let root = f.root.clone();
        let r = tokio::spawn(async move { crate::start_onion_with("127.0.0.1:1", None, &tor, &root).await }).await;
        assert!(r.is_err(), "it must fail: a Tor that exits has created no service");
        assert_eq!(std::fs::read_to_string(old.join("hs/hostname")).unwrap(), "old.onion");
        assert_eq!(std::fs::read_to_string(legacy.join("hs/hostname")).unwrap(), "legacy.onion");
        let mut left: Vec<_> = std::fs::read_dir(&f.root).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        left.sort();
        assert_eq!(left.iter().filter(|n| n.starts_with(PREFIX)).count(), 2, "failed attempts leave no directory: {left:?}");
    }

    #[tokio::test]
    async fn a_tor_that_works_gets_a_new_directory_and_its_own_hostname() {
        let f = Fixture::new();
        let old = old_identity(&f);
        // A real process that the kernel reports as `tor -f <torrc>`, and that never writes a
        // hostname: another thread plays the service's part, in the new directory only.
        let tor = tor_copy(&f.root.join("bin"));
        let (root, old2) = (f.root.clone(), old.clone());
        let service = std::thread::spawn(move || {
            for _ in 0..250 {
                for e in std::fs::read_dir(&root).unwrap().flatten() {
                    let name = e.file_name();
                    if e.path() != old2 && name.to_str().and_then(server_pid).is_some() && e.path().join("hs").is_dir() {
                        std::fs::write(e.path().join("hs/hostname"), "fresh.onion\n").unwrap();
                        return;
                    }
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let (mut child, dir, host) = crate::start_onion_with("127.0.0.1:1", None, tor.to_str().unwrap(), &f.root).await;
        service.join().unwrap();
        assert_eq!(host, "fresh.onion");
        assert_ne!(dir, old);
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        let record = std::fs::read_to_string(dir.join(TOR_PID)).unwrap();
        assert!(matches!(parse_record(&record), Some(Record::Tor(p)) if p.pid == child.id().unwrap()), "{record:?}");
        assert_eq!(std::fs::read_to_string(old.join("hs/hostname")).unwrap(), "old.onion");
        let _ = child.kill().await;
    }

    #[tokio::test]
    async fn the_starting_record_is_on_disk_before_tor_runs() {
        let f = Fixture::new();
        // The stand-in publishes the record it finds as its "hostname". It is not called `tor` and
        // runs through the shell, so the caller does not recognise it and never replaces the
        // `starting` record: what the stand-in read is what was on disk before it ran.
        let tor = stand_in_named(&f, "wrapper", r#"d=${2%/torrc}; read r < "$d/tor.pid"; printf '%s\n' "$r" > "$d/hs/hostname"; while :; do sleep 1; done"#);
        let (mut child, _, seen_by_tor) = crate::start_onion_with("127.0.0.1:1", None, &tor, &f.root).await;
        assert_eq!(seen_by_tor, "starting");
        let _ = child.kill().await;
    }

    #[tokio::test]
    async fn a_hostname_left_by_a_tor_that_already_exited_is_not_a_ready_service() {
        let f = Fixture::new();
        // Writes a hostname and exits, between two looks of the caller: the attempt has failed
        // whatever the file says.
        let tor = stand_in(&f, r#"sleep 0.2; hs=$(sed -n 's/^HiddenServiceDir //p' "$2"); printf 'dead.onion\n' > "$hs/hostname""#);
        let root = f.root.clone();
        let r = tokio::spawn(async move { crate::start_onion_with("127.0.0.1:1", None, &tor, &root).await }).await;
        assert!(r.is_err());
    }
}
