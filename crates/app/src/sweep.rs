//! Removal of the Tor state directories this app makes in the temporary directory, and of those
//! an app that was killed left behind. A directory is touched only if it is ours by name, type,
//! owner and mode, and its process is confirmed gone. Removal works on the directory it opened,
//! not on a path that could have been swapped for another.
use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const PREFIX: &str = "erwinsbox-app-";

/// What is known about a process.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Probe {
    Alive,
    Dead,
    /// The probe could not tell: nothing is deleted on this.
    Unknown,
}

/// `kill(pid, 0)`: only "no such process" counts as dead. Permission denied means it exists.
pub fn probe_pid(pid: u32) -> Probe {
    // 0 and values above i32::MAX would address a process group or everything.
    if pid == 0 || pid > i32::MAX as u32 {
        return Probe::Unknown;
    }
    let ok = unsafe { libc::kill(pid as libc::pid_t, 0) } == 0;
    classify(ok, io::Error::last_os_error().raw_os_error())
}

/// The outcome of `kill(pid, 0)`: success, or the error number it set.
fn classify(ok: bool, errno: Option<i32>) -> Probe {
    if ok {
        return Probe::Alive;
    }
    match errno {
        Some(libc::ESRCH) => Probe::Dead,
        Some(libc::EPERM) => Probe::Alive,
        _ => Probe::Unknown,
    }
}

pub fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

/// The pid in a directory name `erwinsbox-app-<pid>-<12 lowercase hex>`, the form this app makes.
pub fn parse_name(name: &str) -> Option<u32> {
    let rest = name.strip_prefix(PREFIX)?;
    let (pid, nonce) = rest.split_once('-')?;
    let hex = nonce.len() == 12 && nonce.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    let digits = !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit());
    (hex && digits).then(|| pid.parse().ok()).flatten()
}

/// Remove the directory `parent/name` if it is a private directory of `uid`. `between` runs after
/// the directory is verified and before anything is removed (a test hook). Everything is removed
/// through the verified open directory without following links; the final step removes the name
/// only if it still is that same directory. -> true if it was removed.
pub fn remove_dir_checked(parent: &Path, name: &OsStr, uid: u32, between: impl FnOnce()) -> io::Result<bool> {
    let parent_dir = File::options().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(parent)?;
    let cname = CString::new(name.as_bytes()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let fd = unsafe { libc::openat(parent_dir.as_raw_fd(), cname.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let dir = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let m = dir.metadata()?;
    if m.uid() != uid || m.mode() & 0o7777 != 0o700 {
        return Ok(false);
    }
    between();
    empty(&dir, m.dev())?;
    // The name must still lead to the directory we emptied.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(parent_dir.as_raw_fd(), cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Ok(false);
    }
    if st.st_ino as u64 != m.ino() || st.st_dev as u64 != m.dev() {
        return Ok(false);
    }
    if unsafe { libc::unlinkat(parent_dir.as_raw_fd(), cname.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(true)
}

/// Delete everything inside `dir`, links as links, never crossing to another device.
fn empty(dir: &File, dev: u64) -> io::Result<()> {
    let copy = unsafe { libc::dup(dir.as_raw_fd()) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    let stream = unsafe { libc::fdopendir(copy) };
    if stream.is_null() {
        unsafe { libc::close(copy) };
        return Err(io::Error::last_os_error());
    }
    let mut names: Vec<OsString> = Vec::new();
    loop {
        let e = unsafe { libc::readdir(stream) };
        if e.is_null() {
            break;
        }
        let raw = unsafe { std::ffi::CStr::from_ptr((*e).d_name.as_ptr()) }.to_bytes();
        if raw != b"." && raw != b".." {
            names.push(OsStr::from_bytes(raw).to_os_string());
        }
    }
    unsafe { libc::closedir(stream) };
    for n in names {
        let c = CString::new(n.as_bytes()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir.as_raw_fd(), c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
            continue;
        }
        let is_dir = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
        if is_dir && st.st_dev as u64 == dev {
            let fd = unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
            if fd >= 0 {
                let sub = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
                empty(&sub, dev)?;
            }
            unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), libc::AT_REMOVEDIR) };
        } else if !is_dir {
            unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), 0) };
        }
    }
    Ok(())
}

/// Remove the directories in `tmp` that are ours (by name, real directory, owner, mode 0700) and
/// whose process is confirmed dead. `own_pid` and live or unknown pids are never touched.
/// `between` runs for each candidate after verification, before removal (a test hook).
/// -> the directories removed.
pub fn sweep(tmp: &Path, uid: u32, own_pid: u32, probe: impl Fn(u32) -> Probe, between: impl Fn(&Path)) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(tmp) else { return Vec::new() };
    let mut removed = Vec::new();
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(pid) = name.to_str().and_then(parse_name) else { continue };
        if pid == own_pid || probe(pid) != Probe::Dead {
            continue;
        }
        let path = e.path();
        // Type, owner and mode are checked on the opened directory inside.
        if remove_dir_checked(tmp, &name, uid, || between(&path)).unwrap_or(false) {
            removed.push(path);
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    struct Tmp(PathBuf);

    impl Tmp {
        fn new(tag: &str) -> Self {
            let d = std::env::temp_dir().join(format!("erwinsbox-app-sweeptest-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Tmp(d)
        }

        /// A directory as `TorDir::new` makes it, with a file and a nested one inside.
        fn app_dir(&self, pid: u32, nonce: &str) -> PathBuf {
            let d = self.0.join(format!("{PREFIX}{pid}-{nonce}"));
            std::fs::create_dir_all(d.join("state/sub")).unwrap();
            std::fs::write(d.join("state/sub/key"), "k").unwrap();
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
            d
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const NONCE: &str = "0123456789ab";
    const GONE: u32 = 4_000_001;

    fn dead(_: u32) -> Probe {
        Probe::Dead
    }

    fn run(t: &Tmp, probe: impl Fn(u32) -> Probe) -> Vec<PathBuf> {
        sweep(&t.0, current_uid(), std::process::id(), probe, |_| {})
    }

    #[test]
    fn a_directory_of_a_dead_process_is_removed_with_its_contents() {
        let t = Tmp::new("dead");
        let d = t.app_dir(GONE, NONCE);
        assert_eq!(run(&t, dead), vec![d.clone()]);
        assert!(!d.exists());
    }

    #[test]
    fn alive_and_unknown_processes_keep_their_directory() {
        let t = Tmp::new("probe");
        let live = t.app_dir(GONE, NONCE);
        let unsure = t.app_dir(GONE + 1, NONCE);
        let removed = run(&t, |p| if p == GONE { Probe::Alive } else { Probe::Unknown });
        assert!(removed.is_empty() && live.exists() && unsure.exists());
    }

    #[test]
    fn our_own_pid_is_never_swept() {
        let t = Tmp::new("own");
        let d = t.app_dir(std::process::id(), NONCE);
        assert!(run(&t, dead).is_empty() && d.exists());
    }

    #[test]
    fn names_the_app_does_not_make_are_kept() {
        let t = Tmp::new("names");
        let odd: Vec<PathBuf> = [
            format!("{PREFIX}{GONE}-{NONCE}-NOT-OUR-NONCE"),
            format!("{PREFIX}{GONE}-"),
            format!("{PREFIX}{GONE}-0123456789A"),
            format!("{PREFIX}{GONE}-0123456789AB"),
            format!("{PREFIX}{GONE}-0123456789abc"),
            format!("{PREFIX}{GONE}"),
            format!("{PREFIX}+{GONE}-{NONCE}"),
            format!("{PREFIX}-{GONE}-{NONCE}"),
            format!("{PREFIX}x-{NONCE}"),
            format!("{PREFIX}99999999999999999999-{NONCE}"),
            format!("erwinsbox-onion-{GONE}"),
            format!("erwinsbox-appx-{GONE}-{NONCE}"),
        ]
        .iter()
        .map(|n| {
            let d = t.0.join(n);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
            d
        })
        .collect();
        assert!(run(&t, dead).is_empty());
        assert!(odd.iter().all(|d| d.exists()));
    }

    #[test]
    fn a_directory_that_is_not_private_or_not_ours_is_kept() {
        let t = Tmp::new("mode");
        let d = t.app_dir(GONE, NONCE);
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(run(&t, dead).is_empty() && d.exists());
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        let removed = sweep(&t.0, current_uid() + 1, std::process::id(), dead, |_| {});
        assert!(removed.is_empty() && d.exists(), "another owner's directory was removed");
    }

    #[test]
    fn a_link_or_a_file_with_our_name_is_kept_and_not_followed() {
        let t = Tmp::new("types");
        let target = t.0.join("precious");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("data"), "keep").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = t.0.join(format!("{PREFIX}{GONE}-{NONCE}"));
        symlink(&target, &link).unwrap();
        let file = t.0.join(format!("{PREFIX}{}-{NONCE}", GONE + 1));
        std::fs::write(&file, "x").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(run(&t, dead).is_empty());
        assert!(target.join("data").exists() && link.symlink_metadata().is_ok() && file.exists());
    }

    #[test]
    fn a_link_inside_the_directory_is_removed_not_followed() {
        let t = Tmp::new("inner");
        let outside = t.0.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("data"), "keep").unwrap();
        let d = t.app_dir(GONE, NONCE);
        symlink(&outside, d.join("state/link")).unwrap();
        assert_eq!(run(&t, dead), vec![d.clone()]);
        assert!(!d.exists() && outside.join("data").exists(), "the link was followed");
    }

    #[test]
    fn a_directory_replaced_after_the_check_is_not_removed() {
        let t = Tmp::new("swap");
        let d = t.app_dir(GONE, NONCE);
        let aside = t.0.join("aside");
        let removed = sweep(&t.0, current_uid(), std::process::id(), dead, |path| {
            // Another process swaps the name for its own, empty directory after the check:
            // an empty one is what a plain rmdir by name would remove.
            std::fs::rename(path, &aside).unwrap();
            std::fs::create_dir_all(path).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        });
        assert!(removed.is_empty());
        assert!(d.is_dir(), "the replacement was removed");
    }

    #[test]
    fn the_real_probe_tells_alive_dead_and_unsure() {
        assert_eq!(probe_pid(std::process::id()), Probe::Alive);
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        assert_eq!(probe_pid(pid), Probe::Dead);
        for odd in [0, u32::MAX, i32::MAX as u32 + 1] {
            assert_eq!(probe_pid(odd), Probe::Unknown, "{odd}");
        }
    }

    #[test]
    fn a_process_we_may_not_signal_is_alive_and_odd_errors_are_unknown() {
        // pid 1 exists on every unix; for a normal user the signal check is refused (EPERM).
        assert_eq!(probe_pid(1), Probe::Alive);
        assert_eq!(classify(false, Some(libc::EPERM)), Probe::Alive);
        assert_eq!(classify(false, Some(libc::ESRCH)), Probe::Dead);
        assert_eq!(classify(true, None), Probe::Alive);
        for odd in [Some(libc::EINVAL), Some(libc::EAGAIN), None] {
            assert_eq!(classify(false, odd), Probe::Unknown, "{odd:?}");
        }
    }

    #[test]
    fn a_name_the_app_makes_parses() {
        assert_eq!(parse_name(&format!("{PREFIX}123-{NONCE}")), Some(123));
        assert_eq!(parse_name("erwinsbox-app-0-000000000000"), Some(0));
    }
}
