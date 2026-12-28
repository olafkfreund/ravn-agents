//! Bounded, nonrecursive cleanup on a pinned, exclusively locked directory.
use std::ffi::{CStr, CString};
use std::fs::{File, Metadata};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, SystemTime};

use nix::{errno::Errno, libc};
use ravn_core::{Capability, CleanupRoot};

use super::ExecError;

const DIRECTORY: i32 = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

fn opened(fd: i32) -> io::Result<File> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: each caller transfers a fresh successful open/openat descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn open_root(mut parent: File, root: CleanupRoot, uid: u32) -> io::Result<File> {
    for component in root.path()[1..].split('/') {
        let meta = parent.metadata()?;
        if !meta.is_dir()
            || meta.uid() != uid
            || (meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0)
        {
            return Err(io::Error::other("untrusted cleanup ancestor"));
        }
        let name = CString::new(component).expect("compiled directory component");
        parent = opened(unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), DIRECTORY) })?;
    }
    let meta = parent.metadata()?;
    if meta.uid() != uid || meta.mode() & 0o7777 != 0o700 {
        return Err(io::Error::other(
            "cleanup root requires trusted owner and mode 0700",
        ));
    }
    Ok(parent)
}

/// Owns a DIR stream on a duplicate of the pinned descriptor.
struct Entries(*mut libc::DIR);

impl Entries {
    fn new(dir: &File) -> io::Result<Self> {
        let fd = dir.try_clone()?;
        let stream = unsafe { libc::fdopendir(fd.as_raw_fd()) };
        if stream.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _ = fd.into_raw_fd(); // fdopendir takes ownership on success.
        Ok(Self(stream))
    }

    fn next(&mut self) -> io::Result<Option<&CStr>> {
        Errno::clear();
        let entry = unsafe { libc::readdir(self.0) };
        if entry.is_null() {
            return match Errno::last_raw() {
                0 => Ok(None),
                e => Err(io::Error::from_raw_os_error(e)),
            };
        }
        // SAFETY: readdir's NUL-terminated name lives until the next call.
        Ok(Some(unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }))
    }
}

impl Drop for Entries {
    fn drop(&mut self) {
        unsafe { libc::closedir(self.0) };
    }
}

fn lookup(dir: &File, name: &CStr) -> io::Result<Option<File>> {
    // Zero all fields, including future open_how extensions.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            name.as_ptr(),
            &how,
            size_of_val(&how),
        )
    };
    // systemd's RestrictSUIDSGID= answers openat2 with ENOSYS (its flags are out
    // of seccomp's reach), so resolve the single basename by hand there (#290).
    let pinned = match opened(fd as i32) {
        Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => return lookup_by_openat(dir, name),
        result => result,
    };
    not_found_as_none(pinned)
}

/// The same guarantees as openat2's RESOLVE_* flags for one basename (no `/`,
/// never `.` or `..`): O_NOFOLLOW pins a symlink itself, which eligible() then
/// refuses, and a mount point is caught by its mount id (bind mounts share st_dev).
fn lookup_by_openat(dir: &File, name: &CStr) -> io::Result<Option<File>> {
    if matches!(name.to_bytes(), b"" | b"." | b"..") || name.to_bytes().contains(&b'/') {
        return Err(io::Error::other("invalid cleanup basename"));
    }
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    match not_found_as_none(opened(fd))? {
        Some(file) if mount_id(&file)? != mount_id(dir)? => Ok(None),
        found => Ok(found),
    }
}

fn not_found_as_none(pinned: io::Result<File>) -> io::Result<Option<File>> {
    match pinned {
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ELOOP | libc::EXDEV | libc::ENOENT)
            ) =>
        {
            Ok(None)
        }
        result => result.map(Some),
    }
}

fn mount_id(file: &File) -> io::Result<u64> {
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    Errno::result(unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            &mut stx,
        )
    })?;
    if stx.stx_mask & libc::STATX_MNT_ID == 0 {
        return Err(io::Error::other("kernel reports no mount id"));
    }
    Ok(stx.stx_mnt_id)
}

fn eligible(m: &Metadata, uid: u32, cutoff: SystemTime, remaining: u64) -> io::Result<bool> {
    Ok(m.is_file()
        && m.uid() == uid
        && m.nlink() == 1
        && m.mode() & 0o022 == 0
        && m.len() <= remaining
        && m.modified()? < cutoff)
}

fn unlink(dir: &File, name: &CStr) -> io::Result<()> {
    Errno::result(unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) })?;
    Ok(())
}

pub(super) fn execute(cap: &Capability) -> Result<Option<String>, ExecError> {
    run(
        cap,
        |root| {
            open_root(
                opened(unsafe { libc::open(c"/".as_ptr(), DIRECTORY) })?,
                root,
                0,
            )
        },
        0,
        SystemTime::now(),
        unlink,
    )
}

fn run(
    cap: &Capability,
    open: impl FnOnce(CleanupRoot) -> io::Result<File>,
    uid: u32,
    now: SystemTime,
    mut remove: impl FnMut(&File, &CStr) -> io::Result<()>,
) -> Result<Option<String>, ExecError> {
    let Capability::CleanupTmp {
        root,
        min_age_secs,
        max_files,
        max_bytes,
        dry_run,
    } = *cap
    else {
        unreachable!("cleanup dispatcher")
    };
    let (mut files, mut bytes) = (0u32, 0u64);
    let scan = (|| -> io::Result<()> {
        let dir = open(root)?;
        Errno::result(unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) })?;
        let cutoff = now
            .checked_sub(Duration::from_secs(min_age_secs.into()))
            .ok_or_else(|| io::Error::other("cleanup age underflow"))?;
        let mut entries = Entries::new(&dir)?;
        while files < max_files {
            let Some(name) = entries.next()? else { break };
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            if name.to_bytes().contains(&b'/') {
                return Err(io::Error::other("invalid cleanup basename"));
            }
            let remaining = u64::from(max_bytes) - bytes;
            let Some(pinned) = lookup(&dir, name)? else {
                continue;
            };
            let first = pinned.metadata()?;
            if !eligible(&first, uid, cutoff, remaining)? {
                continue;
            }
            let Some(current) = lookup(&dir, name)? else {
                continue;
            };
            let last = current.metadata()?;
            if first.dev() != last.dev()
                || first.ino() != last.ino()
                || first.ctime() != last.ctime()
                || first.ctime_nsec() != last.ctime_nsec()
                || first.len() != last.len()
                || first.modified()? != last.modified()?
                || !eligible(&last, uid, cutoff, remaining)?
            {
                continue;
            }
            // Root-managed producers hold this directory lock through every change.
            if !dry_run {
                match remove(&dir, name) {
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                    result => result?,
                }
            }
            files += 1;
            bytes += last.len();
        }
        Ok(())
    })();
    let mode = if dry_run { "dry_run" } else { "apply" };
    let detail = format!("mode={mode} files={files} bytes={bytes}");
    match scan {
        Ok(()) => Ok(Some(detail)),
        Err(e) => Err(ExecError(format!("{detail}: {e}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CapabilityExecutor, ExecFuture, ReplayLedger, SystemctlExecutor};
    use ravn_core::ActionStatus;
    use ravn_crypto::{generate_signing_key, sign_envelope, Keyring};
    use std::fs::{self, DirBuilder, Permissions};
    use std::os::unix::{
        ffi::OsStringExt,
        fs::{symlink, DirBuilderExt, PermissionsExt},
    };
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::UNIX_EPOCH;
    use uuid::Uuid;

    fn mkdir(path: &Path) {
        DirBuilder::new().mode(0o700).create(path).unwrap();
    }

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(2_000_000_000)
    }
    fn cutoff() -> SystemTime {
        now() - Duration::from_secs(604800)
    }

    struct Tree {
        base: PathBuf,
        leaf: PathBuf,
        uid: u32,
        fail_second: bool,
    }

    impl Tree {
        fn new() -> Self {
            let base = std::env::temp_dir().join(format!("ravn-cleanup-test-{}", Uuid::now_v7()));
            mkdir(&base);
            let uid = fs::metadata(&base).unwrap().uid();
            mkdir(&base.join("tmp"));
            let leaf = base.join("tmp/ravn-cleanup");
            mkdir(&leaf);
            Self {
                base,
                leaf,
                uid,
                fail_second: false,
            }
        }

        fn add(&self, name: &str, size: u64, time: SystemTime) {
            let f = File::create_new(self.leaf.join(name)).unwrap();
            f.set_len(size).unwrap();
            f.set_permissions(Permissions::from_mode(0o600)).unwrap();
            f.set_modified(time).unwrap();
        }

        fn execute(&self, cap: &Capability) -> Result<Option<String>, ExecError> {
            let mut attempted = 0;
            run(
                cap,
                |root| open_root(File::open(&self.base)?, root, self.uid),
                self.uid,
                now(),
                |fd, name| {
                    attempted += 1;
                    if self.fail_second && attempted == 2 {
                        return Err(io::Error::from_raw_os_error(libc::EIO));
                    }
                    unlink(fd, name)
                },
            )
        }

        fn apply(&self, max_files: u32, max_bytes: u32) -> Result<Option<String>, ExecError> {
            self.execute(&Capability::CleanupTmp {
                root: CleanupRoot::Tmp,
                min_age_secs: 604800,
                max_files,
                max_bytes,
                dry_run: false,
            })
        }

        fn names(&self) -> Vec<String> {
            let mut names: Vec<_> = fs::read_dir(&self.leaf)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.base).unwrap();
        }
    }

    impl CapabilityExecutor for Tree {
        fn cleanup_enabled(&self, root: CleanupRoot) -> bool {
            root == CleanupRoot::Tmp
        }
        fn run<'a>(&'a self, cap: &'a Capability) -> ExecFuture<'a> {
            Box::pin(async move { self.execute(cap) })
        }
    }

    #[test]
    fn local_allowlist_has_only_exact_compiled_spellings() {
        for raw in [None, Some("".into())] {
            let e = SystemctlExecutor::from_cleanup_roots(raw).unwrap();
            assert!(
                !e.cleanup_enabled(CleanupRoot::Tmp) && !e.cleanup_enabled(CleanupRoot::VarTmp)
            );
        }
        for raw in [
            ":",
            "/tmp/ravn-cleanup:",
            ":/var/tmp/ravn-cleanup",
            "/tmp/ravn-cleanup/../ravn-cleanup",
            "tmp/ravn-cleanup",
            "/tmp/ravn-cleanup2",
            "/tmp/ravn-cleanup/",
            " /tmp/ravn-cleanup",
            "/tmp/*",
            "{{root}}",
        ] {
            assert!(
                SystemctlExecutor::from_cleanup_roots(Some(raw.into())).is_err(),
                "{raw}"
            );
        }
        assert!(
            SystemctlExecutor::from_cleanup_roots(Some(std::ffi::OsString::from_vec(vec![255])))
                .is_err()
        );
        for raw in [
            "/var/tmp/ravn-cleanup",
            "/tmp/ravn-cleanup:/var/tmp/ravn-cleanup",
        ] {
            let e = SystemctlExecutor::from_cleanup_roots(Some(raw.into())).unwrap();
            assert!(e.cleanup_enabled(CleanupRoot::VarTmp));
            assert_eq!(e.cleanup_enabled(CleanupRoot::Tmp), raw.contains(':'));
        }
    }

    #[test]
    fn root_walk_checks_every_directory_and_refuses_links() {
        let t = Tree::new();
        t.add("marker", 3, UNIX_EPOCH);
        let parent = t.base.join("tmp");
        fs::set_permissions(&parent, Permissions::from_mode(0o770)).unwrap();
        assert!(t.apply(1, 3).is_err());
        fs::set_permissions(&parent, Permissions::from_mode(0o1770)).unwrap();
        for mode in [0o750, 0o1700, 0o2700] {
            // The Nix build sandbox and RestrictSUIDSGID= refuse setgid bits, so
            // that state cannot exist there and needs no check.
            match fs::set_permissions(&t.leaf, Permissions::from_mode(mode)) {
                Err(e) if mode & 0o2000 != 0 && e.kind() == io::ErrorKind::PermissionDenied => {
                    continue
                }
                result => result.unwrap(),
            }
            assert!(t.apply(1, 3).is_err(), "{mode:o}");
        }
        fs::set_permissions(&t.leaf, Permissions::from_mode(0o700)).unwrap();
        let moved = t.base.join("outside-parent");
        fs::rename(&parent, &moved).unwrap();
        symlink(&moved, &parent).unwrap();
        assert!(t.apply(1, 3).is_err());
        fs::remove_file(&parent).unwrap();
        fs::rename(&moved, &parent).unwrap();
        let outside = t.base.join("outside-leaf");
        fs::rename(&t.leaf, &outside).unwrap();
        symlink(&outside, &t.leaf).unwrap();
        assert!(t.apply(1, 3).is_err());
        assert_eq!(fs::metadata(outside.join("marker")).unwrap().len(), 3);
        fs::remove_file(&t.leaf).unwrap();
        fs::rename(&outside, &t.leaf).unwrap();
        assert_eq!(
            t.apply(1, 3).unwrap().as_deref(),
            Some("mode=apply files=1 bytes=3")
        );
    }

    #[test]
    fn openat_fallback_pins_files_and_never_follows_links() {
        // The path systemd's RestrictSUIDSGID= forces (openat2 -> ENOSYS); the
        // VM test covers its mount-crossing refusal, which needs root here.
        let t = Tree::new();
        t.add("file", 3, now());
        fs::write(t.base.join("outside"), b"keep").unwrap();
        symlink(t.base.join("outside"), t.leaf.join("symlink")).unwrap();
        let dir = File::open(&t.leaf).unwrap();
        let file = lookup_by_openat(&dir, c"file").unwrap().unwrap();
        assert!(file.metadata().unwrap().is_file());
        let link = lookup_by_openat(&dir, c"symlink").unwrap().unwrap();
        assert!(link.metadata().unwrap().file_type().is_symlink());
        assert!(!eligible(
            &link.metadata().unwrap(),
            t.uid,
            now() + Duration::from_secs(1),
            1 << 20
        )
        .unwrap());
        assert!(lookup_by_openat(&dir, c"missing").unwrap().is_none());
        for bad in [c"", c".", c"..", c"../outside"] {
            assert!(lookup_by_openat(&dir, bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn strict_age_type_owner_and_links() {
        let t = Tree::new();
        let older = cutoff() - Duration::from_nanos(1);
        for (name, mtime) in [
            ("old", older),
            ("equal", cutoff()),
            ("young", cutoff() + Duration::from_nanos(1)),
            ("future", now() + Duration::from_secs(1)),
        ] {
            t.add(name, 2, mtime);
        }
        for name in ["linked", "writable"] {
            t.add(name, 2, older);
        }
        fs::hard_link(t.leaf.join("linked"), t.base.join("link")).unwrap();
        fs::set_permissions(t.leaf.join("writable"), Permissions::from_mode(0o620)).unwrap();
        mkdir(&t.leaf.join("dir"));
        fs::write(t.leaf.join("dir/nested"), b"keep").unwrap();
        fs::write(t.base.join("outside"), b"keep").unwrap();
        symlink(t.base.join("outside"), t.leaf.join("symlink")).unwrap();
        let fifo = CString::new(t.leaf.join("fifo").as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(!eligible(
            &fs::metadata(t.leaf.join("old")).unwrap(),
            t.uid ^ 1,
            cutoff(),
            2
        )
        .unwrap());
        assert_eq!(
            t.apply(128, 1024).unwrap().as_deref(),
            Some("mode=apply files=1 bytes=2")
        );
        assert_eq!(
            t.names(),
            ["dir", "equal", "fifo", "future", "linked", "symlink", "writable", "young"]
        );
        assert_eq!(fs::read(t.base.join("outside")).unwrap(), b"keep");
        assert_eq!(fs::read(t.leaf.join("dir/nested")).unwrap(), b"keep");
    }

    #[test]
    fn budgets_count_logical_bytes_and_empty_files() {
        let count = Tree::new();
        for name in ["a", "b", "c"] {
            count.add(name, 0, UNIX_EPOCH);
        }
        assert_eq!(
            count.apply(2, 1).unwrap().as_deref(),
            Some("mode=apply files=2 bytes=0")
        );
        assert_eq!(count.names().len(), 1);
        let bytes = Tree::new();
        for (name, size) in [("sparse", 1 << 30), ("a", 3), ("b", 4), ("zero", 0)] {
            bytes.add(name, size, UNIX_EPOCH);
        }
        assert_eq!(
            bytes.apply(128, 7).unwrap().as_deref(),
            Some("mode=apply files=3 bytes=7")
        );
        assert_eq!(bytes.names(), ["sparse"]);
        let remaining = Tree::new();
        for name in ["a", "b"] {
            remaining.add(name, 5, UNIX_EPOCH);
        }
        assert_eq!(
            remaining.apply(128, 9).unwrap().as_deref(),
            Some("mode=apply files=1 bytes=5")
        );
        assert_eq!(remaining.names().len(), 1);
    }

    #[tokio::test]
    async fn signed_dry_apply_replay_lock_and_partial_failure() {
        let mut t = Tree::new();
        let key = generate_signing_key();
        let ring = Keyring::single(key.verifying_key());
        let ledger = Arc::new(ReplayLedger::open(&t.base).unwrap());
        let me = crate::tests::cleanup_command(&key, true).agent_id;
        let command = |dry| {
            let mut env = crate::tests::cleanup_command(&key, dry);
            env.agent_id = me;
            sign_envelope(&key, &mut env);
            env
        };
        for name in ["a", "b"] {
            t.add(name, 3, UNIX_EPOCH);
        }
        let lock = File::open(&t.leaf).unwrap();
        lock.try_lock().unwrap();
        for dry in [true, false] {
            let r = crate::tests::submit(&command(dry), &ring, &t, me.0, &ledger).await;
            assert_eq!(r.status, ActionStatus::Failed);
            assert!(r.detail.unwrap().contains("files=0 bytes=0"));
            assert_eq!(t.names(), ["a", "b"]);
        }
        drop(lock);
        let r = crate::tests::submit(&command(true), &ring, &t, me.0, &ledger).await;
        assert_eq!(r.status, ActionStatus::Succeeded);
        assert_eq!(r.detail.as_deref(), Some("mode=dry_run files=2 bytes=6"));
        assert_eq!(t.names(), ["a", "b"]);
        let apply = command(false);
        let r = crate::tests::submit(&apply, &ring, &t, me.0, &ledger).await;
        assert_eq!(r.status, ActionStatus::Succeeded);
        assert_eq!(r.detail.as_deref(), Some("mode=apply files=2 bytes=6"));
        assert!(t.names().is_empty());
        for name in ["c", "d"] {
            t.add(name, 4, UNIX_EPOCH);
        }
        assert_eq!(
            crate::tests::submit(&apply, &ring, &t, me.0, &ledger)
                .await
                .status,
            ActionStatus::Rejected
        );
        assert_eq!(t.names(), ["c", "d"]);
        t.fail_second = true;
        let r = crate::tests::submit(&command(false), &ring, &t, me.0, &ledger).await;
        assert_eq!(r.status, ActionStatus::Failed);
        assert!(r.detail.unwrap().contains("mode=apply files=1 bytes=4"));
        assert_eq!(t.names().len(), 1);
    }
}
