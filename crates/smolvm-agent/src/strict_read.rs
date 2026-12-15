use smolvm_protocol::{StrictFileReadFailure as Failure, StrictFileReadOutcome as Outcome, StrictFileReadSpec};
use std::{fs::File, io::Read, path::Path};

pub(crate) fn write_response(output: &mut impl std::io::Write, response: &smolvm_protocol::AgentResponse) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(response)?;
    output.write_all(&(bytes.len() as u32).to_be_bytes())?;
    output.write_all(&bytes)?;
    output.flush()
}

fn rejected(reason: Failure) -> Outcome { Outcome::Rejected { reason } }

fn open_failure(error: std::io::Error) -> Outcome {
    match error.raw_os_error() {
        Some(libc::ENOENT) => Outcome::Missing,
        Some(libc::ELOOP | libc::EXDEV | libc::ENOTDIR | libc::ENAMETOOLONG | libc::EAGAIN) => rejected(Failure::UnsafePath),
        _ => rejected(Failure::Io),
    }
}

#[cfg(target_os = "linux")]
fn open_beneath(namespace: &File, root: &str, path: &str) -> std::io::Result<File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    #[repr(C)]
    struct OpenHow { flags: u64, mode: u64, resolve: u64 }
    fn beneath(parent: &File, path: &[u8], flags: i32) -> std::io::Result<File> {
        let path = std::ffi::CString::new(path).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        let how = OpenHow { flags: flags as u64, mode: 0, resolve: 0x08 | 0x04 | 0x02 };
        // SAFETY: the owned directory FD and both initialized arguments outlive the syscall.
        let fd = unsafe { libc::syscall(libc::SYS_openat2, parent.as_raw_fd(), path.as_ptr(), &how, std::mem::size_of::<OpenHow>()) };
        if fd < 0 { return Err(std::io::Error::last_os_error()); }
        // SAFETY: successful openat2 returned a fresh exclusively owned descriptor.
        Ok(unsafe { File::from_raw_fd(fd as i32) })
    }
    let root = if root == "/" { namespace.try_clone()? } else { beneath(namespace, root[1..].as_bytes(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)? };
    beneath(&root, path.as_bytes(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC)
}

#[cfg(not(target_os = "linux"))]
fn open_beneath(_namespace: &File, _root: &str, _path: &str) -> std::io::Result<File> { Err(std::io::Error::from_raw_os_error(libc::ENOSYS)) }

#[cfg(unix)]
fn identity(meta: &std::fs::Metadata) -> (u64, u64, u64, u32, i64, i64, i64, i64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino(), meta.len(), meta.mode(), meta.mtime(), meta.mtime_nsec(), meta.ctime(), meta.ctime_nsec())
}

pub(crate) fn read_at(namespace_root: &Path, spec: &StrictFileReadSpec, chunk: impl FnMut(&[u8]) -> std::io::Result<()>) -> std::io::Result<Outcome> {
    if let Err(reason) = spec.validate() { return Ok(rejected(reason)); }
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new(); options.read(true).custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let system = options.open("/")?;
    let namespace = if namespace_root == Path::new("/") { system } else {
        let root = namespace_root.to_str().and_then(|path| path.strip_prefix('/')).ok_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        match open_beneath(&system, "/", root) { Ok(file) => file, Err(error) => return Ok(open_failure(error)) }
    };
    read_from(&namespace, spec, chunk)
}

pub(crate) fn read_from(namespace: &File, spec: &StrictFileReadSpec, mut chunk: impl FnMut(&[u8]) -> std::io::Result<()>) -> std::io::Result<Outcome> {
    use sha2::{Digest, Sha256};
    if let Err(reason) = spec.validate() { return Ok(rejected(reason)); }
    let mut file = match open_beneath(namespace, &spec.root, &spec.path) {
        Ok(file) => file, Err(error) => return Ok(open_failure(error)),
    };
    let before = match file.metadata() { Ok(meta) => meta, Err(_) => return Ok(rejected(Failure::Io)) };
    if !before.is_file() { return Ok(rejected(Failure::NotRegular)); }
    if before.len() > spec.max_bytes { return Ok(rejected(Failure::TooLarge)); }
    let mut data = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    let mut digest = Sha256::new();
    loop {
        let available = ((spec.max_bytes - total + 1).min(data.len() as u64)) as usize;
        let count = match file.read(&mut data[..available]) {
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Ok(rejected(Failure::Io)),
        };
        if count == 0 { break; }
        if count as u64 > spec.max_bytes - total { return Ok(rejected(Failure::TooLarge)); }
        digest.update(&data[..count]);
        chunk(&data[..count])?;
        total += count as u64;
    }
    let after = match file.metadata() { Ok(meta) => meta, Err(_) => return Ok(rejected(Failure::Io)) };
    if identity(&before) != identity(&after) || total != before.len() { return Ok(rejected(Failure::Io)); }
    use std::os::unix::fs::PermissionsExt;
    Ok(Outcome::File { byte_length: total, sha256: format!("sha256:{:x}", digest.finalize()), mode: after.permissions().mode() & 0o777 })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    fn spec(root: &Path, path: &str, max_bytes: u64) -> StrictFileReadSpec { StrictFileReadSpec { root: root.to_str().unwrap().into(), path: path.into(), max_bytes } }
    fn collect(spec: &StrictFileReadSpec) -> (Outcome, Vec<u8>) {
        let mut bytes = Vec::new();
        let outcome = read_at(Path::new("/"), spec, |chunk| { bytes.extend_from_slice(chunk); Ok(()) }).unwrap();
        (outcome, bytes)
    }
    #[test]
    fn strict_read_refuses_regular_symlinks_and_symlink_parents() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("workspace"); std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("file"), b"valid").unwrap();
        std::fs::write(directory.path().join("outside"), b"secret").unwrap();
        std::os::unix::fs::symlink("file", root.join("link")).unwrap();
        std::os::unix::fs::symlink("../outside", root.join("escape")).unwrap();
        std::os::unix::fs::symlink(directory.path(), root.join("parent")).unwrap();
        for path in ["link", "escape", "parent/outside"] {
            assert_eq!(collect(&spec(&root, path, 100)).0, rejected(Failure::UnsafePath), "{path}");
        }
        assert_eq!(collect(&spec(&root, "missing", 100)).0, Outcome::Missing);
        assert_eq!(collect(&spec(&root, "file", 4)).0, rejected(Failure::TooLarge));
        assert_eq!(collect(&spec(&root, "file", 5)).1, b"valid");
    }
    #[test]
    fn strict_read_rejects_special_files_and_invalid_paths_without_blocking() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let fifo = std::ffi::CString::new(root.join("fifo").to_str().unwrap()).unwrap();
        // SAFETY: the path is NUL terminated and the mode contains only permissions.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(collect(&spec(root, "fifo", 100)).0, rejected(Failure::NotRegular));
        assert_eq!(collect(&spec(Path::new("/"), "dev/null", 100)).0, rejected(Failure::NotRegular));
        std::fs::create_dir(root.join("directory")).unwrap();
        assert_eq!(collect(&spec(root, "directory", 100)).0, rejected(Failure::NotRegular));
        for path in ["../outside", "/etc/passwd", "a/../b", "a/./b", "a//b", "", "file/"] {
            assert_eq!(collect(&spec(root, path, 100)).0, rejected(Failure::UnsafePath), "{path}");
        }
        std::fs::write(root.join("file"), b"x").unwrap();
        assert!(matches!(collect(&spec(root, "file", smolvm_protocol::STRICT_FILE_READ_MAX_BYTES)).0, Outcome::File { byte_length: 1, .. }));
        assert_eq!(collect(&spec(root, "file", smolvm_protocol::STRICT_FILE_READ_MAX_BYTES + 1)).0, rejected(Failure::TooLarge));
    }

    #[test]
    fn strict_read_streams_fixed_chunks_and_refuses_changed_inode() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("file");
        let bytes = vec![0xab; 64 * 1024 + 1]; std::fs::write(&path, &bytes).unwrap();
        let mut chunks = Vec::new();
        let outcome = read_at(Path::new("/"), &spec(directory.path(), "file", bytes.len() as u64), |chunk| { chunks.push(chunk.len()); Ok(()) }).unwrap();
        assert_eq!(chunks, [64 * 1024, 1]);
        assert!(matches!(outcome, Outcome::File { byte_length: 65537, .. }));
        let mut changed = false;
        let outcome = read_at(Path::new("/"), &spec(directory.path(), "file", bytes.len() as u64), |_| {
            if !changed { changed = true; std::fs::write(&path, b"changed")?; } Ok(())
        }).unwrap();
        assert_eq!(outcome, rejected(Failure::Io));
    }

    #[test]
    fn renamed_directory_cannot_redirect_resolution_outside_root() {
        use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
        let directory = tempfile::tempdir().unwrap(); let root = directory.path().join("root");
        std::fs::create_dir(&root).unwrap(); std::fs::create_dir(root.join("parent")).unwrap();
        std::fs::write(root.join("parent/file"), b"inside").unwrap();
        let outside = directory.path().join("outside"); std::fs::create_dir(&outside).unwrap(); std::fs::write(outside.join("file"), b"secret").unwrap();
        let stop = Arc::new(AtomicBool::new(false)); let signal = stop.clone(); let moved = root.clone();
        let writer = std::thread::spawn(move || {
            while !signal.load(Ordering::Relaxed) {
                std::fs::rename(moved.join("parent"), moved.join("held")).unwrap();
                std::os::unix::fs::symlink(&outside, moved.join("parent")).unwrap();
                std::fs::remove_file(moved.join("parent")).unwrap();
                std::fs::rename(moved.join("held"), moved.join("parent")).unwrap();
            }
        });
        for _ in 0..500 {
            let (outcome, bytes) = collect(&spec(&root, "parent/file", 100));
            match outcome { Outcome::File { .. } => assert_eq!(bytes, b"inside"), Outcome::Missing | Outcome::Rejected { reason: Failure::UnsafePath } => {}, other => panic!("unexpected {other:?}") }
        }
        stop.store(true, Ordering::Relaxed); writer.join().unwrap();
    }

}
