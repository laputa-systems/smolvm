use super::{clock, LeaseError};
use crate::platform::uds::UdsStream;
use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

const UNGRANTED_ADMISSION_WAIT: Duration = Duration::from_secs(1);

#[derive(Debug)]
struct RequiredAdmission {
    control: PathBuf,
    session: [u8; 16],
    granted_until_ns: AtomicU64,
    read_timeout: Mutex<Option<Duration>>,
    write_timeout: Mutex<Option<Duration>>,
}

fn transport(error: io::Error) -> io::Error { io::Error::other(LeaseError::Transport(error)) }

impl RequiredAdmission {
    fn new(control: PathBuf, session: [u8; 16]) -> Self {
        Self { control, session, granted_until_ns: AtomicU64::new(0), read_timeout: Mutex::new(None), write_timeout: Mutex::new(None) }
    }

    fn lease_left(&self) -> io::Result<Duration> {
        let now = clock::now_ns().map_err(|error| io::Error::other(LeaseError::Clock(error)))?;
        Ok(Duration::from_nanos(self.granted_until_ns.load(Ordering::Acquire).saturating_sub(now)))
    }

    fn check(&self) -> io::Result<()> {
        let until = Instant::now() + self.lease_left()?.max(UNGRANTED_ADMISSION_WAIT);
        let left = || {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() { Err(transport(io::ErrorKind::TimedOut.into())) } else { Ok(left) }
        };
        let mut stream = UdsStream::connect_timeout(&self.control, left()?).map_err(transport)?;
        stream.set_write_timeout(Some(left()?))?;
        let request = format!("LEASE_ADMIT {}\n", hex::encode(self.session));
        stream.write_all(request.as_bytes()).map_err(transport)?;
        stream.set_read_timeout(Some(left()?))?;
        let mut response = Vec::with_capacity(64);
        let mut byte = [0];
        loop {
            if response.len() >= 64 { return Err(io::Error::other(LeaseError::InvalidResponse)); }
            if stream.read(&mut byte).map_err(transport)? != 1 {
                return Err(io::Error::other(LeaseError::InvalidResponse));
            }
            if byte[0] == b'\n' { break; }
            response.push(byte[0]);
        }
        let text = std::str::from_utf8(&response).map_err(|_| io::Error::other(LeaseError::InvalidResponse))?;
        let deadline = text.strip_prefix("OK LEASE ").and_then(|text| text.parse::<u64>().ok())
            .ok_or_else(|| io::Error::other(LeaseError::Denied))?;
        let now = clock::now_ns().map_err(|error| io::Error::other(LeaseError::Clock(error)))?;
        if now >= deadline { return Err(io::Error::other(LeaseError::Denied)); }
        self.granted_until_ns.fetch_max(deadline, Ordering::AcqRel);
        Ok(())
    }
}

#[cfg(unix)]
fn nonblocking(stream: &UdsStream) -> io::Result<bool> {
    // SAFETY: F_GETFL only reads the status flags of a descriptor this stream owns for the call.
    let flags = unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(stream), libc::F_GETFL) };
    if flags < 0 { return Err(io::Error::last_os_error()); }
    Ok(flags & libc::O_NONBLOCK != 0)
}

#[cfg(not(unix))]
fn nonblocking(_: &UdsStream) -> io::Result<bool> { Ok(false) }

#[derive(Clone, Copy)]
enum Direction { Read, Write }

#[derive(Debug)]
pub(crate) struct AgentStream { inner: UdsStream, required: Option<Arc<RequiredAdmission>> }

impl AgentStream {
    pub(crate) fn required_connect(path: &Path, session: [u8; 16]) -> io::Result<Self> {
        let control = path.parent().ok_or_else(|| io::Error::other("missing VM directory"))?.join("control.sock");
        let required = Arc::new(RequiredAdmission::new(control, session));
        required.check()?;
        Ok(Self { inner: UdsStream::connect_timeout(path, Duration::from_millis(1000))?, required: Some(required) })
    }
    pub(crate) fn try_clone_unguarded(&self) -> io::Result<UdsStream> {
        if self.required.is_some() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, LeaseError::Denied));
        }
        self.inner.try_clone()
    }

    pub(crate) fn try_clone(&self) -> io::Result<Self> {
        Ok(Self { inner: self.inner.try_clone()?, required: self.required.clone() })
    }
    pub(crate) fn pair() -> io::Result<(Self, Self)> {
        let (a, b) = UdsStream::pair()?;
        Ok((Self { inner: a, required: None }, Self { inner: b, required: None }))
    }
    #[cfg(test)]
    pub(crate) fn into_raw(self) -> UdsStream { self.inner }

    pub(crate) fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match &self.required {
            Some(required) => { *required.read_timeout.lock().unwrap() = timeout; Ok(()) }
            None => self.inner.set_read_timeout(timeout),
        }
    }
    pub(crate) fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match &self.required {
            Some(required) => { *required.write_timeout.lock().unwrap() = timeout; Ok(()) }
            None => self.inner.set_write_timeout(timeout),
        }
    }
    pub(crate) fn read_timeout(&self) -> io::Result<Option<Duration>> {
        match &self.required {
            Some(required) => Ok(*required.read_timeout.lock().unwrap()),
            None => self.inner.read_timeout(),
        }
    }

    fn within_lease<T>(&self, direction: Direction, mut operation: impl FnMut(&UdsStream) -> io::Result<T>) -> io::Result<T> {
        let Some(required) = &self.required else { return operation(&self.inner) };
        if nonblocking(&self.inner)? {
            if let Direction::Write = direction { required.check()?; }
            return operation(&self.inner);
        }
        let caller = match direction {
            Direction::Read => *required.read_timeout.lock().unwrap(),
            Direction::Write => *required.write_timeout.lock().unwrap(),
        };
        let started = Instant::now();
        loop {
            let mut lease = required.lease_left()?;
            if lease.is_zero() || matches!(direction, Direction::Write) {
                required.check()?;
                lease = required.lease_left()?;
            }
            let wait = match caller {
                Some(limit) => limit.saturating_sub(started.elapsed()).min(lease),
                None => lease,
            };
            if wait.is_zero() {
                if caller.is_some_and(|limit| started.elapsed() >= limit) {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                continue;
            }
            match direction {
                Direction::Read => self.inner.set_read_timeout(Some(wait))?,
                Direction::Write => self.inner.set_write_timeout(Some(wait))?,
            }
            match operation(&self.inner) {
                Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
                    && !caller.is_some_and(|limit| started.elapsed() >= limit) => {}
                result => return result,
            }
        }
    }
}

impl std::ops::Deref for AgentStream {
    type Target = UdsStream;
    fn deref(&self) -> &UdsStream { &self.inner }
}
#[cfg(unix)]
impl std::os::fd::AsRawFd for AgentStream {
    fn as_raw_fd(&self) -> std::os::fd::RawFd { std::os::fd::AsRawFd::as_raw_fd(&self.inner) }
}
impl Read for AgentStream { fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> { (&*self).read(bytes) } }
impl Read for &AgentStream {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> { self.within_lease(Direction::Read, |mut inner| inner.read(bytes)) }
}
impl Write for AgentStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> { (&*self).write(bytes) }
    fn flush(&mut self) -> io::Result<()> { (&self.inner).flush() }
}
impl Write for &AgentStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> { self.within_lease(Direction::Write, |mut inner| inner.write(bytes)) }
    fn flush(&mut self) -> io::Result<()> { (&self.inner).flush() }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn cloned_stream_rechecks_authority_before_guest_bytes_are_written() {
        let directory = tempfile::tempdir().unwrap();
        let control = UnixListener::bind(directory.path().join("control.sock")).unwrap();
        let agent = UnixListener::bind(directory.path().join("agent.sock")).unwrap();
        let server = std::thread::spawn(move || {
            for first in [true, false] {
                let (mut stream, _) = control.accept().unwrap();
                let mut request = [0; 45];
                stream.read_exact(&mut request).unwrap();
                let deadline = if first { clock::now_ns().unwrap() + 1_000_000_000 } else { 0 };
                writeln!(stream, "OK LEASE {deadline}").unwrap();
            }
        });
        let original = AgentStream::required_connect(&directory.path().join("agent.sock"), [1; 16]).unwrap();
        let (mut peer, _) = agent.accept().unwrap();
        peer.set_nonblocking(true).unwrap();
        let mut clone = original.try_clone().unwrap();
        assert!(clone.write_all(b"forbidden guest command").is_err());
        let mut byte = [0];
        assert_eq!(peer.read(&mut byte).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        server.join().unwrap();
    }

    #[test]
    fn expired_native_grant_denies_before_any_agent_connection() {
        let directory = tempfile::tempdir().unwrap();
        let control = UnixListener::bind(directory.path().join("control.sock")).unwrap();
        let agent = UnixListener::bind(directory.path().join("agent.sock")).unwrap();
        agent.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = control.accept().unwrap();
            let mut request = [0; 45];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(&request[..12], b"LEASE_ADMIT ");
            stream.write_all(b"OK LEASE 0\n").unwrap();
        });
        let error = AgentStream::required_connect(&directory.path().join("agent.sock"), [1; 16]).unwrap_err();
        assert!(matches!(error.get_ref().and_then(|source| source.downcast_ref::<LeaseError>()), Some(LeaseError::Denied)));
        assert_eq!(agent.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        server.join().unwrap();
    }

    #[test]
    fn slow_admission_answer_within_the_granted_lease_is_accepted() {
        let directory = tempfile::tempdir().unwrap();
        let control = UnixListener::bind(directory.path().join("control.sock")).unwrap();
        let agent = UnixListener::bind(directory.path().join("agent.sock")).unwrap();
        let server = std::thread::spawn(move || {
            for delay in [Duration::ZERO, Duration::from_millis(1500)] {
                let (mut stream, _) = control.accept().unwrap();
                let mut request = [0; 45];
                stream.read_exact(&mut request).unwrap();
                std::thread::sleep(delay);
                writeln!(stream, "OK LEASE {}", clock::now_ns().unwrap() + 10_000_000_000).unwrap();
            }
        });
        let mut stream = AgentStream::required_connect(&directory.path().join("agent.sock"), [1; 16]).unwrap();
        let (mut peer, _) = agent.accept().unwrap();
        stream.write_all(b"x").unwrap();
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"x");
        server.join().unwrap();
    }

    #[test]
    fn guarded_read_ends_when_native_authority_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let control = UnixListener::bind(directory.path().join("control.sock")).unwrap();
        let agent = UnixListener::bind(directory.path().join("agent.sock")).unwrap();
        let server = std::thread::spawn(move || {
            for first in [true, false] {
                let (mut stream, _) = control.accept().unwrap();
                let mut request = [0; 45];
                stream.read_exact(&mut request).unwrap();
                let deadline = if first { clock::now_ns().unwrap() + 300_000_000 } else { 0 };
                writeln!(stream, "OK LEASE {deadline}").unwrap();
            }
        });
        let mut stream = AgentStream::required_connect(&directory.path().join("agent.sock"), [1; 16]).unwrap();
        let (_peer, _) = agent.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let started = Instant::now();
        let error = stream.read(&mut [0]).unwrap_err();
        assert!(matches!(error.get_ref().and_then(|source| source.downcast_ref::<LeaseError>()), Some(LeaseError::Denied)));
        assert!(started.elapsed() < Duration::from_secs(10));
        server.join().unwrap();
    }
}

impl From<UdsStream> for AgentStream {
    fn from(inner: UdsStream) -> Self { Self { inner, required: None } }
}
