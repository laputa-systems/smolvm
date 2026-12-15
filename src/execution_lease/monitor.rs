use super::{clock, state::{AdmissionDenied, Challenge, Lease, StopReason}};
use std::{io::{self, Read, Write}, os::{fd::{AsRawFd, FromRawFd}, unix::net::UnixStream}, sync::{Arc, Mutex, OnceLock}, time::Duration};

static CURRENT: OnceLock<Arc<Guard>> = OnceLock::new();
const FRAME_LEN: usize = 72;

pub(crate) struct Guard { session: [u8; 16], lease: Mutex<Lease>, monitor: Mutex<Option<std::thread::JoinHandle<()>>> }

impl Guard {
    pub(crate) fn ensure_active(&self) {
        let result = self.decide(|lease, now| lease.admit(now, self.session));
        if let Err(reason) = result {
            self.terminal(match reason { AdmissionDenied::Stopped(reason) => reason, _ => StopReason::InvalidFrame });
        }
    }

    fn terminal(&self, reason: StopReason) -> ! {
        if let Ok(mut lease) = self.lease.lock() { lease.stop(reason); }
        unsafe { libc::_exit(125) }
    }

    fn decide<T>(&self, operation: impl FnOnce(&mut Lease, u64) -> T) -> T {
        let mut lease = self.lease.lock().unwrap();
        let now = match clock::now_ns() {
            Ok(now) => now,
            Err(_) => { lease.stop(StopReason::ClockFailed); unsafe { libc::_exit(125) } }
        };
        operation(&mut lease, now)
    }

    fn observe(&self) {
        let result = self.decide(|lease, now| lease.observe(now));
        if let Err(reason) = result { self.terminal(reason); }
    }

    pub(crate) unsafe extern "C" fn admit(opaque: *const libc::c_void, session: *const u8, deadline: *mut u64) -> i32 {
        if opaque.is_null() || session.is_null() || deadline.is_null() { return -libc::EINVAL; }
        let guard = unsafe { &*opaque.cast::<Guard>() };
        let session: [u8; 16] = unsafe { std::slice::from_raw_parts(session, 16) }.try_into().unwrap();
        let result = guard.decide(|lease, now| lease.admit(now, session));
        match result {
            Ok(value) => { unsafe { *deadline = value; } 0 }
            Err(AdmissionDenied::Stopped(reason)) => guard.terminal(reason),
            Err(_) => -libc::EACCES,
        }
    }
}

pub(crate) fn current() -> Option<&'static Arc<Guard>> { CURRENT.get() }

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    Ok(bytes)
}

fn frame(challenge: Challenge) -> [u8; FRAME_LEN] {
    let mut bytes = [0; FRAME_LEN];
    bytes[..4].copy_from_slice(b"NFL1");
    bytes[4] = 1;
    bytes[8..24].copy_from_slice(&challenge.session);
    bytes[24..32].copy_from_slice(&challenge.sequence.to_le_bytes());
    bytes[32..64].copy_from_slice(&challenge.token);
    bytes[64..72].copy_from_slice(&challenge.deadline_ns.to_le_bytes());
    bytes
}

fn response(bytes: [u8; FRAME_LEN]) -> Option<(u8, Challenge)> {
    if &bytes[..4] != b"NFL1" || bytes[5..8] != [0; 3] || !matches!(bytes[4], 2 | 3) { return None; }
    Some((bytes[4], Challenge {
        session: bytes[8..24].try_into().ok()?, sequence: u64::from_le_bytes(bytes[24..32].try_into().ok()?),
        token: bytes[32..64].try_into().ok()?, deadline_ns: u64::from_le_bytes(bytes[64..72].try_into().ok()?),
    }))
}

pub(crate) fn install_from_environment() -> io::Result<Option<Arc<Guard>>> {
    let window = std::env::var_os("SMOLVM_EXECUTION_WINDOW_MS");
    let limit = std::env::var_os("SMOLVM_EXECUTION_LIMIT_MS");
    std::env::remove_var("SMOLVM_EXECUTION_WINDOW_MS");
    std::env::remove_var("SMOLVM_EXECUTION_LIMIT_MS");
    let (window, limit) = match (window, limit) {
        (None, None) => return Ok(None),
        (Some(window), Some(limit)) => (window, limit),
        _ => return Err(io::Error::other("incomplete execution lease configuration")),
    };
    let parse = |value: std::ffi::OsString| value.to_str().and_then(|s| s.parse::<u64>().ok()).ok_or_else(|| io::Error::other("invalid execution lease duration"));
    let (lease, first) = Lease::new(clock::now_ns()?, parse(window)?, parse(limit)?, random()?, random()?).ok_or_else(|| io::Error::other("invalid execution lease bounds"))?;
    let mut socket_type: libc::c_int = 0;
    let mut size = std::mem::size_of_val(&socket_type) as libc::socklen_t;
    if unsafe { libc::getsockopt(3, libc::SOL_SOCKET, libc::SO_TYPE, (&mut socket_type as *mut libc::c_int).cast(), &mut size) } != 0 || socket_type != libc::SOCK_STREAM {
        return Err(io::Error::other("execution lease requires a private connected stream on fd 3"));
    }
    let stream = unsafe { UnixStream::from_raw_fd(3) };
    stream.peer_addr()?;
    stream.set_nonblocking(true)?;
    let guard = Arc::new(Guard { session: first.session, lease: Mutex::new(lease), monitor: Mutex::new(None) });
    CURRENT.set(guard.clone()).map_err(|_| io::Error::other("execution lease already installed"))?;
    let monitor = guard.clone();
    let handle = std::thread::Builder::new().name("execution lease".into()).spawn(move || {
        let _: Result<(), _> = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            #[cfg(test)]
            if std::env::var_os("SMOLVM_EXECUTION_MONITOR_TEST_PANIC").is_some() { panic!("injected monitor failure"); }
            run(monitor.clone(), stream, first)
        }));
        monitor.terminal(StopReason::InvalidFrame);
    })?;
    *guard.monitor.lock().unwrap() = Some(handle);
    loop {
        let result = guard.decide(|lease, now| lease.admit(now, first.session));
        match result {
            Ok(_) => return Ok(Some(guard)),
            Err(AdmissionDenied::Unacknowledged) => std::thread::sleep(Duration::from_millis(1)),
            Err(AdmissionDenied::Stopped(reason)) => guard.terminal(reason),
            Err(_) => guard.terminal(StopReason::InvalidFrame),
        }
    }
}

fn run(guard: Arc<Guard>, mut stream: UnixStream, first: Challenge) -> ! {
    let mut output = Some((frame(first), 0));
    let mut input = [0; FRAME_LEN];
    let mut filled = 0;
    loop {
        guard.observe();
        if output.is_none() {
            let token = random().unwrap_or_else(|_| guard.terminal(StopReason::InvalidFrame));
            let result = guard.decide(|lease, now| lease.issue(now, token));
            match result {
                Ok(Some(challenge)) => output = Some((frame(challenge), 0)),
                Ok(None) => {},
                Err(reason) => guard.terminal(reason),
            }
        }
        if let Some((bytes, offset)) = output.as_mut() {
            match stream.write(&bytes[*offset..]) {
                Ok(0) => guard.terminal(StopReason::Disconnected),
                Ok(count) => { *offset += count; if *offset == FRAME_LEN { output = None; } },
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {},
                Err(_) => guard.terminal(StopReason::Disconnected),
            }
        }
        guard.observe();
        match stream.read(&mut input[filled..]) {
            Ok(0) => guard.terminal(StopReason::Disconnected),
            Ok(count) => {
                filled += count;
                if filled == FRAME_LEN {
                    guard.observe();
                    let Some((kind, challenge)) = response(input) else { guard.terminal(StopReason::InvalidFrame); };
                    if kind == 3 { guard.terminal(StopReason::Revoked); }
                    let result = guard.decide(|lease, now| lease.acknowledge(now, challenge));
                    if let Err(reason) = result { guard.terminal(reason); }
                    filled = 0;
                }
            },
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {},
            Err(_) => guard.terminal(StopReason::Disconnected),
        }
        let mut poll = libc::pollfd { fd: stream.as_raw_fd(), events: libc::POLLIN | if output.is_some() { libc::POLLOUT } else { 0 }, revents: 0 };
        if unsafe { libc::poll(&mut poll, 1, Duration::from_millis(5).as_millis() as i32) } < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            guard.terminal(StopReason::Disconnected);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::process::CommandExt, process::{Child, Command, Stdio}, time::Instant};

    struct OwnedMonitor { child: Child, stream: UnixStream }

    impl OwnedMonitor {
        fn spawn() -> Self { Self::spawn_with_panic(false) }
        fn spawn_with_panic(panic: bool) -> Self {
            let (stream, child_stream) = UnixStream::pair().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let parent_fd = stream.as_raw_fd();
            let child_fd = child_stream.as_raw_fd();
            let mut command = Command::new(std::env::current_exe().unwrap());
            command.args(["--ignored", "--exact", "execution_lease::monitor::tests::owned_monitor_child"])
                .env("SMOLVM_EXECUTION_WINDOW_MS", "1000")
                .env("SMOLVM_EXECUTION_LIMIT_MS", "3000")
                .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::inherit());
            if panic { command.env("SMOLVM_EXECUTION_MONITOR_TEST_PANIC", "1"); }
            unsafe {
                command.pre_exec(move || {
                    if child_fd != 3 && libc::dup2(child_fd, 3) < 0 { return Err(io::Error::last_os_error()); }
                    if libc::fcntl(3, libc::F_SETFD, 0) < 0 { return Err(io::Error::last_os_error()); }
                    if parent_fd != 3 { libc::close(parent_fd); }
                    if child_fd != 3 { libc::close(child_fd); }
                    Ok(())
                });
            }
            let child = command.spawn().unwrap();
            drop(child_stream);
            Self { child, stream }
        }
        fn challenge(&mut self) -> [u8; FRAME_LEN] {
            let mut bytes = [0; FRAME_LEN];
            self.stream.read_exact(&mut bytes).unwrap();
            assert_eq!(&bytes[..4], b"NFL1");
            assert_eq!(bytes[4], 1);
            bytes
        }
        fn acknowledge(&mut self, mut bytes: [u8; FRAME_LEN]) {
            bytes[4] = 2;
            self.stream.write_all(&bytes).unwrap();
        }
        fn stopped(&mut self) {
            let deadline = Instant::now() + Duration::from_secs(4);
            loop {
                if let Some(status) = self.child.try_wait().unwrap() { assert_eq!(status.code(), Some(125)); return; }
                assert!(Instant::now() < deadline, "native monitor did not stop its exact process");
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
    impl Drop for OwnedMonitor {
        fn drop(&mut self) {
            if self.child.try_wait().unwrap().is_none() { let _ = self.child.kill(); let _ = self.child.wait(); }
        }
    }

    #[test]
    #[ignore]
    fn owned_monitor_child() {
        let _guard = install_from_environment().unwrap().unwrap();
        loop { std::thread::park_timeout(Duration::from_secs(60)); }
    }

    #[test]
    fn malformed_and_duplicate_wire_frames_stop_the_owned_process() {
        let mut malformed = OwnedMonitor::spawn();
        let mut first = malformed.challenge();
        first[0] = 0;
        malformed.stream.write_all(&first).unwrap();
        malformed.stopped();
        let mut duplicate = OwnedMonitor::spawn();
        let first = duplicate.challenge();
        duplicate.acknowledge(first);
        duplicate.acknowledge(first);
        duplicate.stopped();
    }

    #[test]
    fn unexpected_monitor_panic_stops_its_owned_process() {
        OwnedMonitor::spawn_with_panic(true).stopped();
    }

    #[test]
    fn owned_process_stops_on_runner_disconnect_stall_and_revoke() {
        let mut disconnected = OwnedMonitor::spawn();
        let first = disconnected.challenge();
        disconnected.acknowledge(first);
        disconnected.stream.shutdown(std::net::Shutdown::Both).unwrap();
        disconnected.stopped();

        let mut stalled = OwnedMonitor::spawn();
        let first = stalled.challenge();
        stalled.acknowledge(first);
        stalled.stopped();

        let mut revoked = OwnedMonitor::spawn();
        let mut first = revoked.challenge();
        first[4] = 3;
        revoked.stream.write_all(&first).unwrap();
        revoked.stopped();
    }

    #[test]
    fn resumed_owned_process_rejects_buffered_acknowledgement_after_expiry() {
        let mut owned = OwnedMonitor::spawn();
        let first = owned.challenge();
        owned.acknowledge(first);
        let next = owned.challenge();
        assert_eq!(unsafe { libc::kill(owned.child.id() as i32, libc::SIGSTOP) }, 0);
        std::thread::sleep(Duration::from_millis(1100));
        owned.acknowledge(next);
        assert_eq!(unsafe { libc::kill(owned.child.id() as i32, libc::SIGCONT) }, 0);
        owned.stopped();
    }
}
