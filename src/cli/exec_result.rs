use super::machine::ExecCmd;
use sha2::{Digest, Sha256};
use smolvm::{Error, Result};
use std::io::Write;

const MAX_WITNESS_BYTES: usize = 4096;

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Witness<'a> {
    version: u8,
    request_id: &'a str,
    machine_name: &'a str,
    invocation_digest: &'a str,
    exit_code: i32,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct WitnessV2<'a> {
    version: u8,
    request_id: &'a str,
    machine_name: &'a str,
    invocation_digest: &'a str,
    outcome: smolvm_protocol::ExecutionOutcome,
}

pub(super) struct ExecResult {
    request: String,
    machine: String,
    digest: String,
    output: std::fs::File,
    version: u8,
}

fn invalid(reason: &str) -> Error { Error::config("execution result", reason) }

pub(super) fn canonical_request(request: &str) -> bool {
    request.len() == 36 && request.bytes().enumerate().all(|(index, byte)| {
        if [8, 13, 18, 23].contains(&index) { byte == b'-' }
        else { byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte) }
    })
}

fn invocation_digest(command: &ExecCmd) -> Result<String> {
    let mut env = Vec::new();
    for value in &command.env {
        let (key, value) = value.split_once('=').ok_or_else(|| invalid("env requires KEY=VALUE"))?;
        if key.is_empty() || !key.bytes().enumerate().all(|(index, byte)| byte == b'_' || byte.is_ascii_alphabetic() || (index != 0 && byte.is_ascii_digit())) {
            return Err(invalid("env keys must be ASCII identifiers"));
        }
        env.push((key, value));
    }
    env.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    if env.windows(2).any(|pair| pair[0].0 == pair[1].0) { return Err(invalid("duplicate env keys")); }
    let timeout = command.timeout.map(|duration| duration.as_millis());
    if timeout.is_some_and(|value| value > 9_007_199_254_740_991) { return Err(invalid("timeout exceeds exact JSON integer range")); }
    let bytes = serde_json::to_vec(&("native-exec-v1", &command.command, env, &command.workdir, &command.user, timeout))
        .map_err(|error| Error::Io(std::io::Error::other(error)))?;
    Ok(format!("sha256:{:x}", Sha256::digest(bytes)))
}

fn encode(request: &str, machine: &str, digest: &str, exit: i32) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(&Witness { version: 1, request_id: request, machine_name: machine, invocation_digest: digest, exit_code: exit })
        .map_err(|error| Error::Io(std::io::Error::other(error)))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_WITNESS_BYTES { return Err(invalid("witness exceeds 4096 bytes")); }
    Ok(bytes)
}

fn encode_v2(
    request: &str,
    machine: &str,
    digest: &str,
    outcome: smolvm_protocol::ExecutionOutcome,
) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(&WitnessV2 {
        version: 2,
        request_id: request,
        machine_name: machine,
        invocation_digest: digest,
        outcome,
    })
    .map_err(|error| Error::Io(std::io::Error::other(error)))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_WITNESS_BYTES {
        return Err(invalid("witness exceeds 4096 bytes"));
    }
    Ok(bytes)
}

fn publish<W: Write, O: Write, E: Write>(result: &mut W, stdout: &mut O, stderr: &mut E, out: &[u8], err: &[u8], witness: &[u8]) -> std::io::Result<()> {
    stdout.write_all(out)?;
    stdout.flush()?;
    stderr.write_all(err)?;
    stderr.flush()?;
    result.write_all(witness)?;
    result.flush()
}

pub(super) fn open_result_fd(fd: i32) -> Result<std::fs::File> {
    if fd != 4 { return Err(invalid("requires result-fd 4")); }
    #[cfg(unix)]
    {
    use std::os::fd::FromRawFd;
    let stat = |number| -> Result<libc::stat> {
        let mut value = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstat(number, value.as_mut_ptr()) } < 0 { return Err(std::io::Error::last_os_error().into()); }
        Ok(unsafe { value.assume_init() })
    };
    let channel = stat(fd)?;
    if ![libc::S_IFIFO, libc::S_IFSOCK].contains(&(channel.st_mode & libc::S_IFMT)) { return Err(invalid("result-fd must be a private pipe or stream socket")); }
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || flags & libc::O_ACCMODE == libc::O_RDONLY { return Err(invalid("result-fd is not writable")); }
    for other in [1, 2] {
        let other = stat(other)?;
        if channel.st_dev == other.st_dev && channel.st_ino == other.st_ino { return Err(invalid("result-fd must be distinct from stdout and stderr")); }
    }
    if channel.st_mode & libc::S_IFMT == libc::S_IFSOCK {
        let mut kind: libc::c_int = 0;
        let mut size = std::mem::size_of_val(&kind) as libc::socklen_t;
        if unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_TYPE, (&mut kind as *mut libc::c_int).cast(), &mut size) } < 0 || kind != libc::SOCK_STREAM { return Err(invalid("result-fd is not a stream socket")); }
    }
    let output = unsafe { std::fs::File::from_raw_fd(fd) };
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 { return Err(std::io::Error::last_os_error().into()); }
    Ok(output)
    }
    #[cfg(not(unix))]
    Err(invalid("result-fd requires Unix descriptor inheritance"))
}

impl ExecResult {
    pub(super) fn prepare(command: &ExecCmd) -> Result<Option<Self>> {
        let (request, fd) = match (&command.execution_request, command.result_fd) {
            (None, None) => return Ok(None),
            (Some(request), Some(fd)) => (request, fd),
            _ => return Err(invalid("execution-request and result-fd are required together")),
        };
        if command.execution_session.is_none() || command.interactive || command.tty || command.stream || command.detach {
            return Err(invalid("witness requires buffered noninteractive required-session exec"));
        }
        if !command.secret_env.is_empty() || !command.secret_file.is_empty() || !command.secret_keychain.is_empty() {
            return Err(invalid("witness mode requires explicit env flags rather than ad-hoc secret flags"));
        }
        if fd != 4 || !canonical_request(request) { return Err(invalid("requires result-fd 4 and a canonical lowercase UUID")); }
        let version = command.result_version.unwrap_or(1);
        if version != 1 && version != 2 { return Err(invalid("result version must be 1 or 2")); }
        let machine = super::vm_common::vm_label(&command.name);
        let digest = invocation_digest(command)?;
        if version == 1 {
            encode(request, &machine, &digest, i32::MIN)?;
        } else {
            encode_v2(
                request,
                &machine,
                &digest,
                smolvm_protocol::ExecutionOutcome::TimedOut,
            )?;
        }
        let output = open_result_fd(fd)?;
        Ok(Some(Self { request: request.clone(), machine, digest, output, version }))
    }

    pub(super) fn finish(&mut self, exit: i32, out: &[u8], err: &[u8]) -> Result<()> {
        if self.version != 1 { return Err(invalid("version 2 requires a typed execution outcome")); }
        let bytes = encode(&self.request, &self.machine, &self.digest, exit)?;
        publish(&mut self.output, &mut std::io::stdout().lock(), &mut std::io::stderr().lock(), out, err, &bytes)?;
        Ok(())
    }

    pub(super) fn finish_outcome(
        &mut self,
        outcome: smolvm_protocol::ExecutionOutcome,
        out: &[u8],
        err: &[u8],
    ) -> Result<()> {
        if self.version != 2 { return Err(invalid("typed outcome requires result version 2")); }
        let bytes = encode_v2(&self.request, &self.machine, &self.digest, outcome)?;
        publish(&mut self.output, &mut std::io::stdout().lock(), &mut std::io::stderr().lock(), out, err, &bytes)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn command() -> ExecCmd {
        ExecCmd {
            scratch_id: None,
            scratch_plan_digest: None,
            interactive_protocol: None,
            execution_request: None, result_fd: None, execution_session: Some("11".repeat(16)),
            result_version: None,
            command: vec!["/bin/sh".into(), "雪\u{2028}\u{2029}".into()], name: Some("runner".into()),
            workdir: Some("/workspace".into()), user: None, env: vec!["Z=line\n\"\\".into(), "A=café".into()],
            secret_env: vec![], secret_file: vec![], secret_keychain: vec![], timeout: Some(Duration::from_millis(1500)),
            interactive: false, tty: false, stream: false, detach: false,
        }
    }

    #[test]
    fn invocation_digest_matches_node_json_stringify_unicode_vector() {
        assert_eq!(invocation_digest(&command()).unwrap(), "sha256:78bf4ab608ee9d2a6900a8c0f9ba6f811871c012a911ad558dc8efbffcbffd12");
        let mut other = command();
        other.env.reverse();
        assert_eq!(invocation_digest(&other).unwrap(), invocation_digest(&command()).unwrap());
        other.command.push("changed".into());
        assert_ne!(invocation_digest(&other).unwrap(), invocation_digest(&command()).unwrap());
    }

    #[test]
    fn typed_witness_distinguishes_authored_124_from_timeout() {
        let command = command();
        let digest = invocation_digest(&command).unwrap();
        let guest_exit = encode_v2(
            "01928b7a-1111-7000-8000-000000000001",
            "runner",
            &digest,
            smolvm_protocol::ExecutionOutcome::GuestExit { exit_code: 124 },
        )
        .unwrap();
        let timeout = encode_v2(
            "01928b7a-1111-7000-8000-000000000001",
            "runner",
            &digest,
            smolvm_protocol::ExecutionOutcome::TimedOut,
        )
        .unwrap();
        let guest_exit: serde_json::Value = serde_json::from_slice(&guest_exit).unwrap();
        let timeout: serde_json::Value = serde_json::from_slice(&timeout).unwrap();
        assert_eq!(guest_exit["version"], 2);
        assert_eq!(guest_exit["outcome"]["kind"], "guest_exit");
        assert_eq!(guest_exit["outcome"]["exitCode"], 124);
        assert_eq!(timeout["outcome"]["kind"], "timed_out");
        assert!(timeout["outcome"].get("exitCode").is_none());
        assert_eq!(guest_exit["invocationDigest"], timeout["invocationDigest"]);
    }

    #[test]
    fn ambiguous_env_and_unsupported_modes_fail_before_descriptor_or_agent_effects() {
        let mut duplicate = command(); duplicate.env.push("A=other".into());
        assert!(invocation_digest(&duplicate).is_err());
        duplicate.env = vec!["invalid".into()]; assert!(invocation_digest(&duplicate).is_err());
        for mode in ["interactive", "tty", "stream", "detach", "missing-session", "wrong-fd", "bad-request"] {
            let mut command = command();
            command.execution_request = Some("01928b7a-1111-7000-8000-000000000001".into()); command.result_fd = Some(4);
            match mode {
                "interactive" => command.interactive = true,
                "tty" => command.tty = true,
                "stream" => command.stream = true,
                "detach" => command.detach = true,
                "missing-session" => command.execution_session = None,
                "wrong-fd" => command.result_fd = Some(1),
                _ => command.execution_request = Some("not-a-request".into()),
            }
            assert!(matches!(ExecResult::prepare(&command), Err(Error::Config { .. })), "{mode}");
        }
    }

    struct FailedOutput { fail_flush: bool }
    impl Write for FailedOutput {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.fail_flush { Ok(bytes.len()) } else { Err(std::io::Error::other("output write failed")) }
        }
        fn flush(&mut self) -> std::io::Result<()> { Err(std::io::Error::other("output flush failed")) }
    }

    #[test]
    fn witness_is_absent_on_output_failure_and_follows_both_successful_flushes() {
        let bytes = encode("01928b7a-1111-7000-8000-000000000001", "runner", "sha256:fixed", 7).unwrap();
        for flush in [false, true] {
            let mut witness = Vec::new();
            assert!(publish(&mut witness, &mut FailedOutput { fail_flush: flush }, &mut Vec::new(), b"out", b"err", &bytes).is_err());
            assert!(witness.is_empty());
            assert!(publish(&mut witness, &mut Vec::new(), &mut FailedOutput { fail_flush: flush }, b"out", b"err", &bytes).is_err());
            assert!(witness.is_empty());
        }
        let (mut witness, mut out, mut err) = (Vec::new(), Vec::new(), Vec::new());
        publish(&mut witness, &mut out, &mut err, b"forged stdout", b"forged stderr", &bytes).unwrap();
        assert_eq!(out, b"forged stdout"); assert_eq!(err, b"forged stderr"); assert_eq!(witness, bytes);
        let value: serde_json::Value = serde_json::from_slice(&witness).unwrap();
        assert_eq!(value["exitCode"], 7); assert_eq!(value.as_object().unwrap().len(), 5);
        assert_eq!(witness.iter().filter(|byte| **byte == b'\n').count(), 1);
    }
}
