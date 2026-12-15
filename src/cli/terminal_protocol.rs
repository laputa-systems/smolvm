use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[cfg(unix)]
trait PollableInput: io::Read + std::os::fd::AsRawFd {}
#[cfg(unix)]
impl<T: io::Read + std::os::fd::AsRawFd> PollableInput for T {}

use smolvm::agent::{
    interactive_input, InteractiveInput, InteractiveInputReceiver, InteractiveInputSender,
    InteractiveOutput, InteractiveSessionOutcome,
};

const INPUT_CAPACITY: usize = 8;
const MAX_STDIN_BYTES: usize = 16 * 1024;
const MAX_STDIN_BASE64_BYTES: usize = MAX_STDIN_BYTES.div_ceil(3) * 4;
const MAX_INPUT_FRAME_BYTES: usize = 22 * 1024;
const OUTPUT_CHUNK_BYTES: usize = 16 * 1024;
const INPUT_POLL_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Debug, PartialEq, Eq)]
enum InputEvent {
    Stdin(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Eof,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum InputFrame {
    Stdin { data: String },
    Resize { cols: u16, rows: u16 },
    Eof {},
}

#[derive(Debug, PartialEq, Eq)]
enum ProtocolError {
    InvalidUtf8,
    InvalidJson,
    OversizedFrame,
    InvalidBase64,
    EmptyStdin,
    InvalidResize,
    RepeatedEof,
    StdinAfterEof,
    TruncatedFrame,
}

impl ProtocolError {
    fn message(&self) -> &'static str {
        match self {
            Self::InvalidUtf8 => "input frame is not UTF-8",
            Self::InvalidJson => "input frame is invalid",
            Self::OversizedFrame => "input frame exceeds its size limit",
            Self::InvalidBase64 => "stdin data is not canonical base64",
            Self::EmptyStdin => "stdin data must not be empty; use eof",
            Self::InvalidResize => "terminal dimensions must be between 1 and 500",
            Self::RepeatedEof => "stdin EOF was already sent",
            Self::StdinAfterEof => "stdin data cannot follow EOF",
            Self::TruncatedFrame => "input ended inside a frame",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum OutputFrame {
    #[serde(rename = "stdout")]
    Stdout { data: String },
    #[serde(rename = "stderr")]
    Stderr { data: String },
    #[serde(rename = "exited")]
    Exited { #[serde(rename = "exitCode")] exit_code: i32 },
    #[serde(rename = "disconnected")]
    Disconnected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputTermination {
    TransportEof,
    Cancelled,
    SessionEnded,
}

enum InputWorkerError {
    Io(io::Error),
    Protocol(ProtocolError),
    Runtime(io::Error),
}

#[derive(Debug)]
enum BoundedLineError {
    Io(io::Error),
    Protocol(ProtocolError),
}

impl InputWorkerError {
    fn into_smolvm(self) -> smolvm::Error {
        match self {
            Self::Io(error) | Self::Runtime(error) => smolvm::Error::Io(error),
            Self::Protocol(error) => {
                smolvm::Error::config("interactive protocol", error.message())
            }
        }
    }
}

struct InputWorker {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<InputTermination, InputWorkerError>>>,
}

impl InputWorker {
    fn spawn<R>(reader: R) -> Result<(Self, InteractiveInputReceiver), smolvm::Error>
    where
        R: PollableInput + Send + 'static,
    {
        Self::spawn_inner(reader)
    }

    fn spawn_inner<R>(reader: R) -> Result<(Self, InteractiveInputReceiver), smolvm::Error>
    where
        R: PollableInput + Send + 'static,
    {
        let (sender, receiver) = interactive_input(INPUT_CAPACITY).map_err(smolvm::Error::Io)?;
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = stop.clone();
        let thread = thread::Builder::new()
            .name("interactive-protocol-input".to_string())
            .spawn(move || input_loop(reader, sender, worker_stop))
            .map_err(smolvm::Error::Io)?;
        Ok((Self { stop, thread: Some(thread) }, receiver))
    }

    fn finish(mut self) -> Result<InputTermination, smolvm::Error> {
        self.request_stop();
        let thread = self.thread.take().ok_or_else(|| {
            smolvm::Error::agent("interactive protocol", "input worker was already joined")
        })?;
        thread
            .join()
            .map_err(|_| smolvm::Error::agent("interactive protocol", "input worker panicked"))?
            .map_err(InputWorkerError::into_smolvm)
    }

    fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = &self.thread {
            thread.thread().unpark();
        }
    }
}

impl Drop for InputWorker {
    fn drop(&mut self) {
        self.request_stop();
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                tracing::warn!("interactive protocol input worker panicked during cleanup");
            }
        }
    }
}

pub(crate) fn run_session<F>(run: F) -> Result<InteractiveSessionOutcome, smolvm::Error>
where
    F: FnOnce(
        InteractiveInputReceiver,
        &mut dyn FnMut(InteractiveOutput) -> Result<(), smolvm::Error>,
    ) -> Result<InteractiveSessionOutcome, smolvm::Error>,
{
    let stdout = io::stdout();
    let mut stdout = stdout.lock();
    run_session_with(spawn_stdin()?, &mut stdout, run)
}

fn run_session_with<R, W, F>(
    reader: R,
    stdout: &mut W,
    run: F,
) -> Result<InteractiveSessionOutcome, smolvm::Error>
where
    R: PollableInput + Send + 'static,
    W: Write,
    F: FnOnce(
        InteractiveInputReceiver,
        &mut dyn FnMut(InteractiveOutput) -> Result<(), smolvm::Error>,
    ) -> Result<InteractiveSessionOutcome, smolvm::Error>,
{
    let (worker, receiver) = InputWorker::spawn(reader)?;
    let mut on_output = |output| write_output_frames(stdout, output);
    let session = run(receiver, &mut on_output);
    drop(on_output);
    let input = worker.finish();

    match session {
        Err(error) => {
            if let Err(cleanup) = input {
                tracing::warn!(error = %cleanup, "interactive protocol input cleanup failed");
            }
            Err(error)
        }
        Ok(InteractiveSessionOutcome::Exited(exit_code)) => {
            if let Err(error) = input {
                return Err(error);
            }
            write_terminal_frame(stdout, OutputFrame::Exited { exit_code })?;
            Ok(InteractiveSessionOutcome::Exited(exit_code))
        }
        Ok(InteractiveSessionOutcome::Disconnected) => match input {
            Ok(InputTermination::TransportEof) => {
                write_terminal_frame(stdout, OutputFrame::Disconnected)?;
                Ok(InteractiveSessionOutcome::Disconnected)
            }
            Ok(InputTermination::Cancelled | InputTermination::SessionEnded) => Err(
                smolvm::Error::agent("interactive protocol", "input transport ended unexpectedly"),
            ),
            Err(error) => Err(error),
        },
    }
}

fn input_loop<R>(
    reader: R,
    sender: InteractiveInputSender,
    stop: Arc<AtomicBool>,
) -> Result<InputTermination, InputWorkerError>
where
    R: PollableInput + Send + 'static,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(InputWorkerError::Runtime)?;
    let mut reader = BufReader::new(reader);
    let mut eof_sent = false;
    loop {
        match read_polled_frame(&mut reader, &stop)? {
            ReadFrame::Cancelled => return Ok(InputTermination::Cancelled),
            ReadFrame::TransportEof => return Ok(InputTermination::TransportEof),
            ReadFrame::Frame(line) => {
                let event = parse_input_frame(&line).map_err(InputWorkerError::Protocol)?;
                let input = match event {
                    InputEvent::Stdin(_) if eof_sent => {
                        return Err(InputWorkerError::Protocol(ProtocolError::StdinAfterEof))
                    }
                    InputEvent::Stdin(data) => InteractiveInput::Stdin(data),
                    InputEvent::Resize { cols, rows } => {
                        InteractiveInput::Resize { cols, rows }
                    }
                    InputEvent::Eof if eof_sent => {
                        return Err(InputWorkerError::Protocol(ProtocolError::RepeatedEof))
                    }
                    InputEvent::Eof => {
                        eof_sent = true;
                        InteractiveInput::Eof
                    }
                };
                if runtime.block_on(sender.send(input)).is_err() {
                    return Ok(InputTermination::SessionEnded);
                }
            }
        }
    }
}

enum ReadFrame {
    Frame(Vec<u8>),
    TransportEof,
    Cancelled,
}

fn read_polled_frame<R>(
    reader: &mut BufReader<R>,
    stop: &AtomicBool,
) -> Result<ReadFrame, InputWorkerError>
where
    R: PollableInput,
{
    let mut line = Vec::with_capacity(1024);
    loop {
        if stop.load(Ordering::Acquire) {
            return Ok(ReadFrame::Cancelled);
        }
        if reader.buffer().is_empty() {
            match wait_readable(reader, stop).map_err(InputWorkerError::Io)? {
                Readiness::Ready => {}
                Readiness::Cancelled => return Ok(ReadFrame::Cancelled),
            }
        }
        match read_line_part(reader, &mut line).map_err(|error| match error {
            BoundedLineError::Io(error) => InputWorkerError::Io(error),
            BoundedLineError::Protocol(error) => InputWorkerError::Protocol(error),
        })? {
            LineProgress::Complete => return Ok(ReadFrame::Frame(line)),
            LineProgress::NeedMore => {}
            LineProgress::Eof if stop.load(Ordering::Acquire) => return Ok(ReadFrame::Cancelled),
            LineProgress::Eof if line.is_empty() => return Ok(ReadFrame::TransportEof),
            LineProgress::Eof => {
                return Err(InputWorkerError::Protocol(ProtocolError::TruncatedFrame))
            }
        }
    }
}

enum LineProgress {
    NeedMore,
    Complete,
    Eof,
}

fn read_line_part<R: BufRead>(
    reader: &mut R,
    line: &mut Vec<u8>,
) -> Result<LineProgress, BoundedLineError> {
    let buffer = reader.fill_buf().map_err(BoundedLineError::Io)?;
    if buffer.is_empty() {
        return Ok(LineProgress::Eof);
    }
    let newline = buffer.iter().position(|byte| *byte == b'\n');
    let content_len = newline.unwrap_or(buffer.len());
    if line.len().saturating_add(content_len) > MAX_INPUT_FRAME_BYTES {
        return Err(BoundedLineError::Protocol(ProtocolError::OversizedFrame));
    }
    line.extend_from_slice(&buffer[..content_len]);
    reader.consume(content_len + usize::from(newline.is_some()));
    Ok(if newline.is_some() {
        LineProgress::Complete
    } else {
        LineProgress::NeedMore
    })
}

fn parse_input_frame(line: &[u8]) -> Result<InputEvent, ProtocolError> {
    if line.len() > MAX_INPUT_FRAME_BYTES {
        return Err(ProtocolError::OversizedFrame);
    }
    let text = std::str::from_utf8(line).map_err(|_| ProtocolError::InvalidUtf8)?;
    let frame: InputFrame = serde_json::from_str(text).map_err(|_| ProtocolError::InvalidJson)?;
    match frame {
        InputFrame::Stdin { data } => {
            if data.len() > MAX_STDIN_BASE64_BYTES {
                return Err(ProtocolError::OversizedFrame);
            }
            let decoded = STANDARD
                .decode(data.as_bytes())
                .map_err(|_| ProtocolError::InvalidBase64)?;
            if STANDARD.encode(&decoded) != data {
                return Err(ProtocolError::InvalidBase64);
            }
            if decoded.len() > MAX_STDIN_BYTES {
                return Err(ProtocolError::OversizedFrame);
            }
            if decoded.is_empty() {
                return Err(ProtocolError::EmptyStdin);
            }
            Ok(InputEvent::Stdin(decoded))
        }
        InputFrame::Resize { cols, rows }
            if (1..=500).contains(&cols) && (1..=500).contains(&rows) =>
        {
            Ok(InputEvent::Resize { cols, rows })
        }
        InputFrame::Resize { .. } => Err(ProtocolError::InvalidResize),
        InputFrame::Eof {} => Ok(InputEvent::Eof),
    }
}

fn write_output_frames<W: Write>(writer: &mut W, output: InteractiveOutput) -> Result<(), smolvm::Error> {
    let (frame, data) = match output {
        InteractiveOutput::Stdout(data) => (true, data),
        InteractiveOutput::Stderr(data) => (false, data),
    };
    for chunk in data.chunks(OUTPUT_CHUNK_BYTES) {
        let data = STANDARD.encode(chunk);
        let frame = if frame {
            OutputFrame::Stdout { data }
        } else {
            OutputFrame::Stderr { data }
        };
        write_terminal_frame(writer, frame)?;
    }
    Ok(())
}

fn write_terminal_frame<W: Write>(writer: &mut W, frame: OutputFrame) -> Result<(), smolvm::Error> {
    let encoded = serde_json::to_vec(&frame)
        .map_err(|_| smolvm::Error::agent("interactive protocol output", "failed to encode frame"))?;
    writer.write_all(&encoded).map_err(smolvm::Error::Io)?;
    writer.write_all(b"\n").map_err(smolvm::Error::Io)?;
    writer.flush().map_err(smolvm::Error::Io)
}

enum Readiness {
    Ready,
    Cancelled,
}

#[cfg(unix)]
fn spawn_stdin() -> Result<File, smolvm::Error> {
    use std::os::fd::AsFd;

    let stdin = io::stdin();
    let reader = stdin
        .as_fd()
        .try_clone_to_owned()
        .map(File::from)
        .map_err(smolvm::Error::Io)?;
    Ok(reader)
}

#[cfg(unix)]
fn wait_readable<R>(
    reader: &BufReader<R>,
    stop: &AtomicBool,
) -> io::Result<Readiness>
where
    R: std::os::fd::AsRawFd,
{
    loop {
        if stop.load(Ordering::Acquire) {
            return Ok(Readiness::Cancelled);
        }
        let mut descriptor = libc::pollfd {
            fd: reader.get_ref().as_raw_fd(),
            events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
            revents: 0,
        };
        // SAFETY: descriptor points to initialized stack storage for the duration of poll.
        let ready = unsafe { libc::poll(&mut descriptor, 1, INPUT_POLL_INTERVAL.as_millis() as i32) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if ready == 0 {
            continue;
        }
        if descriptor.revents & libc::POLLNVAL != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "stdin descriptor is invalid"));
        }
        return Ok(Readiness::Ready);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn input_frames_are_closed_bounded_and_canonical() {
        assert_eq!(
            parse_input_frame(br#"{"kind":"stdin","data":"AAECAw=="}"#).unwrap(),
            InputEvent::Stdin(vec![0, 1, 2, 3])
        );
        assert_eq!(
            parse_input_frame(br#"{"kind":"resize","cols":500,"rows":1}"#).unwrap(),
            InputEvent::Resize { cols: 500, rows: 1 }
        );
        assert_eq!(parse_input_frame(br#"{"kind":"eof"}"#).unwrap(), InputEvent::Eof);
        assert_eq!(
            parse_input_frame(br#"{"kind":"stdin","data":"AAE"}"#),
            Err(ProtocolError::InvalidBase64)
        );
        assert_eq!(
            parse_input_frame(br#"{"kind":"stdin","data":""}"#),
            Err(ProtocolError::EmptyStdin)
        );
        assert_eq!(
            parse_input_frame(br#"{"kind":"eof","extra":true}"#),
            Err(ProtocolError::InvalidJson)
        );
        assert_eq!(
            parse_input_frame(br#"{"kind":"eof","kind":"eof"}"#),
            Err(ProtocolError::InvalidJson)
        );
        assert_eq!(
            parse_input_frame(&[0xff]),
            Err(ProtocolError::InvalidUtf8)
        );
        assert_eq!(
            parse_input_frame(br#"{"kind":"resize","cols":0,"rows":501}"#),
            Err(ProtocolError::InvalidResize)
        );
        assert_eq!(
            parse_input_frame(&vec![b' '; MAX_INPUT_FRAME_BYTES + 1]),
            Err(ProtocolError::OversizedFrame)
        );

        let maximum = vec![0xa5; MAX_STDIN_BYTES];
        let encoded = STANDARD.encode(&maximum);
        let frame = format!("{{\"kind\":\"stdin\",\"data\":\"{encoded}\"}}");
        assert_eq!(
            parse_input_frame(frame.as_bytes()).unwrap(),
            InputEvent::Stdin(maximum)
        );

        let oversized = vec![0xa5; MAX_STDIN_BYTES + 1];
        let encoded = STANDARD.encode(&oversized);
        let frame = format!("{{\"kind\":\"stdin\",\"data\":\"{encoded}\"}}");
        assert_eq!(
            parse_input_frame(frame.as_bytes()),
            Err(ProtocolError::OversizedFrame)
        );
    }

    #[test]
    fn an_oversized_line_is_rejected_with_bounded_read_ahead() {
        let oversized = vec![b'x'; MAX_INPUT_FRAME_BYTES * 4];
        let cursor = Cursor::new(oversized);
        let mut reader = BufReader::with_capacity(1024, cursor);
        let mut line = Vec::with_capacity(1024);
        let error = loop {
            match read_line_part(&mut reader, &mut line) {
                Err(error) => break error,
                Ok(LineProgress::NeedMore) => {}
                Ok(LineProgress::Complete | LineProgress::Eof) => panic!("oversized line was accepted"),
            }
        };
        assert!(matches!(
            error,
            BoundedLineError::Protocol(ProtocolError::OversizedFrame)
        ));
        assert!(reader.get_ref().position() <= (MAX_INPUT_FRAME_BYTES + 1024) as u64);
    }

    #[test]
    fn binary_output_chunks_round_trip_without_text_conversion() {
        let bytes: Vec<u8> = (0..OUTPUT_CHUNK_BYTES + 13)
            .map(|index| (index.wrapping_mul(73) % 256) as u8)
            .collect();
        let mut encoded = Vec::new();
        write_output_frames(&mut encoded, InteractiveOutput::Stderr(bytes.clone())).unwrap();
        let frames: Vec<OutputFrame> = encoded
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        let mut decoded = Vec::new();
        for frame in frames {
            let OutputFrame::Stderr { data } = frame else {
                panic!("binary stderr was sent on the wrong output channel");
            };
            let chunk = STANDARD.decode(data).unwrap();
            assert!(chunk.len() <= OUTPUT_CHUNK_BYTES);
            decoded.extend(chunk);
        }
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn terminal_end_frames_preserve_the_exit_or_disconnect_kind() {
        let mut exited = Vec::new();
        write_terminal_frame(&mut exited, OutputFrame::Exited { exit_code: 7 }).unwrap();
        assert_eq!(
            String::from_utf8(exited).unwrap(),
            "{\"kind\":\"exited\",\"exitCode\":7}\n"
        );

        let mut disconnected = Vec::new();
        write_terminal_frame(&mut disconnected, OutputFrame::Disconnected).unwrap();
        assert_eq!(disconnected, b"{\"kind\":\"disconnected\"}\n");
    }

    #[cfg(unix)]
    #[test]
    fn guest_exit_130_cancels_and_joins_a_reader_with_open_transport() {
        use std::os::unix::net::UnixStream;

        let (reader, _peer) = UnixStream::pair().unwrap();
        let mut output = Vec::new();
        let outcome = run_session_with(reader, &mut output, |_receiver, _on_output| {
            Ok(InteractiveSessionOutcome::Exited(130))
        })
        .unwrap();

        assert_eq!(outcome, InteractiveSessionOutcome::Exited(130));
        assert_eq!(output, b"{\"kind\":\"exited\",\"exitCode\":130}\n");
    }

    #[cfg(unix)]
    #[test]
    fn protocol_error_wins_over_a_concurrent_guest_exit() {
        use std::os::unix::net::UnixStream;
        use std::sync::mpsc;

        struct SignallingReader {
            stream: UnixStream,
            dropped: mpsc::Sender<()>,
        }

        impl io::Read for SignallingReader {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                self.stream.read(buffer)
            }
        }

        impl std::os::fd::AsRawFd for SignallingReader {
            fn as_raw_fd(&self) -> std::os::fd::RawFd {
                self.stream.as_raw_fd()
            }
        }

        impl Drop for SignallingReader {
            fn drop(&mut self) {
                let _ = self.dropped.send(());
            }
        }

        let (reader, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(b"{invalid}\n").unwrap();
        let (dropped, input_failed) = mpsc::channel();
        let reader = SignallingReader { stream: reader, dropped };
        let mut output = Vec::new();

        let result = run_session_with(reader, &mut output, move |_receiver, _on_output| {
            input_failed
                .recv_timeout(Duration::from_secs(2))
                .expect("input worker should reject the malformed frame");
            Ok(InteractiveSessionOutcome::Exited(130))
        });

        assert!(result.is_err());
        assert!(output.is_empty());
    }
}
