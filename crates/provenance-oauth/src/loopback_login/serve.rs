//! Remote end of a single, full-duplex loopback login attempt.

use super::{
    desktop::{self, Desktop},
    flow::{CallbackOutcome, CommandKind, LoopbackFlow, LoopbackHost, validate_command_and_origin},
    opener::{MAX_URL, OpenerSandbox},
    protocol::{
        ControllerFrame,
        FailureReason::{self, *},
        MAX_FRAME_BYTES, Outcome, PROTOCOL_VERSION, ProtocolState, WorkerFrame, read_bounded_line,
        write_frame,
    },
};
use crate::CliError;
use std::{
    cell::OnceCell,
    fs::File,
    io::{self, IsTerminal, Read},
    net::{Ipv4Addr, Ipv6Addr},
    os::{
        fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{fs::FileTypeExt, process::CommandExt},
    },
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, unix::AsyncFd},
    net::TcpStream,
    process::{ChildStderr, ChildStdout},
    runtime::Builder,
    signal::unix::{SignalKind, signal},
    sync::{Notify, mpsc},
    time::{Instant, timeout, timeout_at},
};
use zeroize::Zeroizing;

type Result<T, E = CliError> = std::result::Result<T, E>;
type Attempt<T, E = FailureReason> = std::result::Result<T, E>;
const RELAY_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HEAD: usize = 32 * 1024;
const MAX_BODY: usize = 1024 * 1024;

pub enum CaptureMode {
    OpenerOnly,
    /// A marker is the exact text preceding the URL on the same line.
    /// Retained as the bounded-output capture seam; `agy 1.5.29` uses `OpenerOnly`.
    #[allow(dead_code)]
    OpenerOrBoundedOutput {
        marker_prefixes: &'static [&'static str],
    },
}

/// Keep the process-group leader unreaped until after killpg, even if it
/// exits first. A pidfd lets us await exit without relinquishing its PID.
pub(super) struct OwnedChild {
    child: Child,
    exit: AsyncFd<OwnedFd>,
    reaped: bool,
}

impl OwnedChild {
    pub(super) fn spawn(command: &mut Command) -> io::Result<Self> {
        let mut child = command.stdin(Stdio::null()).process_group(0).spawn()?;
        let exit = match pidfd(child.id()) {
            Ok(fd) => fd,
            Err(e) => {
                let _ = terminate(&mut child);
                return Err(e);
            }
        };
        Ok(Self {
            child,
            exit,
            reaped: false,
        })
    }

    pub(super) fn stdout(&mut self) -> io::Result<ChildStdout> {
        ChildStdout::from_std(
            self.child
                .stdout
                .take()
                .ok_or(io::ErrorKind::NotConnected)?,
        )
    }

    fn stderr(&mut self) -> io::Result<ChildStderr> {
        ChildStderr::from_std(
            self.child
                .stderr
                .take()
                .ok_or(io::ErrorKind::NotConnected)?,
        )
    }

    pub(super) async fn wait(mut self) -> io::Result<ExitStatus> {
        drop(self.exit.readable().await?);
        let status = terminate(&mut self.child);
        self.reaped = true;
        status
    }
}

fn pidfd(pid: u32) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: Linux pidfd_open takes a PID and flags, no pointers.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful pidfd_open returns a new, exclusively owned fd.
    AsyncFd::new(unsafe { OwnedFd::from_raw_fd(fd as _) })
}

fn terminate(child: &mut Child) -> io::Result<ExitStatus> {
    let group = child.id() as libc::pid_t;
    // SAFETY: process_group(0) made this unreaped child its own group leader.
    unsafe { libc::killpg(group, libc::SIGKILL) };
    let status = child.wait()?;
    // As a subreaper we also inherit any orphaned helpers in this group.
    loop {
        // SAFETY: negative PGID restricts waitpid to our group; no status pointer.
        if unsafe { libc::waitpid(-group, std::ptr::null_mut(), 0) } < 0
            && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted
        {
            break;
        }
    }
    Ok(status)
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = terminate(&mut self.child);
        }
    }
}

struct Input(mpsc::Receiver<Zeroizing<Vec<u8>>>);

fn wait_readable(fd: RawFd) -> bool {
    loop {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd, no retained pointers; blocks until readable, EOF, or error.
        let rc = unsafe { libc::poll(&mut pfd, 1, -1) };
        if rc > 0 {
            return (pfd.revents & libc::POLLNVAL) == 0;
        }
        if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return false;
    }
}

impl Input {
    fn spawn(mut reader: impl Read + AsRawFd + Send + 'static) -> io::Result<Self> {
        let (tx, rx) = mpsc::channel(1);
        // A pipe read can outlive the attempt. Never put it in Tokio's blocking
        // pool (runtime shutdown waits for that pool) or join it on cancellation.
        thread::Builder::new()
            .name("oauth-stdin".into())
            .spawn(move || {
                loop {
                    let mut chunk = Zeroizing::new(vec![0; 8192]);
                    match reader.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => chunk.truncate(n),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            if !wait_readable(reader.as_raw_fd()) {
                                break;
                            }
                            continue;
                        }
                        Err(_) => break,
                    }
                    if tx.blocking_send(chunk).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self(rx))
    }

    async fn frame(&mut self) -> Attempt<ControllerFrame> {
        let mut line = Zeroizing::new(Vec::with_capacity(MAX_FRAME_BYTES + 1));
        loop {
            let chunk = self.0.recv().await.ok_or(Cancelled)?;
            if line.len() + chunk.len() > MAX_FRAME_BYTES + 1 {
                return Err(ProtocolError);
            }
            line.extend_from_slice(&chunk);
            if line.len() > MAX_FRAME_BYTES && !chunk.ends_with(b"\n") {
                return Err(ProtocolError);
            }
            if chunk.contains(&b'\n') {
                let mut bytes = &line[..];
                let frame = read_bounded_line(&mut bytes)
                    .await
                    .map_err(|_| ProtocolError)?;
                // There is always a worker turn between controller messages.
                if !bytes.is_empty() {
                    return Err(ProtocolError);
                }
                return frame.ok_or(ProtocolError);
            }
        }
    }

    async fn quiet<T>(&mut self, work: impl Future<Output = Attempt<T>>) -> Attempt<T> {
        tokio::select! {
            biased;
            next = self.0.recv() => Err(if next.is_none() { Cancelled } else { ProtocolError }),
            result = work => result,
        }
    }

    fn check_quiet(&mut self) -> Attempt<()> {
        match self.0.try_recv() {
            Err(mpsc::error::TryRecvError::Empty) => Ok(()),
            Err(mpsc::error::TryRecvError::Disconnected) => Err(Cancelled),
            Ok(_) => Err(ProtocolError),
        }
    }
}

fn subreaper() -> io::Result<()> {
    // SAFETY: this dedicated CLI process adopts its orphaned grandchildren.
    if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// Use nonblocking writes directly from the protocol's zeroizing buffer:
// neither a blocking pool nor a line-buffered stdout retains the URL.
fn output() -> io::Result<Box<dyn AsyncWrite + Unpin>> {
    let file = File::from(io::stdout().as_fd().try_clone_to_owned()?);
    if file.metadata()?.file_type().is_socket() {
        let socket = std::os::unix::net::UnixStream::from(OwnedFd::from(file));
        socket.set_nonblocking(true)?;
        Ok(Box::new(tokio::net::UnixStream::from_std(socket)?))
    } else {
        Ok(Box::new(tokio::net::unix::pipe::Sender::from_file(file)?))
    }
}

/// Run only as the noninteractive worker, not inside another async runtime.
pub fn serve(capture_mode: CaptureMode) -> Result<()> {
    if io::stdin().is_terminal() || io::stdout().is_terminal() {
        return Err(CliError::validation(
            "loopback worker requires private pipes",
        ));
    }
    let runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| CliError::silent(1))?;
    let result = runtime.block_on(async {
        subreaper()?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        let mut hangup = signal(SignalKind::hangup())?;
        let mut input = Input::spawn(File::from(io::stdin().as_fd().try_clone_to_owned()?))?;
        let mut out = output()?;
        let mut done_started = false;
        let result = tokio::select! {
            biased;
            _ = interrupt.recv() => Err(Cancelled),
            _ = terminate.recv() => Err(Cancelled),
            _ = hangup.recv() => Err(Cancelled),
            result = worker(&mut input, &mut out, capture_mode, &mut done_started) => result,
        };
        if let Err(reason) = result {
            if !done_started {
                let frame = WorkerFrame::Failed {
                    version: PROTOCOL_VERSION,
                    reason,
                };
                let _ = timeout(Duration::from_secs(1), write_frame(&mut out, &frame)).await;
            }
            return Err(io::ErrorKind::Other.into());
        }
        Ok::<_, io::Error>(())
    });
    result.map_err(|_| CliError::silent(1))
}

async fn worker(
    input: &mut Input,
    out: &mut (impl AsyncWrite + Unpin),
    mode: CaptureMode,
    done_started: &mut bool,
) -> Attempt<()> {
    let version = PROTOCOL_VERSION;
    let mut state = ProtocolState::default();
    timeout(Duration::from_secs(10), async {
        let (host, user) = desktop::identity().await?;
        let ready = WorkerFrame::Ready {
            version,
            host,
            user,
        };
        state.on_worker(&ready).map_err(|_| ProtocolError)?;
        write_frame(out, &ready).await.map_err(|_| ProtocolError)
    })
    .await
    .map_err(|_| Timeout)??;
    let start = timeout(Duration::from_secs(15), input.frame())
        .await
        .map_err(|_| Timeout)??;
    state.on_controller(&start).map_err(|_| ProtocolError)?;
    let ControllerFrame::Start {
        argv,
        timeout_seconds,
        authorization_origin,
        ..
    } = start
    else {
        return Err(ProtocolError);
    };
    // The shared frame decoder has already checked 1..=900 and argv syntax.
    let deadline = Instant::now() + Duration::from_secs(timeout_seconds);
    let argv = Zeroizing::new(argv);
    let kind = validate_command_and_origin(&argv, authorization_origin.as_deref())
        .map_err(|_| ProtocolError)?;
    timeout_at(deadline, async {
        let desktop = input.quiet(Desktop::connect(&kind)).await?;
        let outcome = if input.quiet(desktop.signed_in(&argv[0])).await? {
            state.confirm_agy_signed_in().map_err(|_| ProtocolError)?;
            Outcome::AlreadySignedIn
        } else {
            let mut command = desktop.command(&argv[0]);
            command.args(&argv[1..]);
            let sandbox = OpenerSandbox::new(&desktop.runtime).map_err(|_| BrowserLaunchFailed)?;
            sandbox
                .configure(&mut command)
                .map_err(|_| BrowserLaunchFailed)?;
            native_with_state(input, out, &kind, mode, &mut command, sandbox, &mut state).await?;
            if kind == CommandKind::AgyLogin && !input.quiet(desktop.signed_in(&argv[0])).await? {
                return Err(StatusFailed);
            }
            Outcome::SignedIn
        };
        let done = WorkerFrame::Done { version, outcome };
        state.on_worker(&done).map_err(|_| ProtocolError)?;
        state.finish().map_err(|_| ProtocolError)?;
        input.check_quiet()?;
        *done_started = true;
        write_frame(out, &done).await.map_err(|_| ProtocolError)
    })
    .await
    .map_err(|_| Timeout)?
}

// All three sources are polled on the same task. Keep checking both pipes
// after authorization so a later, conflicting URL cannot be silently ignored.
struct Captures<'a> {
    kind: &'a CommandKind,
    flow: OnceCell<LoopbackFlow>,
    ready: Notify,
}

impl Captures<'_> {
    fn offer(&self, bytes: &[u8]) -> Attempt<()> {
        if let Some(flow) = self.flow.get() {
            return if flow.auth_url.as_bytes() == bytes {
                Ok(())
            } else {
                Err(InvalidFlow)
            };
        }
        let url = str::from_utf8(bytes).map_err(|_| InvalidFlow)?;
        let flow = LoopbackFlow::parse_for_command(url, self.kind).map_err(|_| InvalidFlow)?;
        self.flow.set(flow).map_err(|_| InvalidFlow)?;
        self.ready.notify_one();
        Ok(())
    }

    fn line(&self, line: &[u8], prefixes: &[&str]) -> Attempt<()> {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        for prefix in prefixes {
            if !prefix.is_empty()
                && let Some(url) = line.strip_prefix(prefix.as_bytes())
                && url.starts_with(b"https://")
            {
                return self.offer(url);
            }
        }
        Ok(())
    }

    async fn drain(&self, mut pipe: impl AsyncRead + Unpin, prefixes: &[&str]) -> Attempt<()> {
        let mut line = Zeroizing::new(Vec::with_capacity(MAX_URL));
        let mut buf = Zeroizing::new([0u8; 4096]);
        loop {
            let n = pipe.read(&mut buf[..]).await.map_err(|_| InvalidFlow)?;
            if n == 0 {
                return self.line(&line, prefixes);
            }
            for part in buf[..n].split_inclusive(|&b| b == b'\n') {
                let bytes = part.strip_suffix(b"\n").unwrap_or(part);
                if bytes.len() > MAX_URL - line.len() {
                    return Err(InvalidFlow);
                }
                line.extend_from_slice(bytes);
                if bytes.len() != part.len() {
                    self.line(&line, prefixes)?;
                    line.clear();
                }
            }
        }
    }
}

#[cfg(test)]
async fn native(
    input: &mut Input,
    out: &mut (impl AsyncWrite + Unpin),
    kind: &CommandKind,
    mode: CaptureMode,
    command: &mut Command,
    sandbox: OpenerSandbox,
) -> Attempt<()> {
    let mut state = ProtocolState::default();
    state
        .on_worker(&WorkerFrame::Ready {
            version: PROTOCOL_VERSION,
            host: "test".into(),
            user: "user".into(),
        })
        .map_err(|_| ProtocolError)?;
    let (argv, authorization_origin) = match kind {
        CommandKind::AgyLogin => (vec!["agy".into(), "login".into()], None),
        CommandKind::Generic {
            authorization_origin,
        } => (
            vec!["other".into(), "login".into()],
            Some(authorization_origin.clone()),
        ),
    };
    state
        .on_controller(&ControllerFrame::Start {
            version: PROTOCOL_VERSION,
            argv,
            timeout_seconds: 60,
            authorization_origin,
        })
        .map_err(|_| ProtocolError)?;
    native_with_state(input, out, kind, mode, command, sandbox, &mut state).await
}

async fn native_with_state(
    input: &mut Input,
    out: &mut (impl AsyncWrite + Unpin),
    kind: &CommandKind,
    mode: CaptureMode,
    command: &mut Command,
    mut sandbox: OpenerSandbox,
    state: &mut ProtocolState,
) -> Attempt<()> {
    let streams = match mode {
        CaptureMode::OpenerOnly => Stdio::null,
        CaptureMode::OpenerOrBoundedOutput { .. } => Stdio::piped,
    };
    command.stdout(streams()).stderr(streams());
    let mut child = OwnedChild::spawn(command).map_err(|_| ChildExitedEarly)?;
    let captures = Captures {
        kind,
        flow: OnceCell::new(),
        ready: Notify::new(),
    };
    let pipes = match mode {
        CaptureMode::OpenerOnly => None,
        CaptureMode::OpenerOrBoundedOutput { marker_prefixes } => Some((
            child.stdout().map_err(|_| ChildExitedEarly)?,
            child.stderr().map_err(|_| ChildExitedEarly)?,
            marker_prefixes,
        )),
    };
    let drain = async {
        if let Some((stdout, stderr, prefixes)) = pipes {
            tokio::try_join!(
                captures.drain(stdout, prefixes),
                captures.drain(stderr, prefixes)
            )?;
        }
        Ok::<_, FailureReason>(())
    };
    let opener = async {
        let url = sandbox.receive().await.map_err(|_| InvalidFlow)?;
        captures.offer(&url)
    };
    tokio::pin!(drain, opener);
    let mut drained = false;
    {
        let exchange = exchange(input, out, &captures, child, state);
        tokio::pin!(exchange);
        let mut opened = false;
        loop {
            tokio::select! {
                biased;
                result = &mut opener, if !opened => { result?; opened = true; }
                result = &mut drain, if !drained => { result?; drained = true; }
                result = &mut exchange => { result?; break; }
            }
        }
    }
    // Collect any last conflicting marker buffered at child exit. A process
    // retaining a pipe must not prevent cancellation when SSH disconnects.
    if !drained {
        input.quiet(drain).await?;
    }
    Ok(())
}

async fn exchange(
    input: &mut Input,
    out: &mut (impl AsyncWrite + Unpin),
    captures: &Captures<'_>,
    child: OwnedChild,
    state: &mut ProtocolState,
) -> Attempt<()> {
    let delivery = async {
        input
            .quiet(async {
                captures.ready.notified().await;
                Ok(())
            })
            .await?;
        let flow = captures.flow.get().ok_or(InvalidFlow)?;
        let frame = WorkerFrame::Authorize {
            version: PROTOCOL_VERSION,
            url: flow.auth_url.clone(),
        };
        state.on_worker(&frame).map_err(|_| ProtocolError)?;
        input
            .quiet(async { write_frame(out, &frame).await.map_err(|_| ProtocolError) })
            .await?;
        let callback = input.frame().await?;
        state.on_controller(&callback).map_err(|_| ProtocolError)?;
        let ControllerFrame::Callback { target, .. } = callback else {
            return Err(ProtocolError);
        };
        // The reactor may not have processed an exit that raced a buffered
        // callback. Check the kernel, without reaping, before connecting.
        let mut fd = libc::pollfd {
            fd: child.exit.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd, no timeout or retained pointers.
        if unsafe { libc::poll(&mut fd, 1, 0) } != 0 {
            return Err(ChildExitedEarly);
        }
        let outcome = flow.validate_target(&target).map_err(|_| InvalidFlow)?;
        let deadline = Instant::now() + RELAY_TIMEOUT;
        let stream = input
            .quiet(async {
                timeout_at(deadline, send_request(flow, &target))
                    .await
                    .map_err(|_| Timeout)?
                    .map_err(|_| CallbackRelayFailed)
            })
            .await?;
        Ok((outcome, stream, deadline))
    };
    // Exiting while the controller is browsing, or even during connect, is
    // not success. After delivery the native server may exit before we read.
    let (outcome, mut stream, deadline) = tokio::select! {
        biased;
        _ = child.exit.readable() => return Err(ChildExitedEarly),
        result = delivery => result?,
    };
    input
        .quiet(async {
            timeout_at(deadline, response(&mut stream))
                .await
                .map_err(|_| Timeout)?
                .map_err(|_| CallbackRelayFailed)?;
            // A native handler writing more than the drain limit must not
            // block on our socket while we wait for its process to exit.
            drop(stream);
            let status = child.wait().await.map_err(|_| StatusFailed)?;
            match outcome {
                CallbackOutcome::Error => Err(AuthorizationDenied),
                CallbackOutcome::Code if !status.success() => Err(StatusFailed),
                CallbackOutcome::Code => Ok(()),
            }
        })
        .await
}

async fn send_request(flow: &LoopbackFlow, target: &str) -> io::Result<TcpStream> {
    let port = flow.redirect_port;
    let mut stream = match flow.redirect_host {
        LoopbackHost::Ipv4Loopback => TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?,
        LoopbackHost::Ipv6Loopback => TcpStream::connect((Ipv6Addr::LOCALHOST, port)).await?,
        LoopbackHost::Localhost => match TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await {
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                TcpStream::connect((Ipv6Addr::LOCALHOST, port)).await?
            }
            result => result?,
        },
    };
    // No retries beyond this point. Write the validated origin-form bytes
    // verbatim; neither a proxy nor a Location header gets to pick a peer.
    let mut request = Zeroizing::new(Vec::with_capacity(
        64 + target.len() + flow.redirect_authority.len(),
    ));
    request.extend_from_slice(b"GET ");
    request.extend_from_slice(target.as_bytes());
    request.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    request.extend_from_slice(flow.redirect_authority.as_bytes());
    request.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
    stream.write_all(&request).await?;
    Ok(stream)
}

async fn response(stream: &mut TcpStream) -> io::Result<()> {
    let mut buf = Zeroizing::new(vec![0; MAX_HEAD]);
    let mut used = 0;
    loop {
        let n = stream.read(&mut buf[used..]).await?;
        if n == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let start = used.saturating_sub(3);
        used += n;
        if buf[start..used].windows(4).any(|s| s == b"\r\n\r\n") {
            break;
        }
        if used == MAX_HEAD {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut head = httparse::Response::new(&mut headers);
    let httparse::Status::Complete(end) = head
        .parse(&buf[..used])
        .map_err(|_| io::ErrorKind::InvalidData)?
    else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    if !matches!(head.code, Some(200..=399)) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut remaining = MAX_BODY - (used - end);
    while remaining > 0 {
        let n = stream.read(&mut buf[..remaining.min(MAX_HEAD)]).await?;
        if n == 0 {
            break;
        }
        remaining -= n;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Write, os::unix::net::UnixStream};
    use tokio::{
        io::{AsyncBufReadExt, BufReader},
        net::TcpListener,
    };

    const ORIGIN: &str = "https://provider.test";
    const CODE: &str = "/cb?code=fake%2Btest&state=nonce&scope=a+b";
    const ERROR: &str = "/cb?state=nonce&error=access_denied";

    fn kind() -> CommandKind {
        CommandKind::Generic {
            authorization_origin: ORIGIN.into(),
        }
    }

    fn authorization(host: &str, port: u16) -> String {
        format!("{ORIGIN}/auth?response_type=code&state=nonce&redirect_uri=http://{host}:{port}/cb")
    }

    fn mode() -> CaptureMode {
        CaptureMode::OpenerOrBoundedOutput {
            marker_prefixes: &["Open: "],
        }
    }

    async fn request(listener: &TcpListener, authority: &str, target: &str) -> TcpStream {
        let (mut socket, _) = listener.accept().await.unwrap();
        let expected =
            format!("GET {target} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
        let mut bytes = vec![0; expected.len()];
        socket.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, expected.as_bytes());
        socket
    }

    #[tokio::test]
    async fn direct_get_preserves_target_and_never_follows_location() {
        let trap = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        for status in [200, 302, 500] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let flow = LoopbackFlow::parse(&authorization("127.0.0.1", port), ORIGIN).unwrap();
            let mut client = send_request(&flow, CODE).await.unwrap();
            let mut peer = request(&listener, &format!("127.0.0.1:{port}"), CODE).await;
            let reply = format!(
                "HTTP/1.1 {status} response\r\nLocation: http://{}/trap\r\n\r\nprivate",
                trap.local_addr().unwrap()
            );
            peer.write_all(reply.as_bytes()).await.unwrap();
            drop(peer);
            assert_eq!(response(&mut client).await.is_ok(), status != 500);
        }
        assert!(
            timeout(Duration::from_millis(20), trap.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn localhost_retries_only_a_refused_connection() {
        // Reserve the IPv4 port without listening, so a concurrent process
        // cannot intercept the synthetic callback or mask ECONNREFUSED.
        let reservation = tokio::net::TcpSocket::new_v4().unwrap();
        reservation.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let port = reservation.local_addr().unwrap().port();
        let v6 = TcpListener::bind((Ipv6Addr::LOCALHOST, port))
            .await
            .unwrap();
        let flow = LoopbackFlow::parse(&authorization("localhost", port), ORIGIN).unwrap();
        let authority = format!("localhost:{port}");
        let mut client = send_request(&flow, CODE).await.unwrap();
        let mut peer = request(&v6, &authority, CODE).await;
        peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        drop(peer);
        response(&mut client).await.unwrap();

        let v4 = reservation.listen(1).unwrap();
        let mut client = send_request(&flow, CODE).await.unwrap();
        drop(request(&v4, &authority, CODE).await);
        assert!(response(&mut client).await.is_err());
        assert!(
            timeout(Duration::from_millis(20), v6.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn head_and_body_are_bounded_without_waiting_for_eof() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        for oversized_head in [true, false] {
            let mut client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let send = async {
                if oversized_head {
                    peer.write_all(b"HTTP/1.1 200 OK\r\nX: ").await.unwrap();
                    peer.write_all(&vec![b'a'; MAX_HEAD]).await.unwrap();
                } else {
                    peer.write_all(b"HTTP/1.1 200 OK\r\n\r").await.unwrap();
                    peer.write_all(b"\n").await.unwrap();
                    peer.write_all(&vec![b'b'; MAX_BODY]).await.unwrap();
                    peer.write_all(b"untouched").await.unwrap();
                }
            };
            let (result, ()) = timeout(Duration::from_secs(2), async {
                tokio::join!(response(&mut client), send)
            })
            .await
            .unwrap();
            assert_eq!(result.is_err(), oversized_head);
            if !oversized_head {
                let mut tail = [0; 9];
                client.read_exact(&mut tail).await.unwrap();
                assert_eq!(&tail, b"untouched");
            }
        }
    }

    #[tokio::test]
    async fn output_must_match_exact_marker_and_single_flow() {
        let kind = kind();
        let captures = Captures {
            kind: &kind,
            flow: OnceCell::new(),
            ready: Notify::new(),
        };
        let url = authorization("localhost", 4555);
        let other = authorization("localhost", 4556);
        let prefixes = &["Open: "];
        let ignored = format!("prefix Open: {url}\n{url}\n");
        captures.drain(ignored.as_bytes(), prefixes).await.unwrap();
        assert!(captures.flow.get().is_none());
        let matching = format!("Open: {url}\r\nOpen: {url}");
        captures.drain(matching.as_bytes(), prefixes).await.unwrap();
        captures.offer(url.as_bytes()).unwrap();
        assert_eq!(captures.offer(other.as_bytes()), Err(InvalidFlow));
        assert_eq!(
            captures.drain(&vec![b'x'; MAX_URL + 1][..], prefixes).await,
            Err(InvalidFlow)
        );
    }

    #[tokio::test]
    async fn early_exit_even_zero_never_completes_login() {
        let (read, _open) = UnixStream::pair().unwrap();
        let mut input = Input::spawn(read).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut out = Vec::new();
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "echo sensitive; echo sensitive >&2; exit 0"]);
        let result = native(
            &mut input,
            &mut out,
            &kind(),
            CaptureMode::OpenerOnly,
            &mut cmd,
            OpenerSandbox::new(dir.path()).unwrap(),
        )
        .await;
        assert_eq!(result, Err(ChildExitedEarly));
        assert!(out.is_empty());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    async fn attempt(target: &str, stall: bool, exit: i32) -> Attempt<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = authorization("127.0.0.1", port);
        let dir = tempfile::tempdir().unwrap();
        let release = dir.path().join("release");
        let mut cmd = Command::new("sh");
        cmd.env("URL", &url)
            .env("RELEASE", &release)
            .env("EXIT", exit.to_string())
            .env("STALL", if stall { "yes" } else { "no" })
            .args([
                "-c",
                r#"
                echo private
                echo "Open: $URL" >&2
                echo "Open: $URL"
                if test "$STALL" = yes; then exec sleep 60; fi
                while ! test -e "$RELEASE"; do sleep 0.01; done
                exit "$EXIT"
            "#,
            ]);
        let (read, mut controller) = UnixStream::pair().unwrap();
        let mut input = Input::spawn(read).unwrap();
        let (mut out, receive) = tokio::io::duplex(8192);
        let kind = kind();
        let run = native(
            &mut input,
            &mut out,
            &kind,
            mode(),
            &mut cmd,
            OpenerSandbox::new(dir.path()).unwrap(),
        );
        let peer = async {
            let mut lines = BufReader::new(receive).lines();
            let text = lines.next_line().await.unwrap().unwrap();
            let WorkerFrame::Authorize { url: sent, .. } = serde_json::from_str(&text).unwrap()
            else {
                panic!()
            };
            assert_eq!(sent.as_str(), url);
            writeln!(
                controller,
                "{{\"type\":\"callback\",\"version\":1,\"target\":\"{target}\"}}"
            )
            .unwrap();
            if !target.contains("state=nonce") {
                assert!(
                    timeout(Duration::from_millis(50), listener.accept())
                        .await
                        .is_err()
                );
                return;
            }
            let mut peer = request(&listener, &format!("127.0.0.1:{port}"), target).await;
            if stall {
                // The worker, not the mock server, must close this stream.
                assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            } else {
                peer.write_all(b"HTTP/1.1 200 OK\r\n\r\nprivate")
                    .await
                    .unwrap();
                peer.shutdown().await.unwrap();
                fs::write(&release, []).unwrap();
            }
        };
        let (result, ()) = timeout(Duration::from_secs(13), async { tokio::join!(run, peer) })
            .await
            .unwrap();
        result
    }

    #[tokio::test]
    async fn relay_requires_valid_state_and_success_but_provider_denial_wins_over_exit() {
        assert_eq!(
            attempt("/cb?state=wrong&code=x", false, 0).await,
            Err(InvalidFlow)
        );
        assert_eq!(attempt(ERROR, false, 1).await, Err(AuthorizationDenied));
        assert_eq!(attempt(CODE, false, 1).await, Err(StatusFailed));
        assert_eq!(attempt(CODE, false, 0).await, Ok(()));
    }

    #[tokio::test]
    async fn stalled_native_server_has_ten_second_limit() {
        let start = Instant::now();
        assert_eq!(attempt(CODE, true, 0).await, Err(Timeout));
        assert!(start.elapsed() >= Duration::from_secs(10));
    }

    #[tokio::test]
    async fn eof_reaps_child_and_grandchild() {
        // Isolate the process-wide subreaper flag from parallel libtest cases.
        const INNER: &str = "PROVENANCE_TEST_SUBREAPER";
        if std::env::var_os(INNER).is_none() {
            let name = std::thread::current().name().unwrap().to_owned();
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &name])
                .env(INNER, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        }
        subreaper().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let pids = dir.path().join("pids");
        let mut cmd = Command::new("sh");
        cmd.env("PIDS", &pids)
            .env("URL", authorization("localhost", 4555))
            .args([
                "-c",
                "sleep 60 & echo $$ $! > \"$PIDS\"; echo \"Open: $URL\"; wait",
            ]);
        let (read, controller) = UnixStream::pair().unwrap();
        let mut input = Input::spawn(read).unwrap();
        let (mut out, receive) = tokio::io::duplex(8192);
        let kind = kind();
        let run = native(
            &mut input,
            &mut out,
            &kind,
            mode(),
            &mut cmd,
            OpenerSandbox::new(dir.path()).unwrap(),
        );
        let close = async {
            let line = BufReader::new(receive)
                .lines()
                .next_line()
                .await
                .unwrap()
                .unwrap();
            assert!(line.contains("authorize"));
            drop(controller);
        };
        let (result, ()) = timeout(Duration::from_secs(3), async { tokio::join!(run, close) })
            .await
            .unwrap();
        assert_eq!(result, Err(Cancelled));
        let contents = fs::read_to_string(pids).unwrap();
        assert_eq!(contents.split_whitespace().count(), 2);
        for pid in contents.split_whitespace() {
            assert!(!std::path::Path::new("/proc").join(pid).exists());
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
