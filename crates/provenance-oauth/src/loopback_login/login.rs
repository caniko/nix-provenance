//! Local controller for a single login over a private, full-duplex transport.

use super::{
    callback_http::{CallbackBindError, CallbackListener},
    flow::{CommandKind, LoopbackFlow, validate_command_and_origin},
    protocol::{
        ControllerFrame, DEFAULT_TIMEOUT_SECS, FailureReason, MAX_FRAME_BYTES, MAX_TIMEOUT_SECS,
        MIN_TIMEOUT_SECS, Outcome, OutcomeOutput, PROTOCOL_VERSION, WorkerFrame,
        parse_command_argv_json, read_bounded_line, write_frame,
    },
};
use crate::CliError;
use std::{
    ffi::OsString,
    io::{self, IsTerminal, Read, Write},
    os::unix::ffi::OsStrExt,
    pin::Pin,
    process::Stdio,
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, ReadBuf},
    process::{Child, ChildStdin, ChildStdout, Command},
    signal::unix::{Signal, SignalKind, signal},
    sync::{oneshot, watch},
    time::{Instant, sleep_until, timeout},
};
use zeroize::Zeroizing;

type Result<T, E = CliError> = std::result::Result<T, E>;

#[derive(clap::Args)]
pub struct LoginArgs {
    /// Expected host reported by the remote worker.
    #[arg(long)]
    host: String,
    /// Expected non-root desktop user.
    #[arg(long)]
    user: String,
    #[arg(long, value_name = "N", default_value_t = DEFAULT_TIMEOUT_SECS,
        value_parser = clap::value_parser!(u64).range(MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS))]
    timeout_seconds: u64,
    /// Required HTTPS authorization origin for commands other than agy login.
    #[arg(long, value_name = "ORIGIN")]
    authorization_origin: Option<String>,
    /// Full-duplex transport and its arguments, without a shell or PTY.
    #[arg(last = true, required = true, num_args = 1..)]
    transport: Vec<OsString>,
}

fn failure(reason: FailureReason) -> CliError {
    use FailureReason::*;
    CliError::runtime(match reason {
        DesktopUnavailable => "remote desktop unavailable",
        StatusFailed => "remote login status check failed",
        AuthorizationDenied => "authorization denied",
        CallbackPortBusy => "callback port busy",
        BrowserLaunchFailed => "could not open browser",
        ChildExitedEarly => "login process exited early",
        CallbackRelayFailed => "callback relay failed",
        ProtocolError => "invalid login protocol",
        InvalidFlow => "invalid login flow",
        Timeout => "login timed out",
        Cancelled => "login cancelled",
    })
}

fn transport_error() -> CliError {
    CliError::runtime("login transport failed")
}

fn protocol_error() -> CliError {
    failure(FailureReason::ProtocolError)
}

/// Read the non-secret command document from stdin, then print only the outcome.
pub fn login(args: LoginArgs) -> Result<()> {
    let invalid = |s: &str| s.is_empty() || s.contains('\0') || s.contains(char::is_whitespace);
    if invalid(&args.host) || invalid(&args.user) || args.user == "root" {
        return Err(CliError::validation("invalid login host or user"));
    }
    if args.transport.first().is_none_or(|s| s.is_empty())
        || args.transport.iter().any(|s| s.as_bytes().contains(&0))
    {
        return Err(CliError::validation("invalid login transport"));
    }
    if io::stdin().is_terminal() {
        return Err(CliError::validation(
            "login command requires piped or file stdin",
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(args.timeout_seconds);
    let outcome = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| CliError::runtime("could not start login runtime"))?
        .block_on(run(args, deadline))?;
    let mut stdout = io::stdout().lock();
    let output_error = || CliError::runtime("could not write login outcome");
    serde_json::to_writer(&mut stdout, &OutcomeOutput { outcome }).map_err(|_| output_error())?;
    stdout
        .write_all(b"\n")
        .and_then(|_| stdout.flush())
        .map_err(|_| output_error())
}

async fn read_command() -> Result<Vec<String>> {
    let (send, receive) = oneshot::channel();
    // The writer may never close stdin. A detached OS thread, unlike Tokio's
    // blocking pool, cannot hold up runtime shutdown on cancellation.
    std::thread::Builder::new()
        .spawn(move || {
            let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_FRAME_BYTES + 1));
            let result = io::stdin()
                .lock()
                .take((MAX_FRAME_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
                .map_err(|_| CliError::validation("could not read login command"))
                .and_then(|_| parse_command_argv_json(&bytes));
            let _ = send.send(result);
        })
        .map_err(|_| CliError::runtime("could not start login command reader"))?;
    receive
        .await
        .map_err(|_| CliError::runtime("login command reader stopped"))?
}

async fn run(args: LoginArgs, deadline: Instant) -> Result<Outcome> {
    let subscribe =
        |kind| signal(kind).map_err(|_| CliError::runtime("could not monitor login signals"));
    let mut interrupt = subscribe(SignalKind::interrupt())?;
    let mut terminate = subscribe(SignalKind::terminate())?;
    let mut hangup = subscribe(SignalKind::hangup())?;
    let mut changed = subscribe(SignalKind::child())?;
    let mut transport = None;
    // Keep ownership outside the race. Losing the exchange drops both pipes
    // before we signal the process group, including on timeout during a write.
    let result = tokio::select! {
        biased;
        _ = interrupt.recv() => Err(failure(FailureReason::Cancelled)),
        _ = terminate.recv() => Err(failure(FailureReason::Cancelled)),
        _ = hangup.recv() => Err(failure(FailureReason::Cancelled)),
        _ = sleep_until(deadline) => Err(failure(FailureReason::Timeout)),
        result = async {
            let argv = read_command().await?;
            let kind = validate_command_and_origin(&argv, args.authorization_origin.as_deref())
                .map_err(|_| CliError::validation("invalid login command or authorization origin"))?;
            let (program, words) = args.transport.split_first().ok_or_else(transport_error)?;
            let child = transport.insert(Command::new(program).args(words)
                .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
                .process_group(0).kill_on_drop(true).spawn().map_err(|_| transport_error())?);
            let pid = child.id().ok_or_else(transport_error)?;
            let mut input = child.stdin.take().ok_or_else(transport_error)?;
            let mut output = WorkerOutput::new(child.stdout.take().ok_or_else(transport_error)?);
            let outcome = exchange(args, argv, kind, &mut input, &mut output, pid, &mut changed).await?;
            drop(input);
            // A Done frame alone is not success. Require EOF without even one
            // extra byte, as well as a successful exit of the transport itself.
            tokio::try_join!(output.expect_eof(), wait_exit(pid, &mut changed))?;
            Ok(outcome)
        } => result,
    };
    if let Some(mut child) = transport {
        if result.is_err() {
            kill_group(&child);
        }
        if !child.wait().await.map_err(|_| transport_error())?.success() && result.is_ok() {
            return Err(transport_error());
        }
    }
    result
}

fn kill_group(child: &Child) {
    if let Some(pid) = child.id() {
        // SAFETY: process_group(0) made this unreaped child the group leader.
        unsafe { libc::killpg(pid as libc::pid_t, libc::SIGKILL) };
    }
}

// Observe exit without reaping: a nonzero exit or a descendant retaining the
// pipes must not release the group leader's PID before teardown can killpg.
async fn wait_exit(pid: u32, changed: &mut Signal) -> Result<()> {
    loop {
        // SAFETY: waitid writes a siginfo_t; zero si_pid indicates no event.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let status = unsafe {
            libc::waitid(
                libc::P_PID,
                pid,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if status != 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(transport_error());
        }
        // SAFETY: the successful P_PID wait above selected the SIGCHLD fields.
        if unsafe { info.si_pid() } != 0 {
            return if info.si_code == libc::CLD_EXITED && unsafe { info.si_status() } == 0 {
                Ok(())
            } else {
                Err(transport_error())
            };
        }
        changed.recv().await.ok_or_else(transport_error)?;
    }
}

async fn exchange(
    args: LoginArgs,
    argv: Vec<String>,
    kind: CommandKind,
    input: &mut ChildStdin,
    output: &mut WorkerOutput,
    pid: u32,
    changed: &mut Signal,
) -> Result<Outcome> {
    match output.frame().await? {
        WorkerFrame::Ready { host, user, .. } if host == args.host && user == args.user => {}
        WorkerFrame::Ready { .. } => {
            return Err(CliError::runtime("login worker identity mismatch"));
        }
        _ => return Err(protocol_error()),
    }
    if !output.remaining.is_empty() {
        return Err(protocol_error());
    }
    write_frame(
        input,
        &ControllerFrame::Start {
            version: PROTOCOL_VERSION,
            argv,
            timeout_seconds: args.timeout_seconds,
            authorization_origin: args.authorization_origin,
        },
    )
    .await?;
    let flow = match output.frame().await? {
        WorkerFrame::Done {
            outcome: Outcome::AlreadySignedIn,
            ..
        } if kind == CommandKind::AgyLogin => {
            return Ok(Outcome::AlreadySignedIn);
        }
        WorkerFrame::Authorize { url, .. } => LoopbackFlow::parse_for_command(&url, &kind)
            .map_err(|_| failure(FailureReason::InvalidFlow))?,
        WorkerFrame::Failed { reason, .. } => return Err(failure(reason)),
        _ => return Err(protocol_error()),
    };
    let listener = CallbackListener::bind(&flow).map_err(|e| match e {
        CallbackBindError::PortBusy => failure(FailureReason::CallbackPortBusy),
        CallbackBindError::Unavailable => CliError::runtime("callback listener unavailable"),
    })?;
    let target = tokio::select! {
        biased;
        // A partial frame already on the wire is also out of order. Never
        // cancel a partial decode and subsequently treat it as a new frame.
        ready = output.fill_buf() => {
            ready.map_err(|_| transport_error())?;
            return Err(match output.frame().await? {
                WorkerFrame::Failed { reason, .. } => failure(reason),
                _ => protocol_error(),
            });
        }
        _ = wait_exit(pid, changed) => return Err(transport_error()),
        result = open_and_capture(listener, flow) => result?,
    };
    write_frame(
        input,
        &ControllerFrame::Callback {
            version: PROTOCOL_VERSION,
            target,
        },
    )
    .await?;
    match output.frame().await? {
        WorkerFrame::Done {
            outcome: Outcome::SignedIn,
            ..
        } => Ok(Outcome::SignedIn),
        WorkerFrame::Failed { reason, .. } => Err(failure(reason)),
        _ => Err(protocol_error()),
    }
}

async fn open_and_capture(
    listener: CallbackListener,
    flow: LoopbackFlow,
) -> Result<Zeroizing<String>> {
    let launch_error = || failure(FailureReason::BrowserLaunchFailed);
    let mut opener = Command::new("xdg-open")
        .arg(flow.auth_url.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|_| launch_error())?;
    // Some openers exec a long-lived browser. Never signal that process or
    // require it to exit, but do not ignore an immediate launch failure.
    if let Ok(status) = timeout(Duration::from_millis(250), opener.wait()).await
        && !status.map_err(|_| launch_error())?.success()
    {
        return Err(launch_error());
    }
    let (cancel, cancelled) = watch::channel(());
    let capture = tokio::spawn(async move { listener.accept_one(&flow, cancelled).await });
    // Dropping this sender also cancels the accept loop if the transport dies.
    let result = capture.await;
    drop(cancel);
    result
        .map_err(|_| transport_error())?
        .map_err(|_| failure(FailureReason::CallbackRelayFailed))
}

// Tokio's BufReader retains unerasable copies of authorization URLs. Keep
// read-ahead for NDJSON framing, but wipe the entire allocation on every exit.
struct WorkerOutput {
    pipe: ChildStdout,
    bytes: Zeroizing<Vec<u8>>,
    remaining: std::ops::Range<usize>,
}

impl WorkerOutput {
    fn new(pipe: ChildStdout) -> Self {
        Self {
            pipe,
            bytes: Zeroizing::new(vec![0; 8192]),
            remaining: 0..0,
        }
    }

    async fn frame(&mut self) -> Result<WorkerFrame> {
        match read_bounded_line(self)
            .await
            .map_err(|_| protocol_error())?
        {
            Some(frame) => Ok(frame),
            None => Err(transport_error()),
        }
    }

    async fn expect_eof(&mut self) -> Result<()> {
        if self
            .fill_buf()
            .await
            .map_err(|_| transport_error())?
            .is_empty()
        {
            Ok(())
        } else {
            Err(protocol_error())
        }
    }
}

impl AsyncBufRead for WorkerOutput {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        if this.remaining.is_empty() {
            let mut buf = ReadBuf::new(&mut this.bytes);
            ready!(Pin::new(&mut this.pipe).poll_read(cx, &mut buf))?;
            this.remaining = 0..buf.filled().len();
        }
        Poll::Ready(Ok(&this.bytes[this.remaining.clone()]))
    }

    fn consume(mut self: Pin<&mut Self>, amount: usize) {
        self.remaining.start += amount;
    }
}

impl AsyncRead for WorkerOutput {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let bytes = ready!(self.as_mut().poll_fill_buf(cx))?;
        let n = bytes.len().min(out.remaining());
        out.put_slice(&bytes[..n]);
        self.consume(n);
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::super::callback_http::reserve_addr;
    use super::*;
    use clap::Parser;
    use std::{
        env, fs,
        net::{TcpListener, TcpStream},
        os::{fd::FromRawFd, unix::fs::PermissionsExt},
        path::Path,
        process::{Child as Process, Command as Spawn, Output},
        thread::sleep,
    };

    const AGY: &[u8] = br#"["agy","login"]"#;
    const START: &str = r#"
        echo 'untrusted-child-stderr' >&2
        echo '{"type":"ready","version":1,"host":"workstation","user":"alice"}'
        IFS= read -r start
        printf '%s\n' "$start" > start
    "#;
    const ALREADY: &str = r#"echo '{"type":"done","version":1,"outcome":"already_signed_in"}'"#;
    const SIGNED: &str = r#"echo '{"type":"done","version":1,"outcome":"signed_in"}'"#;
    const OPEN: &str = r#"
        printf '%s\n' "$@" > opened
        echo 'opener-secret'
        echo 'opener-secret' >&2
    "#;
    // Simulate an opener that becomes a desktop session. End the fixture
    // only after the controller exits, with an independent bound on its life.
    const LONG_LIVED: &str = r#"
        n=0
        while [ "$n" -lt 100 ]; do
            if [ -e release ]; then echo alive > survived; exit 0; fi
            PATH="$ORIGINAL_PATH" sleep 0.05
            n=$((n + 1))
        done
        exit 8
    "#;
    const BLOCK: &str = r#"
        PATH="$ORIGINAL_PATH" sleep 30 &
        echo "$$ $!" > group
        wait
    "#;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        args: LoginArgs,
    }

    // Re-exec just this test so each invocation gets real stdio, PATH and Unix
    // signal handling without changing the environment of parallel unit tests.
    #[test]
    fn controller_process() {
        if let Ok(words) = env::var("LOOPBACK_TEST_ARGS") {
            let words: Vec<String> = serde_json::from_str(&words).unwrap();
            let args = Cli::parse_from(words).args;
            io::stdout().write_all(b"controller:\n").unwrap();
            match login(args) {
                Ok(()) => std::process::exit(0),
                Err(error) => {
                    eprintln!("{error}");
                    std::process::exit(error.code.into());
                }
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let result = invoke(dir.path(), &format!("{START}\n{ALREADY}"), &[], AGY);
        assert_output(result, 0, "{\"outcome\":\"already_signed_in\"}\n", "");
        assert_eq!(
            json(dir.path(), "start"),
            serde_json::json!({
                "type":"start", "version":1, "argv":["agy","login"],
                "authorization_origin":null, "timeout_seconds":300
            })
        );
    }

    fn command(dir: &Path, script: &str, extra: &[&str]) -> Spawn {
        let mut words = vec!["login", "--host", "workstation", "--user", "alice"];
        words.extend_from_slice(extra);
        words.extend(["--", "/bin/sh", "-eu", "-c", script]);
        let test = module_path!().split_once("::").unwrap().1;
        let mut command = Spawn::new(env::current_exe().unwrap());
        command
            .args([
                "--exact",
                &format!("{test}::controller_process"),
                "--nocapture",
                "--quiet",
            ])
            .current_dir(dir)
            .env("LOOPBACK_TEST_ARGS", serde_json::to_string(&words).unwrap())
            .env("ORIGINAL_PATH", env::var_os("PATH").unwrap())
            .env("PATH", dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn start(dir: &Path, script: &str, extra: &[&str], input: &[u8]) -> Process {
        let mut child = command(dir, script, extra).spawn().unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child
    }

    fn finish(mut child: Process) -> Output {
        let until = Instant::now() + Duration::from_secs(5);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= until {
                let _ = child.kill();
                let _ = child.wait();
                panic!("controller did not shut down");
            }
            sleep(Duration::from_millis(10));
        }
        child.wait_with_output().unwrap()
    }

    fn invoke(dir: &Path, script: &str, extra: &[&str], input: &[u8]) -> Output {
        finish(start(dir, script, extra, input))
    }

    fn assert_output(output: Output, code: i32, stdout: &str, stderr: &str) {
        let raw = String::from_utf8(output.stdout).unwrap();
        let (_, actual) = raw
            .split_once("controller:\n")
            .expect("missing test process marker");
        assert_eq!(String::from_utf8(output.stderr).unwrap(), stderr);
        assert_eq!(output.status.code(), Some(code));
        assert_eq!(actual, stdout);
    }

    fn json(dir: &Path, name: &str) -> serde_json::Value {
        serde_json::from_slice(&fs::read(dir.join(name)).unwrap()).unwrap()
    }

    fn opener(dir: &Path, body: &str) {
        let path = dir.join("xdg-open");
        let status = Spawn::new("/bin/sh")
            .args(["-c", r#"printf '%s' "$2" > "$1""#, "write-test-opener"])
            .arg(&path)
            .arg(format!("#!/bin/sh\n{body}"))
            .status()
            .unwrap();
        assert!(status.success());
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn auth(port: u16) -> String {
        format!(
            "https://accounts.google.com/o/oauth2/auth?state=secret&redirect_uri=http%3A%2F%2F127.0.0.1%3A{port}%2Fcb&response_type=code&scope=x+y"
        )
    }

    fn authorize(url: &str) -> String {
        let frame = serde_json::json!({"version":1, "type":"authorize", "url":url});
        format!("{START}\nprintf '%s\\n' '{frame}'\n")
    }

    fn wait_file(dir: &Path, name: &str) -> String {
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            if let Ok(data) = fs::read_to_string(dir.join(name))
                && data.ends_with('\n')
            {
                return data;
            }
            assert!(Instant::now() < until, "no {name} from fixture");
            sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn clap_and_identity_validation() {
        for invalid in [
            vec!["login", "--", "ssh"],
            vec!["login", "--host", "h", "--", "ssh"],
            vec!["login", "--user", "u", "--", "ssh"],
            vec!["login", "--host", "h", "--user", "u", "--"],
            vec!["login", "--host", "h", "--user", "u", "ssh"],
        ] {
            assert_eq!(Cli::try_parse_from(invalid).err().unwrap().exit_code(), 2);
        }
        for n in ["0", "901", "-1", "x", "1", "900"] {
            let cli = Cli::try_parse_from([
                "login",
                "--host",
                "h",
                "--user",
                "u",
                "--timeout-seconds",
                n,
                "--",
                "ssh",
                "-T",
            ]);
            if matches!(n, "1" | "900") {
                assert_eq!(cli.unwrap().args.transport, ["ssh", "-T"]);
            } else {
                assert_eq!(cli.err().unwrap().exit_code(), 2);
            }
        }
        for (host, user, exe, arg) in [
            ("", "user", "ssh", ""),
            ("a b", "user", "ssh", ""),
            ("a\0b", "user", "ssh", ""),
            ("h", "", "ssh", ""),
            ("h", "root", "ssh", ""),
            ("h", "a\tb", "ssh", ""),
            ("h", "a\0b", "ssh", ""),
            ("h", "u", "", ""),
            ("h", "u", "ssh", "\0"),
        ] {
            let cli =
                Cli::try_parse_from(["login", "--host", host, "--user", user, "--", exe, arg])
                    .unwrap();
            assert_eq!(login(cli.args).unwrap_err().code, 2);
        }
    }

    #[test]
    fn invalid_command_or_origin_never_spawns_transport() {
        let dir = tempfile::tempdir().unwrap();
        let large = vec![b' '; MAX_FRAME_BYTES + 1];
        for input in [
            b"".as_slice(),
            b"[]",
            b"[1]",
            b"private-token",
            b"[] []",
            br#"["other"]"#,
            br#"["agy","--status"]"#,
            &large,
        ] {
            let result = invoke(dir.path(), "echo bad > ran", &[], input);
            assert_eq!(result.status.code(), Some(2));
            assert!(!String::from_utf8_lossy(&result.stderr).contains("private-token"));
            assert!(String::from_utf8_lossy(&result.stdout).ends_with("controller:\n"));
        }
        let result = invoke(
            dir.path(),
            "echo bad > ran",
            &["--authorization-origin", "http://secret.invalid"],
            AGY,
        );
        assert_output(
            result,
            2,
            "",
            "invalid login command or authorization origin\n",
        );
        assert!(!dir.path().join("ran").exists());
    }

    #[test]
    fn terminal_command_input_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let (mut master, mut slave) = (-1, -1);
        // SAFETY: openpty initializes both descriptors on success. Each is
        // transferred exactly once to a File, and the master outlives the child.
        let (master, slave) = unsafe {
            assert_eq!(
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null()
                ),
                0
            );
            (fs::File::from_raw_fd(master), fs::File::from_raw_fd(slave))
        };
        let child = command(dir.path(), "exit 1", &[])
            .stdin(slave)
            .spawn()
            .unwrap();
        assert_output(
            finish(child),
            2,
            "",
            "login command requires piped or file stdin\n",
        );
        drop(master);
    }

    #[test]
    fn rejects_wrong_identity_protocol_order_extra_bytes_and_unsuccessful_transport() {
        let dir = tempfile::tempdir().unwrap();
        for (from, to) in [("workstation", "elsewhere"), ("alice", "mallory")] {
            let result = invoke(dir.path(), &START.replace(from, to), &[], AGY);
            assert_output(result, 1, "", "login worker identity mismatch\n");
            assert!(!dir.path().join("start").exists());
        }
        for script in [
            ALREADY.to_owned(),
            r#"echo '{"version":1,"type":"failed","reason":"status_failed"}'"#.to_owned(),
            format!("{START}\n{SIGNED}"),
            format!("{START}\n{ALREADY}\n{ALREADY}"),
            format!("{START}\n{ALREADY}\nprintf 'secret-token'"),
            format!("{START}\necho 'secret-token'"),
        ] {
            assert_output(
                invoke(dir.path(), &script, &[], AGY),
                1,
                "",
                "invalid login protocol\n",
            );
        }
        let script = format!("{START}\n{ALREADY}");
        let generic = invoke(
            dir.path(),
            &script,
            &["--authorization-origin", "https://provider.test"],
            br#"["other","login"]"#,
        );
        assert_output(generic, 1, "", "invalid login protocol\n");
        assert_output(
            invoke(dir.path(), &format!("{script}\nexit 9"), &[], AGY),
            1,
            "",
            "login transport failed\n",
        );
        assert_output(
            invoke(dir.path(), START, &[], AGY),
            1,
            "",
            "login transport failed\n",
        );
    }

    #[test]
    fn validates_and_binds_before_opening_then_relays_one_raw_callback() {
        let dir = tempfile::tempdir().unwrap();
        opener(dir.path(), &format!("{OPEN}{LONG_LIVED}"));
        let (_guard, addr) = reserve_addr();
        let url = auth(addr.port());
        let script = format!(
            "{}IFS= read -r cb\nprintf '%s\\n' \"$cb\" > callback\n{SIGNED}\nif read -r extra; then exit 7; fi",
            authorize(&url)
        );
        let child = start(dir.path(), &script, &[], AGY);
        assert_eq!(wait_file(dir.path(), "opened"), format!("{url}\n"));
        let mut socket = TcpStream::connect(addr).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let target = "/cb?x=a+b&code=private%2Bcode&state=secret&x=%2f";
        write!(socket, "GET {target} HTTP/1.1\r\nHost: {addr}\r\n\r\n").unwrap();
        let mut reply = String::new();
        socket.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 200"));
        assert_output(finish(child), 0, "{\"outcome\":\"signed_in\"}\n", "");
        fs::write(dir.path().join("release"), "").unwrap();
        assert_eq!(wait_file(dir.path(), "survived"), "alive\n");
        assert_eq!(
            json(dir.path(), "callback"),
            serde_json::json!({"version":1, "type":"callback", "target":target})
        );
        assert!(TcpStream::connect(addr).is_err());
    }

    #[test]
    fn invalid_flow_or_busy_port_cancels_without_browser() {
        let dir = tempfile::tempdir().unwrap();
        opener(dir.path(), OPEN);
        let busy = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = auth(busy.local_addr().unwrap().port());
        for (auth, reason) in [
            (
                url.replace("accounts.google.com", "secret.invalid"),
                "invalid login flow\n",
            ),
            (url, "callback port busy\n"),
        ] {
            let script = format!("echo $$ > leader\n{}read -r cb", authorize(&auth));
            assert_output(invoke(dir.path(), &script, &[], AGY), 1, "", reason);
            let pid = wait_file(dir.path(), "leader");
            assert!(!Path::new(&format!("/proc/{}", pid.trim())).exists());
            assert!(!dir.path().join("opened").exists());
        }
    }

    #[test]
    fn missing_and_failing_openers_abort_transport_and_release_port() {
        for install in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            if install {
                opener(dir.path(), &format!("{OPEN}\nexit 8"));
            }
            let (_guard, addr) = reserve_addr();
            let script = format!(
                "echo $$ > leader\n{}read -r cb",
                authorize(&auth(addr.port()))
            );
            assert_output(
                invoke(dir.path(), &script, &[], AGY),
                1,
                "",
                "could not open browser\n",
            );
            let pid = wait_file(dir.path(), "leader");
            assert!(!Path::new(&format!("/proc/{}", pid.trim())).exists());
            drop(TcpListener::bind(addr).unwrap());
        }
    }

    #[test]
    fn worker_failure_and_exit_while_awaiting_callback_are_terminal() {
        for (response, reason) in [
            (
                r#"echo '{"version":1,"type":"failed","reason":"status_failed"}'"#,
                "remote login status check failed\n",
            ),
            (SIGNED, "invalid login protocol\n"),
            ("exit 0", "login transport failed\n"),
            // A descendant retains stdout, so EOF cannot reveal leader exit.
            (
                "PATH=\"$ORIGINAL_PATH\" sleep 10 & exit 0",
                "login transport failed\n",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            opener(dir.path(), OPEN);
            let (_guard, addr) = reserve_addr();
            let script = format!(
                "{}while [ ! -e opened ]; do PATH=\"$ORIGINAL_PATH\" sleep 0.01; done\n{response}\nread -r cb",
                authorize(&auth(addr.port()))
            );
            assert_output(invoke(dir.path(), &script, &[], AGY), 1, "", reason);
            drop(TcpListener::bind(addr).unwrap());
        }
    }

    #[test]
    fn deadline_does_not_join_reader_blocked_before_eof() {
        let dir = tempfile::tempdir().unwrap();
        let mut child = command(dir.path(), "echo bad > ran", &["--timeout-seconds", "1"])
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(AGY).unwrap();
        assert_output(finish(child), 1, "", "login timed out\n");
        assert!(!dir.path().join("ran").exists());
    }

    #[test]
    fn deadline_and_signals_reap_the_transport_and_stop_its_descendants() {
        for sig in [
            None,
            Some(libc::SIGINT),
            Some(libc::SIGTERM),
            Some(libc::SIGHUP),
        ] {
            let dir = tempfile::tempdir().unwrap();
            opener(dir.path(), &format!("{OPEN}{LONG_LIVED}"));
            let (_guard, addr) = reserve_addr();
            let script = format!("{}{BLOCK}", authorize(&auth(addr.port())));
            let child = start(dir.path(), &script, &["--timeout-seconds", "1"], AGY);
            let group = wait_file(dir.path(), "group");
            let (leader, descendant) = group.trim().split_once(' ').unwrap();
            wait_file(dir.path(), "opened");
            if let Some(sig) = sig {
                // SAFETY: this PID belongs to the unreaped test subprocess.
                assert_eq!(unsafe { libc::kill(child.id() as libc::pid_t, sig) }, 0);
            }
            let reason = if sig.is_some() {
                "login cancelled\n"
            } else {
                "login timed out\n"
            };
            assert_output(finish(child), 1, "", reason);
            fs::write(dir.path().join("release"), "").unwrap();
            assert_eq!(wait_file(dir.path(), "survived"), "alive\n");
            assert!(!Path::new(&format!("/proc/{leader}")).exists());
            let until = Instant::now() + Duration::from_secs(1);
            while let Ok(stat) = fs::read_to_string(format!("/proc/{descendant}/stat")) {
                if stat.contains(") Z ") {
                    break;
                }
                assert!(Instant::now() < until, "transport descendant survived");
                sleep(Duration::from_millis(10));
            }
            drop(TcpListener::bind(addr).unwrap());
        }
    }
}
