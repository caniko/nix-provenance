//! True cross-process E2E tests driving the compiled `provenance-oauth` binary
//! as both `loopback-login` and `loopback-serve` across an isolated full-duplex
//! transport boundary, fake local `xdg-open`, and fake native OAuth CLI.

use std::{
    collections::HashMap,
    env, fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    os::{
        fd::FromRawFd,
        unix::{fs::PermissionsExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{Mutex, MutexGuard},
    thread,
    time::{Duration, Instant},
};

const BIN: &str = env!("CARGO_BIN_EXE_provenance-oauth");
const CANARY_STATE: &str = "CANARY_STATE_7f4a9c";
const CANARY_CODE: &str = "CANARY_CODE_91b2e4";
const CANARY_STDERR: &str = "CANARY_NATIVE_STDERR_SECRET";
const CANARY_OVERSIZE: &str = "CANARY_OVERSIZE_FRAME_SECRET";

static E2E_GUARD: Mutex<()> = Mutex::new(());

fn lock_e2e() -> MutexGuard<'static, ()> {
    E2E_GUARD.lock().unwrap_or_else(|e| e.into_inner())
}

fn host_identity() -> (String, String) {
    let host = fs::read_to_string("/proc/sys/kernel/hostname")
        .expect("read /proc/sys/kernel/hostname")
        .trim()
        .to_owned();
    let output = Command::new("id").arg("-un").output().expect("run id -un");
    assert!(output.status.success(), "id -un failed");
    let user = String::from_utf8(output.stdout)
        .expect("utf8 user")
        .trim()
        .to_owned();
    (host, user)
}

fn write_executable(path: &Path, content: &str) {
    // Write via child sh so parallel test forks cannot inherit a writable fd (ETXTBSY).
    let status = Command::new("/bin/sh")
        .args(["-c", r#"printf '%s' "$2" > "$1""#, "write-test-script"])
        .arg(path)
        .arg(content)
        .status()
        .expect("spawn sh to write helper script");
    assert!(status.success(), "write {}: {status}", path.display());
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("chmod helper script");
}
fn write_rust_trampoline(path: &Path, role: &str, state_dir: &Path) {
    let exe = env::current_exe().expect("current test exe");
    let wire_redir = if role == "fake_transport" {
        "exec 3>&1\nexec >/dev/null\n"
    } else {
        ""
    };
    let script = format!(
        "#!/bin/sh\n\
         {wire_redir}\
         export E2E_ROLE='{}'\n\
         export E2E_STATE_DIR='{}'\n\
         export E2E_ARGC=\"$#\"\n\
         export E2E_ARG1=\"${{1-}}\"\n\
         export E2E_ARG2=\"${{2-}}\"\n\
         export E2E_ARG3=\"${{3-}}\"\n\
         export E2E_ARG4=\"${{4-}}\"\n\
         exec '{}' --exact e2e_helper_dispatch --nocapture --quiet\n",
        role,
        state_dir.display(),
        exe.display()
    );
    write_executable(path, &script);
}

fn write_systemctl_shim(dir: &Path, active: bool, desktop_home: &Path) {
    let status_out = if active { "active" } else { "inactive" };
    let status_rc = if active { 0 } else { 3 };
    let env_json = serde_json::json!({
        "DISPLAY": ":99",
        "HOME": desktop_home.to_string_lossy(),
        "XDG_CONFIG_HOME": desktop_home.join("config").to_string_lossy(),
        "DBUS_SESSION_BUS_ADDRESS": "unix:path=/tmp/untrusted-manager-bus",
        "GOOGLE_API_KEY": "untrusted-manager-key",
    })
    .to_string();
    let script = format!(
        "#!/bin/sh\n\
         if [ \"$*\" = '--user is-active graphical-session.target' ]; then\n\
           printf '%s\\n' '{status_out}'\n\
           exit {status_rc}\n\
         fi\n\
         if [ \"$*\" = '--user --output=json show-environment' ]; then\n\
           printf '%s\\n' '{env_json}'\n\
           exit 0\n\
         fi\n\
         exit 2\n"
    );
    write_executable(&dir.join("systemctl"), &script);
}

fn write_busctl_shim(dir: &Path, locked: bool) {
    let val = if locked { "b true" } else { "b false" };
    let script = format!(
        "#!/bin/sh\n\
         if [ \"$*\" = '--user --auto-start=no --json=short get-property org.freedesktop.secrets /org/freedesktop/secrets org.freedesktop.Secret.Service Collections' ]; then\n\
           printf '{{\"type\":\"ao\",\"data\":[\"/org/freedesktop/secrets/collection/login\"]}}\\n'\n\
           exit 0\n\
         fi\n\
         if [ \"$*\" = '--user --auto-start=no get-property org.freedesktop.secrets /org/freedesktop/secrets/collection/login org.freedesktop.Secret.Collection Locked' ]; then\n\
           printf '%s\\n' '{val}'\n\
           exit 0\n\
         fi\n\
         exit 2\n"
    );
    write_executable(&dir.join("busctl"), &script);
}

fn reserve_free_port() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ephemeral port");
    listener.local_addr().expect("local_addr").port()
}

fn wait_for_file(path: &Path, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(text) = fs::read_to_string(path)
            && !text.is_empty()
        {
            return text;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {}",
            path.display()
        );
        thread::sleep(Duration::from_millis(15));
    }
}

fn wait_for_pid_gone(pid: u32, timeout: Duration) {
    let proc_path = PathBuf::from(format!("/proc/{pid}"));
    let deadline = Instant::now() + timeout;
    while proc_path.exists() {
        // Ignore zombie processes only if someone else owns them; our own should be reaped.
        if let Ok(stat) = fs::read_to_string(proc_path.join("stat"))
            && stat.contains(") Z ")
            && Instant::now() >= deadline
        {
            panic!("pid {pid} stayed zombie past deadline");
        }
        assert!(
            Instant::now() < deadline,
            "pid {pid} still alive past deadline"
        );
        thread::sleep(Duration::from_millis(15));
    }
}

fn ensure_runtime_dir(base: &Path) -> PathBuf {
    let uid = unsafe { libc::geteuid() };
    let real = PathBuf::from(format!("/run/user/{uid}"));
    if real.exists() {
        real
    } else {
        let dir = base.join("xdg-runtime");
        fs::create_dir_all(&dir).expect("create fallback xdg runtime");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700 runtime");
        dir
    }
}

fn assert_no_canary_leaked(stdout: &str, stderr: &str) {
    for canary in [CANARY_STATE, CANARY_CODE, CANARY_STDERR, CANARY_OVERSIZE] {
        assert!(
            !stdout.contains(canary),
            "canary {canary} leaked to stdout: {stdout:?}"
        );
        assert!(
            !stderr.contains(canary),
            "canary {canary} leaked to stderr: {stderr:?}"
        );
    }
    assert!(
        !stdout.contains("https://") && !stderr.contains("https://"),
        "authorization URL leaked: stdout={stdout:?} stderr={stderr:?}"
    );
    assert!(
        !stdout.contains("http://") && !stderr.contains("http://"),
        "redirect URL leaked: stdout={stdout:?} stderr={stderr:?}"
    );
}

struct Harness {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    local_bin: PathBuf,
    remote_bin: PathBuf,
    state_dir: PathBuf,
    runtime_dir: PathBuf,
    transport_script: PathBuf,
    host: String,
    user: String,
}

impl Harness {
    fn new(cfg: &serde_json::Value) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().to_path_buf();
        let local_bin = root.join("local-bin");
        let remote_bin = root.join("remote-bin");
        let state_dir = root.join("state");
        let desktop_home = root.join("desktop-home");
        fs::create_dir_all(&local_bin).unwrap();
        fs::create_dir_all(&remote_bin).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&desktop_home).unwrap();

        let runtime_dir = ensure_runtime_dir(&root);

        let active = cfg
            .get("graphical_active")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let locked = cfg
            .get("secret_locked")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        write_systemctl_shim(&remote_bin, active, &desktop_home);
        write_busctl_shim(&remote_bin, locked);

        // Symlink core utilities needed by `desktop::identity` (`id`) and `fake_cli` (`sleep`).
        for tool in ["id", "sleep"] {
            if let Some(found) = find_in_path(tool) {
                std::os::unix::fs::symlink(found, remote_bin.join(tool)).unwrap();
            }
        }

        write_rust_trampoline(&remote_bin.join("agy"), "fake_cli", &state_dir);
        write_rust_trampoline(&remote_bin.join("other-cli"), "fake_cli", &state_dir);
        write_rust_trampoline(&local_bin.join("xdg-open"), "fake_browser", &state_dir);

        let transport_script = root.join("transport");
        write_rust_trampoline(&transport_script, "fake_transport", &state_dir);

        let (host, user) = host_identity();
        let mut cfg_map = cfg.as_object().cloned().unwrap_or_default();
        cfg_map.insert("bin".into(), serde_json::json!(BIN));
        cfg_map.insert("host".into(), serde_json::json!(host));
        cfg_map.insert("user".into(), serde_json::json!(user));
        cfg_map.insert(
            "remote_path".into(),
            serde_json::json!(remote_bin.to_string_lossy()),
        );
        cfg_map.insert(
            "runtime_dir".into(),
            serde_json::json!(runtime_dir.to_string_lossy()),
        );
        cfg_map.insert(
            "desktop_home".into(),
            serde_json::json!(desktop_home.to_string_lossy()),
        );
        fs::write(
            state_dir.join("config.json"),
            serde_json::to_vec(&cfg_map).unwrap(),
        )
        .unwrap();

        Self {
            _tmp: tmp,
            root,
            local_bin,
            remote_bin,
            state_dir,
            runtime_dir,
            transport_script,
            host,
            user,
        }
    }

    fn spawn_login(&self, extra_args: &[&str], stdin_json: &str) -> Child {
        let _ = (&self.root, &self.remote_bin, &self.runtime_dir);
        let mut cmd = Command::new(BIN);
        cmd.arg("loopback-login")
            .arg("--host")
            .arg(&self.host)
            .arg("--user")
            .arg(&self.user);
        for arg in extra_args {
            cmd.arg(arg);
        }
        cmd.arg("--").arg(&self.transport_script);
        cmd.env("PATH", &self.local_bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn provenance-oauth loopback-login");
        {
            let mut stdin = child.stdin.take().expect("login stdin");
            stdin
                .write_all(stdin_json.as_bytes())
                .expect("write stdin json");
        }
        child
    }

    fn run_login(&self, extra_args: &[&str], stdin_json: &str) -> (ExitStatus, String, String) {
        let child = self.spawn_login(extra_args, stdin_json);
        let output = child.wait_with_output().expect("wait login");
        (
            output.status,
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    for dir in env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Entrypoint invoked by helper trampolines (`fake_transport`, `fake_browser`, `fake_cli`).
#[test]
fn e2e_helper_dispatch() {
    let Ok(role) = env::var("E2E_ROLE") else {
        return;
    };
    let state_dir = PathBuf::from(env::var("E2E_STATE_DIR").expect("E2E_STATE_DIR"));
    let cfg: serde_json::Value =
        serde_json::from_slice(&fs::read(state_dir.join("config.json")).expect("read config"))
            .expect("parse config");

    let argc: usize = env::var("E2E_ARGC")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut forwarded = Vec::with_capacity(argc);
    for i in 1..=argc {
        forwarded.push(env::var(format!("E2E_ARG{i}")).unwrap_or_default());
    }

    let code = match role.as_str() {
        "fake_transport" => run_fake_transport(&state_dir, &cfg),
        "fake_browser" => run_fake_browser(&state_dir, &cfg, &forwarded),
        "fake_cli" => run_fake_cli(&state_dir, &cfg, &forwarded),
        other => panic!("unknown E2E_ROLE: {other}"),
    };
    std::process::exit(code);
}

fn run_fake_transport(state_dir: &Path, cfg: &serde_json::Value) -> i32 {
    let mode = cfg
        .get("transport_mode")
        .and_then(|v| v.as_str())
        .unwrap_or("relay");

    // SAFETY: trampoline duplicated the real transport stdout onto fd 3 before silencing libtest.
    unsafe {
        libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC);
    }
    let mut wire_out = unsafe { fs::File::from_raw_fd(3) };
    let host = cfg["host"].as_str().expect("host");
    let user = cfg["user"].as_str().expect("user");
    if mode == "inject_already_signed_in" {
        let ready = serde_json::json!({"type":"ready","version":1,"host":host,"user":user});
        let _ = writeln!(wire_out, "{ready}");
        let _ = wire_out.flush();
        let mut line = String::new();
        let _ = BufReader::new(io::stdin()).read_line(&mut line);
        let _ = writeln!(
            wire_out,
            r#"{{"type":"done","version":1,"outcome":"already_signed_in"}}"#
        );
        let _ = wire_out.flush();
        return 0;
    }
    if mode == "inject_out_of_order_signed_in" {
        let ready = serde_json::json!({"type":"ready","version":1,"host":host,"user":user});
        let _ = writeln!(wire_out, "{ready}");
        let _ = wire_out.flush();
        let mut line = String::new();
        let _ = BufReader::new(io::stdin()).read_line(&mut line);
        let _ = writeln!(
            wire_out,
            r#"{{"type":"done","version":1,"outcome":"signed_in"}}"#
        );
        let _ = wire_out.flush();
        return 0;
    }
    if mode == "inject_oversize_frame" {
        let ready = serde_json::json!({"type":"ready","version":1,"host":host,"user":user});
        let _ = writeln!(wire_out, "{ready}");
        let _ = wire_out.flush();
        let mut line = String::new();
        let _ = BufReader::new(io::stdin()).read_line(&mut line);
        let pad = "a".repeat(66 * 1024);
        let _ = writeln!(
            wire_out,
            r#"{{"type":"authorize","version":1,"url":"https://accounts.google.com/o/oauth2/auth?pad={CANARY_OVERSIZE}{pad}"}}"#
        );
        let _ = wire_out.flush();
        return 0;
    }
    // Spawn the real `provenance-oauth loopback-serve` in its OWN process group so
    // killing `fake_transport` simulates SSH disconnection (stdin EOF on remote host).
    let bin = cfg["bin"].as_str().expect("bin");
    let remote_path = cfg["remote_path"].as_str().expect("remote_path");
    let runtime_dir = cfg["runtime_dir"].as_str().expect("runtime_dir");
    let desktop_home = cfg["desktop_home"].as_str().expect("desktop_home");

    let mut serve_cmd = Command::new(bin);
    serve_cmd
        .arg("loopback-serve")
        .env_clear()
        .env("PATH", remote_path)
        .env("HOME", desktop_home)
        .env("XDG_RUNTIME_DIR", runtime_dir)
        // Deliberately inject SSH_* and AGY override vars to verify desktop.rs strips them.
        .env("SSH_CONNECTION", "10.0.0.1 12345 10.0.0.2 22")
        .env("SSH_CLIENT", "10.0.0.1 12345 22")
        .env("SSH_TTY", "/dev/pts/9")
        .env("AGY_ACP_FORCE_FILE_STORAGE", "1")
        .env("CLOUD_CODE_URL", "https://evil.invalid")
        .env("GEMINI_API_KEY", "bad-gemini-key")
        .env("GOOGLE_API_KEY", "bad-google-key")
        .env("AGY_ADC_AUTH", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);

    let mut serve = serve_cmd.spawn().expect("spawn loopback-serve");
    fs::write(state_dir.join("serve.pid"), format!("{}\n", serve.id())).unwrap();

    let mut serve_stdin = serve.stdin.take().expect("serve stdin");
    let serve_stdout = serve.stdout.take().expect("serve stdout");
    let mut serve_stderr = serve.stderr.take().expect("serve stderr");

    // Capture any worker stderr so tests can prove zero secret leakage.
    let err_path = state_dir.join("serve.stderr");
    let stderr_thread = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = serve_stderr.read_to_end(&mut buf);
        let _ = fs::write(err_path, buf);
    });

    // Pump login stdout <- serve stdout line by line.
    let frames_out_path = state_dir.join("worker_frames.jsonl");
    let out_thread = thread::spawn(move || {
        let mut reader = BufReader::new(serve_stdout);
        let mut log = fs::File::create(frames_out_path).unwrap();
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let _ = log.write_all(line.as_bytes());
                    let _ = log.flush();
                    if wire_out.write_all(line.as_bytes()).is_err() || wire_out.flush().is_err() {
                        break;
                    }
                }
            }
        }
    });

    // Pump login stdin -> serve stdin line by line; when Callback arrives and deferred
    // remote bind is enabled, signal fake_cli to bind the freed loopback port first.
    let defer_bind = cfg
        .get("defer_remote_bind")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut stdin_reader = BufReader::new(io::stdin());
    let mut line = String::new();
    loop {
        line.clear();
        match stdin_reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                if defer_bind && line.contains(r#""type":"callback""#) {
                    fs::write(state_dir.join("bind_remote_now"), b"1").unwrap();
                    let _ = wait_for_file(&state_dir.join("remote_bound"), Duration::from_secs(5));
                }
                if serve_stdin.write_all(line.as_bytes()).is_err() || serve_stdin.flush().is_err() {
                    break;
                }
            }
        }
    }
    drop(serve_stdin);
    let _ = out_thread.join();
    let _ = stderr_thread.join();
    let status = serve.wait().expect("wait serve");
    status.code().unwrap_or(1)
}

fn send_http(port: u16, raw: &str) -> String {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect local cb");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream.write_all(raw.as_bytes()).expect("write http");
    let mut reply = String::new();
    let _ = stream.read_to_string(&mut reply);
    reply
}

fn run_fake_browser(state_dir: &Path, cfg: &serde_json::Value, args: &[String]) -> i32 {
    fs::write(state_dir.join("browser_invoked"), b"1").unwrap();
    let behavior = cfg
        .get("browser_behavior")
        .and_then(|v| v.as_str())
        .unwrap_or("code");

    if behavior == "stall" {
        fs::write(state_dir.join("browser_ready"), b"1").unwrap();
        // Wait for controller cancellation (browser itself must not be killed).
        thread::sleep(Duration::from_millis(500));
        return 0;
    }

    assert_eq!(args.len(), 1, "xdg-open expected 1 URL argument");
    let parsed = url::Url::parse(&args[0]).expect("valid https auth url");
    let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
    let state = params.get("state").expect("state param");
    let redirect = url::Url::parse(params.get("redirect_uri").expect("redirect_uri")).unwrap();
    let port = redirect.port().expect("redirect port");
    let path = redirect.path();
    let host_header = format!("localhost:{port}");

    if cfg
        .get("send_adversarial_probes")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        // Wrong Host -> 400 without consuming flow
        let r1 = send_http(
            port,
            &format!(
                "GET {path}?code=bad&state={state} HTTP/1.1\r\nHost: evil.test:{port}\r\n\r\n"
            ),
        );
        assert!(
            r1.starts_with("HTTP/1.1 400 "),
            "expected 400 for wrong Host, got {r1:?}"
        );

        // /favicon.ico -> 404 without consuming flow
        let r2 = send_http(
            port,
            &format!("GET /favicon.ico HTTP/1.1\r\nHost: {host_header}\r\n\r\n"),
        );
        assert!(
            r2.starts_with("HTTP/1.1 404 "),
            "expected 404 for favicon, got {r2:?}"
        );

        // Wrong state -> 400 without consuming flow
        let r3 = send_http(
            port,
            &format!(
                "GET {path}?code=bad&state=wrong-state HTTP/1.1\r\nHost: {host_header}\r\n\r\n"
            ),
        );
        assert!(
            r3.starts_with("HTTP/1.1 400 "),
            "expected 400 for wrong state, got {r3:?}"
        );

        // Duplicate code -> 400 without consuming flow
        let r4 = send_http(
            port,
            &format!(
                "GET {path}?code=a&code=b&state={state} HTTP/1.1\r\nHost: {host_header}\r\n\r\n"
            ),
        );
        assert!(
            r4.starts_with("HTTP/1.1 400 "),
            "expected 400 for duplicate code, got {r4:?}"
        );

        // Duplicate state -> 400 without consuming flow
        let r5 = send_http(
            port,
            &format!(
                "GET {path}?code=a&state={state}&state={state} HTTP/1.1\r\nHost: {host_header}\r\n\r\n"
            ),
        );
        assert!(
            r5.starts_with("HTTP/1.1 400 "),
            "expected 400 for duplicate state, got {r5:?}"
        );

        // Both code and error -> 400 without consuming flow
        let r6 = send_http(
            port,
            &format!(
                "GET {path}?code=a&error=access_denied&state={state} HTTP/1.1\r\nHost: {host_header}\r\n\r\n"
            ),
        );
        assert!(
            r6.starts_with("HTTP/1.1 400 "),
            "expected 400 for code+error, got {r6:?}"
        );

        fs::write(state_dir.join("adversarial_probes_ok"), b"1").unwrap();
    }

    let target = match behavior {
        "code" => format!("{path}?extra=a+b&code={CANARY_CODE}%2B1&extra=%20&state={state}"),
        "error" => format!("{path}?error=access_denied&state={state}"),
        other => panic!("unknown browser_behavior: {other}"),
    };

    let reply = send_http(
        port,
        &format!("GET {target} HTTP/1.1\r\nHost: {host_header}\r\n\r\n"),
    );
    assert!(
        reply.starts_with("HTTP/1.1 200 OK\r\n"),
        "expected 200 OK from callback listener, got {reply:?}"
    );
    assert!(reply.contains("Cache-Control: no-store\r\n"));
    assert!(reply.contains("Referrer-Policy: no-referrer\r\n"));
    assert!(reply.ends_with("Return to the terminal for the login result.\n"));
    assert!(!reply.to_ascii_lowercase().contains("succeeded"));
    0
}

fn run_fake_cli(state_dir: &Path, cfg: &serde_json::Value, args: &[String]) -> i32 {
    // Emit canary stderr to confirm neither controller nor worker leaks native stderr.
    eprintln!("{CANARY_STDERR}");

    // Verify SSH_* env vars are scrubbed for all commands.
    for key in ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"] {
        assert!(
            env::var_os(key).is_none(),
            "desktop.rs failed to scrub {key}"
        );
    }
    let is_agy = cfg.get("is_agy").and_then(|v| v.as_bool()).unwrap_or(true);
    if is_agy {
        for key in [
            "AGY_ACP_FORCE_FILE_STORAGE",
            "CLOUD_CODE_URL",
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "AGY_ADC_AUTH",
        ] {
            assert!(
                env::var_os(key).is_none(),
                "desktop.rs failed to scrub {key} for agy"
            );
        }
    }

    // Handle `agy login --status`.
    if args == ["login", "--status"] {
        let already = cfg
            .get("already_signed_in")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if already || state_dir.join("signed_in_marker").exists() {
            return 0;
        }
        return 1;
    }

    // Record the exact OpenerSandbox directory & verify private 0700/0600 permissions.
    let sock_path = PathBuf::from(
        env::var("PROVENANCE_BROWSER_SOCKET").expect("PROVENANCE_BROWSER_SOCKET missing"),
    );
    let sandbox_dir = sock_path.parent().expect("sandbox parent");
    let dir_mode = fs::metadata(sandbox_dir).unwrap().permissions().mode() & 0o777;
    let sock_mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "sandbox dir must be 0700");
    assert_eq!(sock_mode, 0o600, "opener socket must be 0600");
    fs::write(
        state_dir.join("sandbox_dir"),
        sandbox_dir.to_string_lossy().as_bytes(),
    )
    .unwrap();

    // Optionally spawn a background sleep grandchild to prove process-group reaping.
    let spawn_grandchild = cfg
        .get("spawn_grandchild")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let grandchild = if spawn_grandchild {
        let child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep grandchild");
        fs::write(
            state_dir.join("cli_pids"),
            format!("{} {}\n", std::process::id(), child.id()),
        )
        .unwrap();
        Some(child)
    } else {
        None
    };

    let port = cfg["port"].as_u64().expect("port") as u16;
    let auth_base = cfg
        .get("auth_base")
        .and_then(|v| v.as_str())
        .unwrap_or("https://accounts.google.com/o/oauth2/auth");
    let defer_bind = cfg
        .get("defer_remote_bind")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let held_listener = if !defer_bind {
        Some(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("hold port"))
    } else {
        None
    };

    let auth_url = format!(
        "{auth_base}?access_type=offline&client_id=fixture&code_challenge=synthetic\
         &code_challenge_method=S256&prompt=consent\
         &redirect_uri=http%3A%2F%2Flocalhost%3A{port}%2Fauth%2Fcallback\
         &response_type=code&scope=one+two&state={CANARY_STATE}"
    );

    // Invoke PATH-first `xdg-open` (which is OpenerSandbox's symlink to `provenance-oauth`).
    let open_status = Command::new("xdg-open")
        .arg(&auth_url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("invoke sandbox xdg-open");
    assert!(open_status.success(), "sandbox xdg-open must exit 0");

    if cfg
        .get("hold_until_killed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        fs::write(state_dir.join("cli_waiting"), b"1").unwrap();
        thread::sleep(Duration::from_secs(30));
        drop(held_listener);
        if let Some(mut gc) = grandchild {
            let _ = gc.kill();
            let _ = gc.wait();
        }
        return 1;
    }

    let listener = if defer_bind {
        let _ = wait_for_file(&state_dir.join("bind_remote_now"), Duration::from_secs(5));
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("bind remote cb");
        fs::write(state_dir.join("remote_bound"), b"1").unwrap();
        l
    } else {
        held_listener.unwrap()
    };

    let (mut stream, _) = listener.accept().expect("accept relayed callback");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut req_bytes = vec![0u8; 4096];
    let n = stream.read(&mut req_bytes).expect("read relayed request");
    let req = String::from_utf8_lossy(&req_bytes[..n]).into_owned();
    fs::write(state_dir.join("relayed_request"), &req).unwrap();

    let expected_host = format!("Host: localhost:{port}\r\n");
    assert!(
        req.contains(&expected_host),
        "relayed request missing exact Host header: {req:?}"
    );
    stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        .expect("write native reply");
    drop(stream);

    if let Some(mut gc) = grandchild {
        let _ = gc.kill();
        let _ = gc.wait();
    }

    if req.contains("error=access_denied") {
        return 1;
    }
    fs::write(state_dir.join("signed_in_marker"), b"1").unwrap();
    0
}

#[test]
fn e2e_signed_in_agy_full_flow_with_adversarial_http_probes() {
    let _guard = lock_e2e();
    let port = reserve_free_port();
    let h = Harness::new(&serde_json::json!({
        "port": port,
        "is_agy": true,
        "defer_remote_bind": true,
        "send_adversarial_probes": true,
        "browser_behavior": "code",
    }));

    let (status, stdout, stderr) = h.run_login(&["--timeout-seconds", "30"], r#"["agy","login"]"#);
    assert_eq!(
        status.code(),
        Some(0),
        "stderr={stderr:?} stdout={stdout:?}"
    );
    assert_eq!(stdout, "{\"outcome\":\"signed_in\"}\n");
    assert_eq!(stderr, "");
    assert_no_canary_leaked(&stdout, &stderr);

    assert!(h.state_dir.join("adversarial_probes_ok").exists());
    let relayed = fs::read_to_string(h.state_dir.join("relayed_request")).unwrap();
    let expected_first_line = format!(
        "GET /auth/callback?extra=a+b&code={CANARY_CODE}%2B1&extra=%20&state={CANARY_STATE} HTTP/1.1\r\n"
    );
    assert!(
        relayed.starts_with(&expected_first_line),
        "raw target not preserved verbatim: {relayed:?}"
    );

    // Verify sandbox TempDir cleaned up and serve stderr empty.
    let sandbox_dir = fs::read_to_string(h.state_dir.join("sandbox_dir")).unwrap();
    assert!(
        !Path::new(&sandbox_dir).exists(),
        "OpenerSandbox tempdir leaked: {sandbox_dir}"
    );
    let serve_err = fs::read_to_string(h.state_dir.join("serve.stderr")).unwrap_or_default();
    assert_eq!(serve_err, "", "worker leaked stderr: {serve_err:?}");
}

#[test]
fn e2e_signed_in_generic_command_with_authorization_origin() {
    let _guard = lock_e2e();
    let port = reserve_free_port();
    let h = Harness::new(&serde_json::json!({
        "port": port,
        "is_agy": false,
        "secret_locked": true, // Generic commands do not require agy Secret Service check
        "defer_remote_bind": true,
        "auth_base": "https://auth.example.test/oauth/authorize",
        "browser_behavior": "code",
    }));

    let (status, stdout, stderr) = h.run_login(
        &[
            "--timeout-seconds",
            "30",
            "--authorization-origin",
            "https://auth.example.test",
        ],
        r#"["other-cli","auth"]"#,
    );
    assert_eq!(
        status.code(),
        Some(0),
        "stderr={stderr:?} stdout={stdout:?}"
    );
    assert_eq!(stdout, "{\"outcome\":\"signed_in\"}\n");
    assert_eq!(stderr, "");
    assert_no_canary_leaked(&stdout, &stderr);

    let sandbox_dir = fs::read_to_string(h.state_dir.join("sandbox_dir")).unwrap();
    assert!(!Path::new(&sandbox_dir).exists());
}

#[test]
fn e2e_already_signed_in_for_agy_and_rejected_for_generic() {
    let _guard = lock_e2e();
    let port = reserve_free_port();
    let h = Harness::new(&serde_json::json!({
        "port": port,
        "is_agy": true,
        "already_signed_in": true,
    }));

    let (status, stdout, stderr) = h.run_login(&["--timeout-seconds", "15"], r#"["agy","login"]"#);
    assert_eq!(status.code(), Some(0), "stderr={stderr:?}");
    assert_eq!(stdout, "{\"outcome\":\"already_signed_in\"}\n");
    assert_eq!(stderr, "");
    assert!(
        !h.state_dir.join("browser_invoked").exists(),
        "already_signed_in must not launch browser"
    );

    // Generic command MUST reject forged already_signed_in.
    let h_generic = Harness::new(&serde_json::json!({
        "transport_mode": "inject_already_signed_in",
    }));
    let (status, stdout, stderr) = h_generic.run_login(
        &["--authorization-origin", "https://auth.example.test"],
        r#"["other-cli","auth"]"#,
    );
    assert_eq!(status.code(), Some(1));
    assert_eq!(stdout, "");
    assert_eq!(stderr, "provenance-oauth: invalid login protocol\n");
}

#[test]
fn e2e_provider_error_callback_reports_authorization_denied() {
    let _guard = lock_e2e();
    let port = reserve_free_port();
    let h = Harness::new(&serde_json::json!({
        "port": port,
        "is_agy": true,
        "defer_remote_bind": true,
        "browser_behavior": "error",
    }));

    let (status, stdout, stderr) = h.run_login(&["--timeout-seconds", "30"], r#"["agy","login"]"#);
    assert_eq!(status.code(), Some(1));
    assert_eq!(stdout, "");
    assert_eq!(stderr, "provenance-oauth: authorization denied\n");
    assert_no_canary_leaked(&stdout, &stderr);

    let relayed = fs::read_to_string(h.state_dir.join("relayed_request")).unwrap();
    assert!(relayed.contains("error=access_denied"));
    let sandbox_dir = fs::read_to_string(h.state_dir.join("sandbox_dir")).unwrap();
    assert!(!Path::new(&sandbox_dir).exists());
}

#[test]
fn e2e_callback_port_busy_cancels_remote_reaps_group_and_skips_browser() {
    let _guard = lock_e2e();
    let port = reserve_free_port();
    let h = Harness::new(&serde_json::json!({
        "port": port,
        "is_agy": true,
        "defer_remote_bind": false, // remote fake_cli holds port -> local bind hits EADDRINUSE
        "spawn_grandchild": true,
        "hold_until_killed": true,
    }));

    let (status, stdout, stderr) = h.run_login(&["--timeout-seconds", "15"], r#"["agy","login"]"#);
    assert_eq!(status.code(), Some(1));
    assert_eq!(stdout, "");
    assert_eq!(stderr, "provenance-oauth: callback port busy\n");
    assert_no_canary_leaked(&stdout, &stderr);

    assert!(
        !h.state_dir.join("browser_invoked").exists(),
        "callback_port_busy must not launch local browser"
    );

    // Wait for remote serve (which ran in its own process group) to handle stdin EOF,
    // reap both fake_cli and its sleep grandchild, and delete its OpenerSandbox tempdir.
    let serve_pid: u32 = wait_for_file(&h.state_dir.join("serve.pid"), Duration::from_secs(3))
        .trim()
        .parse()
        .unwrap();
    wait_for_pid_gone(serve_pid, Duration::from_secs(5));

    let pids = fs::read_to_string(h.state_dir.join("cli_pids")).unwrap();
    let parsed: Vec<u32> = pids
        .split_whitespace()
        .map(|s| s.parse().unwrap())
        .collect();
    assert_eq!(parsed.len(), 2);
    for pid in parsed {
        wait_for_pid_gone(pid, Duration::from_secs(5));
    }

    let sandbox_dir = fs::read_to_string(h.state_dir.join("sandbox_dir")).unwrap();
    assert!(
        !Path::new(&sandbox_dir).exists(),
        "OpenerSandbox tempdir leaked after callback_port_busy: {sandbox_dir}"
    );
}

#[test]
fn e2e_desktop_unavailable_when_keyring_locked_or_graphical_session_absent() {
    let _guard = lock_e2e();
    for (label, graphical_active, secret_locked) in [
        ("locked_secret_service", true, true),
        ("missing_graphical_session", false, false),
    ] {
        let port = reserve_free_port();
        let h = Harness::new(&serde_json::json!({
            "port": port,
            "is_agy": true,
            "graphical_active": graphical_active,
            "secret_locked": secret_locked,
        }));
        let (status, stdout, stderr) =
            h.run_login(&["--timeout-seconds", "15"], r#"["agy","login"]"#);
        assert_eq!(status.code(), Some(1), "{label}: stderr={stderr:?}");
        assert_eq!(stdout, "", "{label}");
        assert_eq!(
            stderr, "provenance-oauth: remote desktop unavailable\n",
            "{label}"
        );
        assert!(
            !h.state_dir.join("browser_invoked").exists(),
            "{label}: browser must not launch"
        );
        assert!(
            !h.state_dir.join("sandbox_dir").exists(),
            "{label}: native cli must not run when desktop unavailable"
        );
    }
}

#[test]
fn e2e_out_of_order_and_oversize_frames_fail_closed_without_leakage() {
    let _guard = lock_e2e();
    // Controller rejects out-of-order Done(signed_in) before Authorize/Callback.
    let h_order = Harness::new(&serde_json::json!({
        "transport_mode": "inject_out_of_order_signed_in",
    }));
    let (status, stdout, stderr) = h_order.run_login(&[], r#"["agy","login"]"#);
    assert_eq!(status.code(), Some(1));
    assert_eq!(stdout, "");
    assert_eq!(stderr, "provenance-oauth: invalid login protocol\n");

    // Controller rejects >64 KiB frame before decode without leaking payload.
    let h_over = Harness::new(&serde_json::json!({
        "transport_mode": "inject_oversize_frame",
    }));
    let (status, stdout, stderr) = h_over.run_login(&[], r#"["agy","login"]"#);
    assert_eq!(status.code(), Some(1));
    assert_eq!(stdout, "");
    assert_eq!(stderr, "provenance-oauth: invalid login protocol\n");
    assert_no_canary_leaked(&stdout, &stderr);

    // Worker rejects >64 KiB Start frame cleanly with protocol_error and empty stderr.
    let mut serve = Command::new(BIN)
        .arg("loopback-serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve");
    let mut serve_in = serve.stdin.take().unwrap();
    let mut serve_out = BufReader::new(serve.stdout.take().unwrap());
    let mut ready_line = String::new();
    serve_out.read_line(&mut ready_line).unwrap();
    assert!(ready_line.contains(r#""type":"ready""#));

    let pad = "x".repeat(66 * 1024);
    let _ = writeln!(
        serve_in,
        r#"{{"type":"start","version":1,"argv":["agy","{CANARY_OVERSIZE}{pad}"],"timeout_seconds":30,"authorization_origin":null}}"#
    );
    let _ = serve_in.flush();
    let mut failed_line = String::new();
    serve_out.read_line(&mut failed_line).unwrap();
    let failed: serde_json::Value = serde_json::from_str(&failed_line).unwrap();
    assert_eq!(failed["type"], "failed");
    assert_eq!(failed["reason"], "protocol_error");
    drop(serve_in);
    let output = serve.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
}

#[test]
fn e2e_sigint_cancellation_reaps_remote_group_and_cleans_tempdir() {
    let _guard = lock_e2e();
    let port = reserve_free_port();
    let h = Harness::new(&serde_json::json!({
        "port": port,
        "is_agy": true,
        "defer_remote_bind": true,
        "spawn_grandchild": true,
        "hold_until_killed": true,
        "browser_behavior": "stall",
    }));

    let child = h.spawn_login(&["--timeout-seconds", "30"], r#"["agy","login"]"#);
    let _ = wait_for_file(&h.state_dir.join("browser_ready"), Duration::from_secs(5));
    let _ = wait_for_file(&h.state_dir.join("cli_waiting"), Duration::from_secs(5));

    // Send SIGINT to the controller.
    let rc = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGINT) };
    assert_eq!(rc, 0, "send SIGINT to loopback-login");

    let output = child.wait_with_output().expect("wait login after SIGINT");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout, "");
    assert_eq!(stderr, "provenance-oauth: login cancelled\n");
    assert_no_canary_leaked(&stdout, &stderr);

    // Remote serve (separate PGID) receives stdin EOF, reaps fake_cli + sleep grandchild,
    // and removes OpenerSandbox TempDir.
    let serve_pid: u32 = fs::read_to_string(h.state_dir.join("serve.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    wait_for_pid_gone(serve_pid, Duration::from_secs(5));

    let pids = fs::read_to_string(h.state_dir.join("cli_pids")).unwrap();
    let parsed: Vec<u32> = pids
        .split_whitespace()
        .map(|s| s.parse().unwrap())
        .collect();
    assert_eq!(parsed.len(), 2);
    for pid in parsed {
        wait_for_pid_gone(pid, Duration::from_secs(5));
    }

    let sandbox_dir = fs::read_to_string(h.state_dir.join("sandbox_dir")).unwrap();
    assert!(
        !Path::new(&sandbox_dir).exists(),
        "OpenerSandbox tempdir leaked after SIGINT: {sandbox_dir}"
    );
}

#[test]
fn e2e_eof_cancellation_of_worker_emits_cancelled_reaps_group_and_cleans_tempdir() {
    let _guard = lock_e2e();
    let port = reserve_free_port();
    let h = Harness::new(&serde_json::json!({
        "port": port,
        "is_agy": true,
        "defer_remote_bind": true,
        "spawn_grandchild": true,
        "hold_until_killed": true,
    }));

    let mut serve = Command::new(BIN)
        .arg("loopback-serve")
        .env_clear()
        .env("PATH", &h.remote_bin)
        .env("HOME", h.root.join("desktop-home"))
        .env("XDG_RUNTIME_DIR", &h.runtime_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve");

    let mut serve_in = serve.stdin.take().unwrap();
    let mut serve_out = BufReader::new(serve.stdout.take().unwrap());

    let mut line = String::new();
    serve_out.read_line(&mut line).unwrap();
    assert!(line.contains(r#""type":"ready""#));

    writeln!(
        serve_in,
        r#"{{"type":"start","version":1,"argv":["agy","login"],"timeout_seconds":30,"authorization_origin":null}}"#
    )
    .unwrap();
    serve_in.flush().unwrap();

    line.clear();
    serve_out.read_line(&mut line).unwrap();
    assert!(line.contains(r#""type":"authorize""#));
    let _ = wait_for_file(&h.state_dir.join("cli_waiting"), Duration::from_secs(5));

    // Close stdin (EOF) while remote native CLI is running with a grandchild.
    drop(serve_in);

    line.clear();
    serve_out.read_line(&mut line).unwrap();
    let failed: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(failed["type"], "failed");
    assert_eq!(failed["reason"], "cancelled");

    let output = serve.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");

    let pids = fs::read_to_string(h.state_dir.join("cli_pids")).unwrap();
    let parsed: Vec<u32> = pids
        .split_whitespace()
        .map(|s| s.parse().unwrap())
        .collect();
    assert_eq!(parsed.len(), 2);
    for pid in parsed {
        wait_for_pid_gone(pid, Duration::from_secs(5));
    }

    let sandbox_dir = fs::read_to_string(h.state_dir.join("sandbox_dir")).unwrap();
    assert!(
        !Path::new(&sandbox_dir).exists(),
        "OpenerSandbox tempdir leaked after worker EOF: {sandbox_dir}"
    );
}

#[test]
fn e2e_config_flag_rejected_for_both_loopback_subcommands() {
    let _guard = lock_e2e();
    let login_out = Command::new(BIN)
        .args([
            "--config",
            "/tmp/unused.json",
            "loopback-login",
            "--host",
            "h",
            "--user",
            "u",
            "--",
            "true",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run loopback-login --config");
    assert_eq!(login_out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&login_out.stderr).contains("--config is not supported"),
        "stderr={:?}",
        String::from_utf8_lossy(&login_out.stderr)
    );

    let serve_out = Command::new(BIN)
        .args(["--config", "/tmp/unused.json", "loopback-serve"])
        .stdin(Stdio::null())
        .output()
        .expect("run loopback-serve --config");
    assert_eq!(serve_out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&serve_out.stderr).contains("--config is not supported"),
        "stderr={:?}",
        String::from_utf8_lossy(&serve_out.stderr)
    );
}

#[test]
fn e2e_worker_handles_shared_socketpair_stdio_with_nonblocking_output() {
    let _guard = lock_e2e();
    let port = reserve_free_port();
    let h = Harness::new(&serde_json::json!({
        "port": port,
        "is_agy": true,
        "already_signed_in": true,
    }));

    // Duplicate the SAME socketpair endpoint onto both stdin and stdout so
    // `output()` setting O_NONBLOCK on stdout also sets O_NONBLOCK on stdin.
    let (parent_sock, child_sock) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    let child_stdin = Stdio::from(std::os::fd::OwnedFd::from(
        child_sock.try_clone().expect("clone child socket"),
    ));
    let child_stdout = Stdio::from(std::os::fd::OwnedFd::from(child_sock));
    let serve = Command::new(BIN)
        .arg("loopback-serve")
        .env_clear()
        .env("PATH", &h.remote_bin)
        .env("HOME", h.root.join("desktop-home"))
        .env("XDG_RUNTIME_DIR", &h.runtime_dir)
        .stdin(child_stdin)
        .stdout(child_stdout)
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve over socketpair");

    let mut reader = BufReader::new(parent_sock.try_clone().expect("clone parent socket"));
    let mut writer = parent_sock;

    let mut line = String::new();
    reader.read_line(&mut line).expect("read ready");
    let ready: serde_json::Value = serde_json::from_str(&line).expect("ready json");
    assert_eq!(ready["type"], "ready");

    // Sleep briefly so the worker's stdin reader hits EAGAIN/WouldBlock before Start arrives.
    thread::sleep(Duration::from_millis(75));

    writeln!(
        writer,
        r#"{{"type":"start","version":1,"argv":["agy","login"],"timeout_seconds":30,"authorization_origin":null}}"#
    )
    .expect("write start");
    writer.flush().expect("flush start");

    line.clear();
    reader.read_line(&mut line).expect("read done");
    let done: serde_json::Value = serde_json::from_str(&line).expect("done json");
    assert_eq!(done["type"], "done", "got unexpected frame: {line:?}");
    assert_eq!(done["outcome"], "already_signed_in");

    drop(writer);
    drop(reader);
    let output = serve.wait_with_output().expect("wait serve");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
}
