use serde_json::{Value, json};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const ADAPTER: &str = env!("CARGO_BIN_EXE_deltachat-auth");
const MAILBOX: &str = "fixture@example.test";
const PASSWORD: &str = "fixture!secret\t\"password";
const ROTATED: &str = "replacement mailbox secret";
const SMTP: &str = "separate smtp secret";
const PENDING: &str = "ui.nix-provenance.deltachat-auth.pending-mailbox";

const SERVER: &str = r#"
import fcntl, json, os, sys, time
from pathlib import Path
pending = 'ui.nix-provenance.deltachat-auth.pending-mailbox'
root = Path(os.environ['DC_ACCOUNTS_PATH'])
root.mkdir(parents=True, exist_ok=True)
with (root / 'server-starts').open('a') as starts:
    starts.write('start\n')
lock = (root / 'accounts.lock').open('a')
try:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.stderr.write('Delta Chat is already running (accounts.lock file is already locked)\n')
    sys.exit(1)
mode = (root / 'mode').read_text() if (root / 'mode').exists() else ''
if mode == 'startup-fail':
    sys.stderr.write('unexpected startup problem\n')
    sys.exit(0)  # EOF without a handshake must not be interpreted as success.
path = root / 'fixture-state.json'
profiles = json.loads(path.read_text()) if path.exists() else {}
for line in sys.stdin:
    request = json.loads(line)
    assert request['jsonrpc'] == '2.0'
    method = request['method']
    params = request['params']
    result = None
    if method == 'get_all_account_ids':
        if mode == 'timeout':
            time.sleep(120)
        result = [int(i) for i in profiles]
    elif method == 'get_account_info':
        (i,) = params
        result = {'kind': 'Configured' if profiles[str(i)].get('transport') else 'Unconfigured', 'id': i}
    elif method == 'get_config':
        i, key = params
        assert key == pending and 'transport' not in profiles[str(i)]
        result = profiles[str(i)].get(key)
    elif method == 'list_transports':
        (i,) = params
        result = [profiles[str(i)]['transport']]
    elif method == 'add_account':
        assert params == []
        result = max([0] + [int(i) for i in profiles]) + 1
        profiles[str(result)] = {}
        if mode == 'interrupt-after-add':
            path.write_text(json.dumps(profiles))
            sys.exit(1)  # Core committed before the adapter could write the pending marker.
    elif method == 'add_or_update_transport':
        i, transport = params
        assert transport['certificateChecks'] in ('strict', 'automatic')
        p = profiles[str(i)]
        if mode in ('transient-once', 'transient-always', 'transient-then-hang'):
            attempts = root / 'configure-attempts'
            first = not attempts.exists()
            with attempts.open('a') as history:
                history.write(f'{i}\n')
            if first or mode == 'transient-always':
                message = 'Error:\n\n“SMTP failed to connect: All connection attempts failed: Connection to 192.0.2.1:465 failed: Network is unreachable (os error 101)”'
                print(json.dumps({'jsonrpc': '2.0', 'id': request['id'], 'error': {'code': -1, 'message': message}}), flush=True)
                continue
            if mode == 'transient-then-hang':
                time.sleep(2.5)
        if mode == 'reject':
            leak = 'Error:\n\n“SMTP failed to login: 535 Authentication failed: ' + transport['password'] + '::' + (transport.get('smtpPassword') or '') + '”'
            # More than a pipe buffer; the adapter must drain without forwarding it.
            print((leak + '\n') * 8192, file=sys.stderr, flush=True)
            print(json.dumps({'jsonrpc': '2.0', 'id': request['id'], 'error': {'code': -1, 'message': leak}}), flush=True)
            continue
        p['transport'] = transport
        p['updates'] = p.get('updates', 0) + 1
    elif method == 'set_config':
        i, key, value = params
        assert key in (pending, 'displayname')
        if value is None:
            profiles[str(i)].pop(key, None)
        else:
            profiles[str(i)][key] = value
    else:
        sys.exit(1)
    path.write_text(json.dumps(profiles))
    print(json.dumps({'jsonrpc': '2.0', 'id': request['id'], 'result': result}), flush=True)
"#;

struct Fixture {
    root: TempDir,
    identity: age::x25519::Identity,
    identity_file: PathBuf,
    ciphertext: PathBuf,
    server: PathBuf,
    accounts: PathBuf,
}

fn private_file(path: &Path) -> File {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap()
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let identity = age::x25519::Identity::generate();
        let identity_file = root.path().join("identity");
        use age::secrecy::ExposeSecret;
        writeln!(
            private_file(&identity_file),
            "{}",
            identity.to_string().expose_secret()
        )
        .unwrap();
        let ciphertext = root.path().join("account.age");
        let server = root.path().join("deltachat-rpc-server");
        let python = Command::new("python3")
            .args(["-c", "import sys; print(sys.executable)"])
            .output()
            .unwrap();
        assert!(python.status.success());
        let python = std::str::from_utf8(&python.stdout).unwrap().trim();
        writeln!(
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o700)
                .open(&server)
                .unwrap(),
            "#!{python}\n{SERVER}"
        )
        .unwrap();
        let accounts = root.path().join("DeltaChat/accounts");
        fs::create_dir_all(&accounts).unwrap();
        Self {
            root,
            identity,
            identity_file,
            ciphertext,
            server,
            accounts,
        }
    }

    fn write_ciphertext(&self, document: &[u8]) {
        let recipient = self.identity.to_public();
        let encryptor =
            age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                .unwrap();
        let mut writer = encryptor
            .wrap_output(File::create(&self.ciphertext).unwrap())
            .unwrap();
        writer.write_all(document).unwrap();
        writer.finish().unwrap();
    }

    fn account(&self, password: &str) {
        let input = json!({
            "email": MAILBOX, "password": password, "smtp_password": SMTP,
            "imap_host": "imap.example.test", "imap_port": 993, "imap_security": "ssl",
            "smtp_host": "smtp.example.test", "smtp_port": 465, "smtp_security": "ssl",
            "display_name": "Test Mailbox"
        });
        self.write_ciphertext(&serde_json::to_vec(&input).unwrap());
    }

    fn command(&self, operation: &str) -> Command {
        let mut command = Command::new(ADAPTER);
        command
            .args([operation, "--encrypted-file"])
            .arg(&self.ciphertext)
            .arg("--identity")
            .arg(&self.identity_file);
        command
    }

    fn login(&self) -> Command {
        let mut command = self.command("login");
        command
            .arg("--rpc-server")
            .arg(&self.server)
            .env("XDG_CONFIG_HOME", self.root.path());
        command
    }

    fn mode(&self, value: &str) {
        fs::write(self.accounts.join("mode"), value).unwrap();
    }

    fn server_starts(&self) -> usize {
        fs::read_to_string(self.accounts.join("server-starts"))
            .unwrap()
            .lines()
            .count()
    }

    fn configure_attempts(&self) -> String {
        fs::read_to_string(self.accounts.join("configure-attempts")).unwrap()
    }

    fn state(&self) -> Value {
        serde_json::from_slice(&fs::read(self.accounts.join("fixture-state.json")).unwrap())
            .unwrap()
    }

    fn seed(&self, value: Value) {
        fs::write(self.accounts.join("fixture-state.json"), value.to_string()).unwrap();
    }
}

fn check(output: Output, code: i32, expected: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    for secret in [PASSWORD, ROTATED, SMTP, "fixture!secret"] {
        assert!(!stderr.contains(secret), "credential exposed on stderr");
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains(secret),
            "credential exposed on stdout"
        );
    }
    assert_eq!(
        output.status.code(),
        Some(code),
        "redacted stderr: {stderr}"
    );
    assert!(
        stderr.contains(expected),
        "missing redacted diagnostic: {stderr}"
    );
    assert!(output.stdout.is_empty());
}

#[test]
fn initial_login_then_reuse_and_rotate_existing_transport() {
    let fixture = Fixture::new();
    fixture.account(PASSWORD);
    check(fixture.login().output().unwrap(), 0, "");
    let state = fixture.state();
    assert!(state["1"]["transport"]["password"] == PASSWORD);
    assert!(state["1"]["transport"]["smtpPassword"] == SMTP);
    assert_eq!(state["1"]["transport"]["certificateChecks"], "strict");
    assert_eq!(state["1"]["displayname"], "Test Mailbox");
    check(fixture.login().output().unwrap(), 0, "");
    assert_eq!(fixture.state()["1"]["updates"], 1);

    let mut existing = fixture.state();
    existing["1"]["transport"]["imapUser"] = json!("imap-login");
    existing["1"]["transport"]["smtpUser"] = json!("smtp-login");
    existing["1"]["transport"]["imapFolder"] = json!("Archive/Chat");
    fixture.seed(existing);
    fixture.account(ROTATED);
    check(
        fixture
            .login()
            .args(["--smtp-port", "587", "--smtp-security", "starttls"])
            .output()
            .unwrap(),
        0,
        "",
    );
    let state = fixture.state();
    assert_eq!(state.as_object().unwrap().len(), 1);
    assert_eq!(state["1"]["updates"], 2);
    assert_eq!(state["1"]["transport"]["smtpPort"], 587);
    assert_eq!(state["1"]["transport"]["smtpSecurity"], "starttls");
    assert!(state["1"]["transport"]["password"] == ROTATED);
    assert_eq!(state["1"]["transport"]["imapUser"], "imap-login");
    assert_eq!(state["1"]["transport"]["smtpUser"], "smtp-login");
    assert_eq!(state["1"]["transport"]["imapFolder"], "Archive/Chat");
    fixture.account(ROTATED);
    check(
        fixture
            .login()
            .args(["--smtp-port", "587", "--smtp-security", "starttls"])
            .output()
            .unwrap(),
        0,
        "",
    );
    assert_eq!(fixture.state()["1"]["updates"], 2);
    check(
        fixture
            .login()
            .args([
                "--smtp-user",
                "new-login",
                "--smtp-port",
                "587",
                "--smtp-security",
                "starttls",
            ])
            .output()
            .unwrap(),
        0,
        "",
    );
    assert_eq!(fixture.state()["1"]["transport"]["smtpUser"], "new-login");
}

#[test]
fn ambiguous_profiles_are_not_changed() {
    let fixture = Fixture::new();
    fixture.account(PASSWORD);
    fixture.seed(json!({
        "3": {"addr": "FIXTURE@example.test", "transport": {"addr": MAILBOX, "password": "old"}},
        "5": {"addr": "other@example.test", "transport": {"addr": MAILBOX, "password": "old"}}
    }));
    let before = fixture.state();
    check(
        fixture.login().output().unwrap(),
        2,
        "Multiple Delta Chat profiles",
    );
    assert_eq!(fixture.server_starts(), 1);
    assert!(fixture.state() == before);
}

#[test]
fn ignores_legacy_addresses_on_configured_and_manual_unconfigured_profiles() {
    let fixture = Fixture::new();
    fixture.account(PASSWORD);
    let original = json!({
        "2": {"addr": MAILBOX, "transport": {
            "addr": "different@example.test", "password": "other", "imapSecurity": "plain",
            "smtpSecurity": "automatic"
        }},
        "3": {"addr": MAILBOX},
    });
    fixture.seed(original.clone());
    check(fixture.login().output().unwrap(), 0, "");
    let state = fixture.state();
    assert_eq!(state["2"], original["2"]);
    assert_eq!(state["3"], original["3"]);
    assert_eq!(state["4"]["transport"]["addr"], MAILBOX);
}

#[test]
fn busy_server_is_distinct_from_premature_successful_exit() {
    let fixture = Fixture::new();
    fixture.account(PASSWORD);
    let lock = private_file(&fixture.accounts.join("accounts.lock"));
    // SAFETY: the open file descriptor is valid for this nonblocking flock.
    assert_eq!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    check(
        fixture.login().output().unwrap(),
        3,
        "accounts directory is locked",
    );
    assert_eq!(fixture.server_starts(), 1);
    assert!(!fixture.accounts.join("fixture-state.json").exists());
    drop(lock);
    fixture.mode("startup-fail");
    check(fixture.login().output().unwrap(), 1, "disconnected");
}

#[test]
fn one_deadline_bounds_the_rpc_session() {
    let fixture = Fixture::new();
    fixture.account(PASSWORD);
    fixture.mode("timeout");
    let start = Instant::now();
    check(
        fixture
            .login()
            .args(["--timeout-seconds", "1"])
            .output()
            .unwrap(),
        4,
        "timed out",
    );
    assert!(start.elapsed() < Duration::from_secs(8));
}

#[test]
fn transient_configure_failure_retries_the_same_profile() {
    let fixture = Fixture::new();
    fixture.account(PASSWORD);
    fixture.mode("transient-once");
    check(
        fixture
            .login()
            .args(["--retry-delay-seconds", "1"])
            .output()
            .unwrap(),
        0,
        "",
    );
    assert_eq!(fixture.configure_attempts(), "1\n1\n");
    let state = fixture.state();
    assert_eq!(state.as_object().unwrap().len(), 1);
    assert_eq!(state["1"]["transport"]["addr"], MAILBOX);
    assert!(state["1"].get(PENDING).is_none());
}

#[test]
fn transient_configure_failures_stop_at_the_attempt_limit() {
    let fixture = Fixture::new();
    fixture.account(PASSWORD);
    fixture.mode("transient-always");
    check(
        fixture
            .login()
            .args(["--retry-attempts", "2", "--retry-delay-seconds", "1"])
            .output()
            .unwrap(),
        1,
        "could not connect to the mail server",
    );
    assert_eq!(fixture.configure_attempts(), "1\n1\n");
    assert_eq!(fixture.state()["1"][PENDING], MAILBOX);
}

#[test]
fn retry_delay_must_fit_the_deadline() {
    let fixture = Fixture::new();
    fixture.account(PASSWORD);
    fixture.mode("transient-always");
    check(
        fixture
            .login()
            .args(["--timeout-seconds", "2", "--retry-delay-seconds", "20"])
            .output()
            .unwrap(),
        4,
        "timed out",
    );
    assert_eq!(fixture.configure_attempts(), "1\n");
    assert_eq!(fixture.server_starts(), 1);
}

#[test]
fn in_flight_retry_uses_the_original_deadline() {
    let fixture = Fixture::new();
    fixture.account(PASSWORD);
    fixture.mode("transient-then-hang");
    let start = Instant::now();
    check(
        fixture
            .login()
            .args(["--timeout-seconds", "3", "--retry-delay-seconds", "1"])
            .output()
            .unwrap(),
        4,
        "timed out",
    );
    assert_eq!(fixture.configure_attempts(), "1\n1\n");
    assert!(start.elapsed() < Duration::from_secs(8));
}

#[test]
fn untrusted_rpc_error_and_stderr_are_redacted_and_pending_profile_reused() {
    let fixture = Fixture::new();
    fixture.account(PASSWORD);
    fixture.mode("reject");
    check(
        fixture.login().output().unwrap(),
        1,
        "rejected the mailbox transport",
    );
    assert_eq!(fixture.server_starts(), 1);
    assert_eq!(fixture.state()["1"][PENDING], MAILBOX);
    fixture.mode("");
    check(fixture.login().output().unwrap(), 0, "");
    assert!(fixture.state()["1"]["transport"]["password"] == PASSWORD);
    assert!(fixture.state()["1"].get(PENDING).is_none());
    assert_eq!(fixture.state().as_object().unwrap().len(), 1);
}

#[test]
fn retry_refuses_an_unmarked_profile_created_before_interruption() {
    let fixture = Fixture::new();
    fixture.account(PASSWORD);
    fixture.mode("interrupt-after-add");
    check(fixture.login().output().unwrap(), 1, "disconnected");
    assert_eq!(fixture.state(), json!({"1": {}}));

    fixture.mode("");
    check(
        fixture.login().output().unwrap(),
        1,
        "Ambiguous Delta Chat profile creation recovery",
    );
    assert_eq!(fixture.state(), json!({"1": {}}));
}

#[test]
fn validates_toml_and_rejects_missing_invalid_or_unreadable_inputs() {
    let fixture = Fixture::new();
    check(
        fixture.command("validate").output().unwrap(),
        2,
        "unavailable",
    );
    fs::write(&fixture.ciphertext, PASSWORD).unwrap();
    check(
        fixture.command("validate").output().unwrap(),
        2,
        "Invalid encrypted account",
    );
    fixture.write_ciphertext(
        b"email = 'fixture@example.test'\npassword = 'valid phrase'\nstrict_tls = true\n",
    );
    check(fixture.command("validate").output().unwrap(), 0, "");
    fixture.write_ciphertext(b"email = 'bad'\npassword = 'valid phrase'\n");
    check(
        fixture.command("validate").output().unwrap(),
        2,
        "Invalid mailbox email",
    );
    fixture.account(PASSWORD);
    fs::remove_file(&fixture.identity_file).unwrap();
    check(
        fixture.command("validate").output().unwrap(),
        2,
        "unavailable",
    );
    use age::secrecy::ExposeSecret;
    writeln!(
        private_file(&fixture.identity_file),
        "{}",
        age::x25519::Identity::generate()
            .to_string()
            .expose_secret()
    )
    .unwrap();
    check(
        fixture.command("validate").output().unwrap(),
        2,
        "Cannot decrypt",
    );
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&fixture.identity_file, fs::Permissions::from_mode(0o644)).unwrap();
    check(
        fixture.command("validate").output().unwrap(),
        2,
        "identities must be private",
    );
}

const ENROLL_PTY: &str = r#"
import errno, os, pty, select, sys, termios, time
binary, target, mode, recipient = sys.argv[1:]
plaintext_password = b'Test-only private password'
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
out = os.open(target, flags, 0o600)
pid, tty = pty.fork()
if pid == 0:
    if mode != 'terminal':
        os.dup2(out, 1)
    os.close(out)
    argv = [binary, 'enroll']
    if mode == 'encrypted':
        argv += ['--recipient', recipient]
    os.execv(binary, argv)
os.close(out)
deadline = time.monotonic() + 5
captured = b''
def read_tty():
    assert select.select([tty], [], [], max(0, deadline - time.monotonic()))[0], 'terminal timed out'
    try:
        return os.read(tty, 4096)
    except OSError as e:
        if e.errno != errno.EIO:
            raise
        return b''
def answer(prompt, value, hidden=False):
    global captured
    segment = b''
    while prompt not in segment:
        part = read_tty()
        assert part, 'adapter exited before prompting'
        segment += part
    captured += segment
    if hidden:
        while termios.tcgetattr(tty)[3] & termios.ECHO:
            assert time.monotonic() < deadline, 'password echo was not disabled'
            time.sleep(.005)
    os.write(tty, value + b'\n')
try:
    if mode != 'terminal':
        answer(b'Mailbox email:', b'bad email' if mode == 'invalid' else b'fixture@example.test')
        if mode != 'invalid':
            answer(b'Delta Chat display name', b'Fixture')
            answer(b'Mailbox password:', plaintext_password, True)
            answer(b'Confirm mailbox password:', b'incorrect' if mode == 'mismatch' else plaintext_password, True)
            if mode != 'mismatch':
                answer(b'Separate SMTP password', b'', True)
    while (part := read_tty()):
        captured += part
    _, status = os.waitpid(pid, 0)
    pid = None
    assert plaintext_password not in captured, 'password was echoed'
    if mode in ('invalid', 'mismatch', 'terminal'):
        assert os.waitstatus_to_exitcode(status) == 2
        expected = {'invalid': b'Invalid mailbox email', 'mismatch': b'confirmation does not match', 'terminal': b'private file or pipe'}
        assert expected[mode] in captured
        assert os.stat(target).st_size == 0
    else:
        assert os.waitstatus_to_exitcode(status) == 0
finally:
    if pid is not None:
        os.kill(pid, 9)
        os.waitpid(pid, 0)
"#;

#[test]
fn enroll_never_echoes_password_and_only_writes_validated_private_output() {
    let fixture = Fixture::new();
    for mode in ["invalid", "mismatch", "terminal", "plain", "encrypted"] {
        let output = fixture.root.path().join(mode);
        let result = Command::new("python3")
            .args(["-c", ENROLL_PTY, ADAPTER])
            .arg(&output)
            .arg(mode)
            .arg(fixture.identity.to_public().to_string())
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "PTY case {mode}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        if mode == "encrypted" {
            fs::copy(&output, &fixture.ciphertext).unwrap();
            check(fixture.command("validate").output().unwrap(), 0, "");
            assert!(
                !String::from_utf8_lossy(&fs::read(&output).unwrap())
                    .contains("Test-only private password")
            );
        } else if mode == "plain" {
            let document: Value = serde_json::from_slice(&fs::read(&output).unwrap()).unwrap();
            assert_eq!(document["email"], MAILBOX);
            assert!(document["password"] == "Test-only private password");
        }
    }
}

#[test]
#[ignore = "requires a real deltachat-rpc-server; pass its path in DELTACHAT_RPC_SERVER"]
fn offline_real_core() {
    let server = std::env::var_os("DELTACHAT_RPC_SERVER").expect("set DELTACHAT_RPC_SERVER");
    let version = Command::new(&server).arg("--version").output().unwrap();
    assert!(version.status.success());
    let version = String::from_utf8_lossy(&version.stderr);
    assert!(!version.trim().is_empty());
    println!("deltachat-rpc-server {}", version.trim());
    let fixture = Fixture::new();
    fixture.account(PASSWORD);
    let login = || {
        fixture
            .command("login")
            .arg("--rpc-server")
            .arg(&server)
            .arg("--accounts-dir")
            .arg(&fixture.accounts)
            .args([
                "--imap-host",
                "127.0.0.1",
                "--imap-port",
                "1",
                "--smtp-host",
                "127.0.0.1",
                "--smtp-port",
                "1",
                "--timeout-seconds",
                "10",
            ])
            .output()
            .unwrap()
    };
    for _ in 0..2 {
        check(login(), 1, "rejected the mailbox transport");
    }

    let mut core = Command::new(&server)
        .env("DC_ACCOUNTS_PATH", &fixture.accounts)
        .env("RUST_LOG", "error")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = core.stdin.take().unwrap();
    let mut output = BufReader::new(core.stdout.take().unwrap());
    let mut next_id = 0;
    let mut rpc = |method: &str, params: Value| {
        next_id += 1;
        writeln!(
            input,
            "{}",
            json!({
                "jsonrpc": "2.0", "id": next_id, "method": method, "params": params
            })
        )
        .unwrap();
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        let response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["id"], next_id);
        assert!(response.get("result").is_some(), "{method} failed");
        response["result"].clone()
    };
    let ids = rpc("get_all_account_ids", json!([]));
    assert_eq!(ids.as_array().unwrap().len(), 1);
    let id = &ids[0];
    assert_eq!(rpc("get_account_info", json!([id]))["kind"], "Unconfigured");
    assert_eq!(rpc("get_config", json!([id, PENDING])), MAILBOX);
    assert_eq!(rpc("list_transports", json!([id])), json!([]));
    println!("get_all_account_ids={ids}; add_account marker reused; list_transports=[]");
    check(login(), 3, "accounts directory is locked");
    println!("accounts.lock: busy (exit 3)");
    drop(input);
    assert!(core.wait().unwrap().success());
}
