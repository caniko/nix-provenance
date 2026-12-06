use super::account::{Account, Security, secret};
use super::{Failure, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::fs::{File, OpenOptions, remove_file};
use std::io::{ErrorKind, Read};
use std::num::NonZeroU16;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::time::{Instant, sleep_until, timeout_at};
use zeroize::{Zeroize, Zeroizing};

const MAX_FRAME: usize = 256 * 1024;
const DISCONNECTED: Failure = Failure(1, "Delta Chat RPC server disconnected");
const PROTOCOL: Failure = Failure(1, "Invalid or oversized Delta Chat RPC response");
const BUSY: Failure = Failure(
    3,
    "Delta Chat is already running (accounts directory is locked)",
);
const TIMEOUT: Failure = Failure(4, "Delta Chat login timed out");
const TRANSIENT_CONFIGURE: Failure = Failure(1, "Delta Chat could not connect to the mail server");
const PENDING_MAILBOX: &str = "ui.nix-provenance.deltachat-auth.pending-mailbox";
const INTENT_FILE: &str = ".nix-provenance-deltachat-auth-create.json";
const INTENT_IO: Failure = Failure(1, "Cannot persist Delta Chat profile creation intent");
const AMBIGUOUS: Failure = Failure(
    1,
    "Ambiguous Delta Chat profile creation recovery; inspect the accounts and creation intent before retrying",
);

#[derive(Deserialize, Serialize)]
struct CreationIntent<E, I> {
    mailbox: E,
    existing_ids: I,
}

impl CreationIntent<String, Vec<u32>> {
    // Called while this RPC child holds Core's accounts directory lock.
    fn load(directory: &Path) -> Result<Option<Self>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(directory.join(INTENT_FILE))
        {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(AMBIGUOUS),
        };
        let metadata = file.metadata().map_err(|_| AMBIGUOUS)?;
        // SAFETY: geteuid has no arguments or preconditions.
        if !metadata.is_file()
            || metadata.mode() & 0o077 != 0
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err(AMBIGUOUS);
        }
        let mut bytes = Vec::new();
        (&file)
            .take(MAX_FRAME as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| AMBIGUOUS)?;
        if bytes.len() > MAX_FRAME {
            return Err(AMBIGUOUS);
        }
        let intent = serde_json::from_slice(&bytes).map_err(|_| AMBIGUOUS)?;
        // A killed writer might have left a complete but not yet synced record.
        file.sync_all().map_err(|_| INTENT_IO)?;
        sync_directory(directory)?;
        Ok(Some(intent))
    }
}

fn sync_directory(directory: &Path) -> Result<()> {
    File::open(directory)
        .and_then(|file| file.sync_all())
        .map_err(|_| INTENT_IO)
}

fn record_creation(directory: &Path, mailbox: &str, existing_ids: &[u32]) -> Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join(INTENT_FILE))
        .map_err(|_| INTENT_IO)?;
    serde_json::to_writer(
        &file,
        &CreationIntent {
            mailbox,
            existing_ids,
        },
    )
    .map_err(|_| INTENT_IO)?;
    file.sync_all().map_err(|_| INTENT_IO)?;
    sync_directory(directory)
}

fn clear_creation(directory: &Path) -> Result<()> {
    remove_file(directory.join(INTENT_FILE)).map_err(|_| INTENT_IO)?;
    sync_directory(directory)
}

struct Wire {
    stdin: ChildStdin,
    stdout: ChildStdout,
    buffer: Zeroizing<[u8; 8192]>,
    start: usize,
    end: usize,
    frame: Zeroizing<Vec<u8>>,
    request: Zeroizing<Vec<u8>>,
    next_id: u32,
}

#[derive(Serialize)]
struct Request<P> {
    jsonrpc: &'static str,
    id: u32,
    method: &'static str,
    params: P,
}

#[derive(Deserialize)]
struct Response<'a> {
    jsonrpc: &'a str,
    id: u32,
    // RawValue borrows from the zeroized wire buffer instead of materializing
    // a Value tree that could contain credentials.
    #[serde(borrow)]
    result: &'a RawValue,
}

#[derive(Deserialize)]
struct ErrorResponse<'a> {
    jsonrpc: &'a str,
    id: u32,
    #[serde(borrow)]
    error: RpcError<'a>,
}

#[derive(Deserialize)]
struct RpcError<'a> {
    code: i32,
    #[serde(borrow)]
    message: &'a RawValue,
}

fn transient_configure(frame: &[u8], id: u32) -> bool {
    // Core 2.69/yerpc expose configure errors as code -1 with a text message,
    // not a typed cause. Unknown (including localized) diagnostics fail closed.
    let Ok(response) = serde_json::from_slice::<ErrorResponse<'_>>(frame) else {
        return false;
    };
    if response.jsonrpc != "2.0" || response.id != id || response.error.code != -1 {
        return false;
    }
    let Some(message) = secret::json_string(response.error.message.get()) else {
        return false;
    };
    let Some(details) = message
        .strip_prefix("Error:\n\n“")
        .and_then(|details| details.strip_suffix('”'))
    else {
        return false;
    };
    let Some(attempts) =
        details.strip_prefix("SMTP failed to connect: All connection attempts failed: ")
    else {
        return false;
    };
    // SMTP's pre-authentication connection attempts can also fail on TLS.
    // Require every candidate to have failed at the TCP connect step.
    attempts.split("; ").all(|attempt| {
        let Some((address, cause)) = attempt
            .strip_prefix("Connection to ")
            .and_then(|attempt| attempt.split_once(' '))
        else {
            return false;
        };
        address.parse::<std::net::SocketAddr>().is_ok()
            && matches!(
                cause,
                "timed out: deadline has elapsed"
                    | "failed: Connection refused (os error 111)"
                    | "failed: Network is unreachable (os error 101)"
                    | "failed: No route to host (os error 113)"
                    | "failed: Connection timed out (os error 110)"
            )
    })
}

impl Wire {
    async fn call<T: DeserializeOwned>(
        &mut self,
        method: &'static str,
        params: impl Serialize,
        rejected: &'static str,
    ) -> Result<T> {
        let id = self.next_id;
        self.next_id = id.checked_add(1).ok_or(PROTOCOL)?;
        serde_json::to_writer(
            &mut *self.request,
            &Request {
                jsonrpc: "2.0",
                id,
                method,
                params,
            },
        )
        .map_err(|_| PROTOCOL)?;
        self.request.push(b'\n');
        let sent = self.stdin.write_all(&self.request).await;
        self.request.as_mut_slice().zeroize();
        self.request.clear();
        sent.map_err(|_| DISCONNECTED)?;
        self.read_frame().await?;
        let result = (|| {
            let response: Response<'_> = serde_json::from_slice(&self.frame).map_err(|_| {
                if method == "add_or_update_transport" && transient_configure(&self.frame, id) {
                    TRANSIENT_CONFIGURE
                } else {
                    Failure(1, rejected)
                }
            })?;
            if response.id != id || response.jsonrpc != "2.0" {
                return Err(PROTOCOL);
            }
            serde_json::from_str(response.result.get()).map_err(|_| PROTOCOL)
        })();
        self.frame.as_mut_slice().zeroize();
        self.frame.clear();
        result
    }

    async fn read_frame(&mut self) -> Result<()> {
        loop {
            if self.start == self.end {
                self.end = self
                    .stdout
                    .read(&mut self.buffer[..])
                    .await
                    .map_err(|_| DISCONNECTED)?;
                self.start = 0;
                if self.end == 0 {
                    return Err(DISCONNECTED);
                }
            }
            let readable = &mut self.buffer[self.start..self.end];
            let newline = readable.iter().position(|byte| *byte == b'\n');
            let len = newline.map_or(readable.len(), |index| index + 1);
            if self.frame.len() + len > MAX_FRAME {
                return Err(PROTOCOL);
            }
            self.frame.extend_from_slice(&readable[..len]);
            readable[..len].zeroize();
            self.start += len;
            if newline.is_some() {
                return Ok(());
            }
        }
    }
}

#[derive(Deserialize, PartialEq)]
#[serde(tag = "kind")]
enum Profile {
    Configured,
    Unconfigured,
}

#[derive(Serialize, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
enum CertificateChecks {
    Strict,
    Automatic,
    AcceptInvalidCertificates,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum StoredSecurity {
    Automatic,
    Plain,
    Ssl,
    Starttls,
}

impl From<Security> for StoredSecurity {
    fn from(value: Security) -> Self {
        match value {
            Security::Ssl => Self::Ssl,
            Security::Starttls => Self::Starttls,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Transport<'a> {
    addr: &'a str,
    password: &'a str,
    smtp_password: Option<&'a str>,
    imap_server: &'a str,
    imap_port: NonZeroU16,
    imap_security: Security,
    imap_user: Option<&'a str>,
    imap_folder: Option<&'a str>,
    smtp_server: &'a str,
    smtp_port: NonZeroU16,
    smtp_security: Security,
    smtp_user: Option<&'a str>,
    certificate_checks: CertificateChecks,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredTransport {
    addr: String,
    #[serde(deserialize_with = "stored_password")]
    password: Zeroizing<String>,
    #[serde(default, deserialize_with = "optional_stored_password")]
    smtp_password: Option<Zeroizing<String>>,
    imap_server: Option<String>,
    imap_port: Option<NonZeroU16>,
    imap_security: Option<StoredSecurity>,
    imap_user: Option<String>,
    imap_folder: Option<String>,
    smtp_server: Option<String>,
    smtp_port: Option<NonZeroU16>,
    smtp_security: Option<StoredSecurity>,
    smtp_user: Option<String>,
    certificate_checks: Option<CertificateChecks>,
}

// RawValue skips string tokens without unescaping into serde_json's scratch Vec.
// The idempotency check still needs the passwords, so decode in zeroizing storage.
fn stored_password<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<String>, D::Error> {
    let raw = <&RawValue>::deserialize(deserializer)?;
    secret::json_string(raw.get()).ok_or_else(|| serde::de::Error::custom("invalid password"))
}

fn optional_stored_password<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Zeroizing<String>>, D::Error> {
    Option::<&RawValue>::deserialize(deserializer)?
        .map(|raw| {
            secret::json_string(raw.get())
                .ok_or_else(|| serde::de::Error::custom("invalid SMTP password"))
        })
        .transpose()
}

impl<'a> Transport<'a> {
    fn new(account: &'a Account) -> Result<Self> {
        let opts = &account.transport;
        let missing = Failure::invalid(
            "IMAP and SMTP each require an explicit host, port and ssl or starttls security",
        );
        Ok(Self {
            addr: &account.email,
            password: &account.password,
            smtp_password: account.smtp_password.as_ref().map(|p| p.as_str()),
            imap_server: opts.imap_host.as_deref().ok_or(missing)?,
            imap_port: opts.imap_port.ok_or(missing)?,
            imap_security: opts.imap_security.ok_or(missing)?,
            imap_user: opts.imap_user.as_deref(),
            imap_folder: opts.imap_folder.as_deref(),
            smtp_server: opts.smtp_host.as_deref().ok_or(missing)?,
            smtp_port: opts.smtp_port.ok_or(missing)?,
            smtp_security: opts.smtp_security.ok_or(missing)?,
            smtp_user: opts.smtp_user.as_deref(),
            certificate_checks: if opts.strict_tls.unwrap_or(true) {
                CertificateChecks::Strict
            } else {
                CertificateChecks::Automatic
            },
        })
    }

    fn matches(&self, stored: &StoredTransport) -> bool {
        self.addr.eq_ignore_ascii_case(&stored.addr)
            && self.password == stored.password.as_str()
            && self.smtp_password.unwrap_or(self.password)
                == stored
                    .smtp_password
                    .as_ref()
                    .map_or(stored.password.as_str(), |p| p.as_str())
            && Some(self.imap_server) == stored.imap_server.as_deref()
            && Some(self.imap_port) == stored.imap_port
            && Some(self.imap_security.into()) == stored.imap_security
            && self.imap_user == stored.imap_user.as_deref()
            && self.imap_folder == stored.imap_folder.as_deref()
            && Some(self.smtp_server) == stored.smtp_server.as_deref()
            && Some(self.smtp_port) == stored.smtp_port
            && Some(self.smtp_security.into()) == stored.smtp_security
            && self.smtp_user == stored.smtp_user.as_deref()
            && self.certificate_checks
                == *stored
                    .certificate_checks
                    .as_ref()
                    .unwrap_or(&CertificateChecks::Automatic)
    }
}

async fn reconcile(
    wire: &mut Wire,
    directory: &Path,
    ids: Vec<u32>,
    account: &Account,
    mut transport: Transport<'_>,
) -> Result<()> {
    let intent = CreationIntent::load(directory)?;
    if intent
        .as_ref()
        .is_some_and(|intent| !intent.mailbox.eq_ignore_ascii_case(&account.email))
    {
        return Err(AMBIGUOUS);
    }
    let mut matched = None;
    for &id in &ids {
        let profile: Profile = wire
            .call(
                "get_account_info",
                (id,),
                "Cannot inspect Delta Chat profile",
            )
            .await?;
        let stored = match profile {
            Profile::Configured => {
                let transports: Vec<StoredTransport> = wire
                    .call(
                        "list_transports",
                        (id,),
                        "Cannot inspect Delta Chat transports",
                    )
                    .await?;
                let Some(stored) = transports
                    .into_iter()
                    .find(|stored| stored.addr.eq_ignore_ascii_case(&account.email))
                else {
                    continue;
                };
                Some(stored)
            }
            Profile::Unconfigured => {
                let pending: Option<String> = wire
                    .call(
                        "get_config",
                        (id, PENDING_MAILBOX),
                        "Cannot inspect pending Delta Chat profile",
                    )
                    .await?;
                if pending.is_none()
                    && intent
                        .as_ref()
                        .is_some_and(|intent| !intent.existing_ids.contains(&id))
                {
                    return Err(AMBIGUOUS);
                }
                if !pending.is_some_and(|addr| addr.eq_ignore_ascii_case(&account.email)) {
                    continue;
                }
                None
            }
        };
        if matched.replace((id, stored)).is_some() {
            return Err(Failure::invalid(
                "Multiple Delta Chat profiles match the declared mailbox",
            ));
        }
    }
    let (id, stored) = match matched {
        Some(existing) => {
            if intent.is_some() {
                clear_creation(directory)?;
            }
            existing
        }
        None => {
            if intent.is_none() {
                record_creation(directory, &account.email, &ids)?;
            }
            let id: u32 = wire
                .call("add_account", [(); 0], "Cannot create Delta Chat profile")
                .await?;
            // Identify our new profile before trying network I/O so that a
            // failed or timed-out authentication can reuse it on the next run.
            wire.call::<()>(
                "set_config",
                (id, PENDING_MAILBOX, &account.email),
                "Cannot identify new Delta Chat profile",
            )
            .await?;
            clear_creation(directory)?;
            (id, None)
        }
    };
    if let Some(stored) = &stored {
        transport.imap_user = transport.imap_user.or(stored.imap_user.as_deref());
        transport.imap_folder = transport.imap_folder.or(stored.imap_folder.as_deref());
        transport.smtp_user = transport.smtp_user.or(stored.smtp_user.as_deref());
    }
    if !stored
        .as_ref()
        .is_some_and(|stored| transport.matches(stored))
    {
        wire.call::<()>(
            "add_or_update_transport",
            (id, transport),
            "Delta Chat rejected the mailbox transport",
        )
        .await?;
    }
    if stored.is_none() {
        wire.call::<()>(
            "set_config",
            (id, PENDING_MAILBOX, None::<&str>),
            "Cannot clear pending Delta Chat profile marker",
        )
        .await?;
    }
    if let Some(name) = &account.display_name {
        wire.call::<()>(
            "set_config",
            (id, "displayname", name),
            "Cannot set Delta Chat display name",
        )
        .await?;
    }
    Ok(())
}

async fn busy_diagnostic(mut stderr: ChildStderr) -> bool {
    const MARKER: &[u8] = b"Delta Chat is already running";
    const OVERLAP: usize = MARKER.len() - 1;
    let mut found = false;
    let mut buf = Zeroizing::new([0u8; 4096]);
    let mut prefix = 0;
    while let Ok(count @ 1..) = stderr.read(&mut buf[prefix..]).await {
        let end = prefix + count;
        found |= buf[..end].windows(MARKER.len()).any(|part| part == MARKER);
        prefix = end.min(OVERLAP);
        buf.copy_within(end - prefix..end, 0);
        buf[prefix..end].zeroize();
    }
    found
}

pub(super) async fn login(
    server: &Path,
    directory: &Path,
    account: &Account,
    deadline: Instant,
    retry_attempts: u64,
    retry_delay: Duration,
) -> Result<()> {
    let mut remaining = retry_attempts;
    loop {
        if Instant::now() >= deadline {
            return Err(TIMEOUT);
        }
        let result = login_attempt(server, directory, account, deadline).await;
        if result != Err(TRANSIENT_CONFIGURE) || remaining <= 1 {
            return result;
        }
        remaining -= 1;
        let retry_at = Instant::now() + retry_delay;
        if retry_at >= deadline {
            return Err(TIMEOUT);
        }
        // The previous child is reaped before retrying. Core may still be
        // running its parallel SMTP probe when it reports an IMAP failure.
        sleep_until(retry_at).await;
    }
}

async fn login_attempt(
    server: &Path,
    directory: &Path,
    account: &Account,
    deadline: Instant,
) -> Result<()> {
    let transport = Transport::new(account)?;
    let mut command = std::process::Command::new(server);
    // Core creates its catalog, database, and lock with this inherited umask.
    // SAFETY: the post-fork closure only calls async-signal-safe umask.
    unsafe {
        command.pre_exec(|| {
            libc::umask(0o077);
            Ok(())
        });
    }
    let mut child = Command::from(command)
        .env("DC_ACCOUNTS_PATH", directory)
        .env("RUST_LOG", "error")
        .env("NO_COLOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| Failure::invalid("Cannot start Delta Chat RPC server"))?;
    let mut wire = Wire {
        stdin: child.stdin.take().ok_or(DISCONNECTED)?,
        stdout: child.stdout.take().ok_or(DISCONNECTED)?,
        buffer: Zeroizing::new([0; 8192]),
        start: 0,
        end: 0,
        frame: Zeroizing::new(Vec::with_capacity(MAX_FRAME)),
        // Two 4096-byte passwords escaped at up to six bytes per byte, plus
        // the bounded account metadata. Never reallocate a secret-bearing buffer.
        request: Zeroizing::new(Vec::with_capacity(64 * 1024)),
        next_id: 1,
    };
    let mut diagnostic = tokio::spawn(busy_diagnostic(child.stderr.take().ok_or(DISCONNECTED)?));
    let outcome = timeout_at(deadline, async {
        let ids = wire
            .call(
                "get_all_account_ids",
                [(); 0],
                "Cannot list Delta Chat profiles",
            )
            .await;
        let startup_failed = ids.is_err();
        let operation = match ids {
            Ok(ids) => reconcile(&mut wire, directory, ids, account, transport).await,
            Err(failure) => Err(failure),
        };
        // EOF asks Core to stop I/O and release its catalog lock cleanly.
        drop(wire);
        let status = child.wait().await.map_err(|_| DISCONNECTED)?;
        let busy = (&mut diagnostic).await.unwrap_or(false);
        if startup_failed && !status.success() && busy {
            return Err(BUSY);
        }
        operation?;
        if !status.success() {
            return Err(DISCONNECTED);
        }
        Ok(())
    })
    .await;
    if let Ok(result) = outcome {
        result
    } else {
        let _ = child.start_kill();
        diagnostic.abort();
        Err(TIMEOUT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_tcp_failures_but_not_smtp_tls_or_authentication_failures() {
        let frame = |details: &str| {
            serde_json::to_vec(&serde_json::json!({
                "id": 7, "jsonrpc": "2.0",
                "error": {"code": -1, "message": format!("Error:\n\n“{details}”")}
            }))
            .unwrap()
        };
        let tcp = "SMTP failed to connect: All connection attempts failed: Connection to 127.0.0.1:465 failed: Connection refused (os error 111)";
        assert!(transient_configure(&frame(tcp), 7));
        assert!(!transient_configure(&frame(tcp), 8));
        assert!(!transient_configure(
            &frame(&format!(
                "{tcp}; STARTTLS upgrade failed: invalid certificate"
            )),
            7
        ));
        assert!(!transient_configure(
            &frame("SMTP failed to login: 535 Authentication failed"),
            7
        ));
        assert!(!transient_configure(
            &frame("Could not find your mail server.\n\nPlease check your internet connection."),
            7
        ));
    }

    #[test]
    fn reads_all_core_socket_modes_but_only_accepts_tls_for_input() {
        for mode in ["plain", "automatic", "ssl", "starttls"] {
            let transport = format!(
                r#"{{"addr":"a@example.test","password":"q\"\\\u03bb","smtpPassword":"s\\\"","imapSecurity":"{mode}","smtpSecurity":"{mode}"}}"#
            );
            let stored: StoredTransport = serde_json::from_str(&transport).unwrap();
            assert!(stored.password.as_str() == "q\"\\λ");
            assert!(stored.smtp_password.as_deref().map(String::as_str) == Some("s\\\""));
        }
        for mode in ["plain", "automatic"] {
            assert!(serde_json::from_value::<Security>(serde_json::json!(mode)).is_err());
        }
    }

    #[test]
    fn requires_each_tls_endpoint_field_after_merging_overrides() {
        let complete = serde_json::json!({
            "email": "a@example.test", "password": "unused",
            "imap_host": "imap.example.test", "imap_port": 993, "imap_security": "ssl",
            "smtp_host": "smtp.example.test", "smtp_port": 587, "smtp_security": "starttls",
        });
        for field in [
            "imap_host",
            "imap_port",
            "imap_security",
            "smtp_host",
            "smtp_port",
            "smtp_security",
        ] {
            let mut partial = complete.clone();
            let value = partial.as_object_mut().unwrap().remove(field).unwrap();
            let mut account = Account::parse(&serde_json::to_vec(&partial).unwrap())
                .ok()
                .expect("valid account with missing endpoint field");
            assert!(
                Transport::new(&account).is_err(),
                "accepted missing {field}"
            );
            let overrides = serde_json::from_value(serde_json::json!({(field): value})).unwrap();
            account.transport.apply(overrides);
            assert!(
                Transport::new(&account).is_ok(),
                "rejected explicit {field}"
            );
        }
    }
}
