//! Declarative Postiz OIDC environment rendering and automatic Organization
//! API key gathering for `nix-provenance`.

mod client;
mod db;
mod state;

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use crate::client::PostizClient;
use crate::db::Psql;
use crate::state::{State, TokenSpec};

#[derive(Parser)]
#[command(name = "postiz-provision", about = "Declarative Postiz provisioner")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Gather declared Organization API keys from Postiz PostgreSQL, verify
    /// them against Postiz's loopback Public API, and install token files.
    Reconcile {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        runuser: PathBuf,
        #[arg(long)]
        psql: PathBuf,
        #[arg(long)]
        systemctl: Option<PathBuf>,
        #[arg(long, default_value_t = 60)]
        ready_timeout: u64,
    },
    /// Render `POSTIZ_OAUTH_CLIENT_SECRET` into a root-owned 0600 tmpfs
    /// EnvironmentFile from a systemd LoadCredential file.
    OauthEnv {
        #[arg(long)]
        client_secret_file: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Cmd::Reconcile {
            state: state_path,
            runuser,
            psql,
            systemctl,
            ready_timeout,
        } => {
            let raw = fs::read_to_string(&state_path)
                .with_context(|| format!("reading {}", state_path.display()))?;
            let state: State = serde_json::from_str(&raw)
                .with_context(|| format!("parsing {}", state_path.display()))?;
            state.validate()?;
            let db = Psql {
                runuser,
                psql,
                database: state.database.clone(),
            };
            reconcile(&state, &db, systemctl.as_deref(), ready_timeout)
        }
        Cmd::OauthEnv {
            client_secret_file,
            out,
        } => render_oauth_env(&client_secret_file, &out),
    }
}

fn reconcile(state: &State, db: &Psql, systemctl: Option<&Path>, ready_timeout: u64) -> Result<()> {
    if state.tokens.is_empty() {
        return Ok(());
    }

    let postiz = PostizClient::new(&state.url)?;
    postiz.wait_ready(Duration::from_secs(ready_timeout))?;

    let mut any_changed = false;
    for (name, token) in &state.tokens {
        let Some(api_key) = db.gather_or_populate_api_key(
            token.organization.as_deref(),
            token.owner_email.as_deref(),
        )?
        else {
            if state.allow_pending {
                eprintln!(
                    "postiz-provision: token {name} pending (no matching Postiz organization yet)"
                );
                continue;
            }
            bail!("postiz-provision: no matching Postiz organization found for token {name}");
        };

        postiz
            .verify_api_key(&api_key)
            .with_context(|| format!("verifying gathered key for token {name}"))?;

        if install_token_if_changed(token, &api_key)? {
            eprintln!("postiz-provision: token {name} installed");
            any_changed = true;
        }
    }

    if any_changed && let Some(systemctl_bin) = systemctl {
        for unit in &state.notify_units {
            let status = Command::new(systemctl_bin)
                .args(["try-restart", "--no-block", unit])
                .status()
                .with_context(|| format!("running systemctl try-restart {unit}"))?;
            if !status.success() {
                bail!("systemctl try-restart {unit} failed with {status}");
            }
            eprintln!("postiz-provision: queued try-restart for {unit}");
        }
    }

    Ok(())
}

fn render_oauth_env(secret_file: &Path, out: &Path) -> Result<()> {
    let raw = Zeroizing::new(
        fs::read_to_string(secret_file)
            .with_context(|| format!("reading {}", secret_file.display()))?,
    );
    let secret = raw.trim();
    if secret.is_empty() || secret.contains(['\n', '\r', '\0']) {
        bail!("OAuth client secret must be a single non-empty line without NUL bytes");
    }
    let escaped = systemd_env_quote(secret);
    let content = Zeroizing::new(format!("POSTIZ_OAUTH_CLIENT_SECRET={escaped}\n"));
    write_atomic_file(out, content.as_bytes(), None, None, 0o600)?;
    Ok(())
}

fn systemd_env_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        if matches!(ch, '\\' | '"' | '$') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

fn ensure_dir(dir: &Path) -> Result<()> {
    let mut missing = Vec::new();
    let mut cur = dir;
    while !cur.exists() {
        missing.push(cur);
        cur = cur.parent().context("path has no existing ancestor")?;
    }
    missing.reverse();
    for path in missing {
        fs::create_dir(path).with_context(|| format!("creating {}", path.display()))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// Resolve a Unix user/group name or numeric id from `/etc/passwd` or `/etc/group`.
fn resolve_id(db_path: &str, name_or_id: &str) -> Result<u32> {
    if let Ok(id) = name_or_id.parse::<u32>() {
        return Ok(id);
    }
    let content = fs::read_to_string(db_path).with_context(|| format!("reading {db_path}"))?;
    for line in content.lines() {
        let mut fields = line.split(':');
        if let (Some(name), Some(_), Some(id)) = (fields.next(), fields.next(), fields.next())
            && name == name_or_id
        {
            return id
                .parse::<u32>()
                .with_context(|| format!("parsing id {id:?} for {name_or_id:?} in {db_path}"));
        }
    }
    bail!("unknown principal {name_or_id:?} in {db_path}");
}

struct ExistingToken {
    content: Zeroizing<String>,
    uid: u32,
    gid: u32,
    mode: u32,
}

/// Read an existing token file without following symlinks (`O_NOFOLLOW | O_NONBLOCK`).
fn read_existing_token(path: &Path) -> Option<ExistingToken> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return None;
    }
    let mut buf = Zeroizing::new(String::new());
    file.take(4096).read_to_string(&mut buf).ok()?;
    if buf.len() >= 4096 {
        return None;
    }
    Some(ExistingToken {
        content: buf,
        uid: meta.uid(),
        gid: meta.gid(),
        mode: meta.mode() & 0o7777,
    })
}

/// Atomically install `value` at `token.path` when missing or drifted in content,
/// ownership, or mode. Returns `true` when the file was written/replaced.
fn install_token_if_changed(token: &TokenSpec, value: &str) -> Result<bool> {
    let uid = resolve_id("/etc/passwd", &token.owner)?;
    let gid = resolve_id("/etc/group", &token.group)?;
    let mode = token.mode_bits()?;

    if let Some(existing) = read_existing_token(&token.path)
        && existing.content.as_str() == value
        && existing.uid == uid
        && existing.gid == gid
        && existing.mode == mode
    {
        return Ok(false);
    }

    write_atomic_file(&token.path, value.as_bytes(), Some(uid), Some(gid), mode)?;
    Ok(true)
}

/// Write `bytes` to a same-directory temp file (`O_CREAT|O_EXCL`), apply
/// descriptor-based `fchown` and `fchmod`, `fsync`, and atomically rename.
fn write_atomic_file(
    path: &Path,
    bytes: &[u8],
    uid: Option<u32>,
    gid: Option<u32>,
    mode: u32,
) -> Result<()> {
    let parent = path.parent().context("target path has no parent")?;
    ensure_dir(parent)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("target path has no file name")?;
    let tmp = parent.join(format!(".{name}.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    let res = (|| -> Result<()> {
        if uid.is_some() || gid.is_some() {
            std::os::unix::fs::fchown(&file, uid, gid)?;
        }
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn install_token_is_idempotent_and_detects_change() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("tokens/fleetix-hub");
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let spec = TokenSpec {
            organization: None,
            owner_email: None,
            path: target.clone(),
            owner: uid.to_string(),
            group: gid.to_string(),
            mode: "0400".into(),
        };

        assert!(install_token_if_changed(&spec, "key-one").unwrap());
        assert_eq!(fs::read_to_string(&target).unwrap(), "key-one");
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o400);

        // Second write with same content/owner/mode is a no-op.
        assert!(!install_token_if_changed(&spec, "key-one").unwrap());

        // Rotated key replaces atomically.
        assert!(install_token_if_changed(&spec, "key-two").unwrap());
        assert_eq!(fs::read_to_string(&target).unwrap(), "key-two");
    }

    #[test]
    fn render_oauth_env_escapes_and_sets_0600() {
        let dir = tempdir().unwrap();
        let secret = dir.path().join("secret");
        let out = dir.path().join("oauth.env");
        fs::write(&secret, "a\"b$c\\d\n").unwrap();

        render_oauth_env(&secret, &out).unwrap();
        let rendered = fs::read_to_string(&out).unwrap();
        assert_eq!(rendered, "POSTIZ_OAUTH_CLIENT_SECRET=\"a\\\"b\\$c\\\\d\"\n");
        assert_eq!(fs::metadata(&out).unwrap().mode() & 0o777, 0o600);
    }
}
