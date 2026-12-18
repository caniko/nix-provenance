//! Resolve the real login session without starting a keyring or probing secrets.

use super::{
    flow::CommandKind,
    protocol::FailureReason::{self, DesktopUnavailable, StatusFailed},
    serve::OwnedChild,
};
use serde::Deserialize;
use std::{
    env, fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use tokio::{io::AsyncReadExt, time::timeout};
use zeroize::Zeroizing;

type Result<T, E = FailureReason> = std::result::Result<T, E>;
const SSH: &[&str] = &["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"];
const AGY_OVERRIDES: &[&str] = &[
    "AGY_ACP_FORCE_FILE_STORAGE",
    "CLOUD_CODE_URL",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "AGY_ADC_AUTH",
];

// Keep even show-environment (which can include unrelated credentials) out of
// diagnostics and out of growable, repeatedly reallocated output buffers.
async fn output(command: &mut Command, limit: u64) -> Result<Zeroizing<Vec<u8>>> {
    command.stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = OwnedChild::spawn(command).map_err(|_| DesktopUnavailable)?;
    let mut stdout = child
        .stdout()
        .map_err(|_| DesktopUnavailable)?
        .take(limit + 1);
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit as usize + 1));
    stdout
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| DesktopUnavailable)?;
    if bytes.len() > limit as usize
        || !child
            .wait()
            .await
            .map_err(|_| DesktopUnavailable)?
            .success()
    {
        return Err(DesktopUnavailable);
    }
    Ok(bytes)
}

pub(super) async fn identity() -> Result<(String, String)> {
    // SAFETY: the UID getters take no arguments and cannot fail.
    if unsafe { libc::getuid() == 0 || libc::geteuid() == 0 } {
        return Err(DesktopUnavailable);
    }
    let host = fs::read_to_string("/proc/sys/kernel/hostname").map_err(|_| DesktopUnavailable)?;
    let host = host.trim();
    let bytes = output(Command::new("id").arg("-un"), 1024).await?;
    let user = str::from_utf8(&bytes)
        .map_err(|_| DesktopUnavailable)?
        .trim();
    if host.is_empty() || user.is_empty() || user == "root" {
        return Err(DesktopUnavailable);
    }
    Ok((host.to_owned(), user.to_owned()))
}

// Never import the manager's whole environment. In particular it must not
// replace PATH, redirect the session bus or reintroduce auth overrides.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "SCREAMING_SNAKE_CASE")]
struct Manager {
    display: String,
    wayland_display: String,
    xauthority: String,
    home: String,
    xdg_config_home: String,
    xdg_data_home: String,
    xdg_state_home: String,
    xdg_cache_home: String,
    xdg_config_dirs: String,
    xdg_data_dirs: String,
}

pub(super) struct Desktop {
    pub(super) runtime: PathBuf,
    bus_runtime: PathBuf,
    manager: Manager,
    agy: bool,
}

fn is_private_dir(path: &Path, uid: libc::uid_t) -> bool {
    path.is_absolute()
        && fs::symlink_metadata(path).is_ok_and(|meta| {
            meta.file_type().is_dir() && meta.uid() == uid && (meta.mode() & 0o777) == 0o700
        })
}

fn resolve_runtime_dir(uid: libc::uid_t, default_runtime: PathBuf) -> Result<PathBuf> {
    match fs::symlink_metadata(&default_runtime) {
        Ok(_) => is_private_dir(&default_runtime, uid)
            .then_some(default_runtime)
            .ok_or(DesktopUnavailable),
        Err(err) if err.kind() == io::ErrorKind::NotFound => env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|path| is_private_dir(path, uid))
            .ok_or(DesktopUnavailable),
        Err(_) => Err(DesktopUnavailable),
    }
}

impl Desktop {
    pub(super) async fn connect(kind: &CommandKind) -> Result<Self> {
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        let bus_runtime = PathBuf::from(format!("/run/user/{uid}"));
        let runtime = resolve_runtime_dir(uid, bus_runtime.clone())?;
        let mut desktop = Self {
            runtime,
            bus_runtime,
            manager: Manager::default(),
            agy: matches!(kind, CommandKind::AgyLogin),
        };
        let mut check = desktop.command("systemctl");
        check.args(["--user", "is-active", "graphical-session.target"]);
        if output(&mut check, 128).await?.trim_ascii_end() != b"active" {
            return Err(DesktopUnavailable);
        }
        if !["DISPLAY", "WAYLAND_DISPLAY"]
            .iter()
            .any(|key| env::var_os(key).is_some_and(|v| !v.is_empty()))
        {
            let mut query = desktop.command("systemctl");
            query.args(["--user", "--output=json", "show-environment"]);
            let bytes = output(&mut query, 256 * 1024).await?;
            desktop.manager = serde_json::from_slice(&bytes).map_err(|_| DesktopUnavailable)?;
            if desktop.manager.display.is_empty() && desktop.manager.wayland_display.is_empty() {
                return Err(DesktopUnavailable);
            }
        }
        if desktop.manager.home.is_empty() && env::var_os("HOME").is_none_or(|s| s.is_empty()) {
            return Err(DesktopUnavailable);
        }
        Ok(desktop)
    }

    pub(super) fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        let m = &self.manager;
        for (key, value) in [
            ("DISPLAY", &m.display),
            ("WAYLAND_DISPLAY", &m.wayland_display),
            ("XAUTHORITY", &m.xauthority),
            ("HOME", &m.home),
            ("XDG_CONFIG_HOME", &m.xdg_config_home),
            ("XDG_DATA_HOME", &m.xdg_data_home),
            ("XDG_STATE_HOME", &m.xdg_state_home),
            ("XDG_CACHE_HOME", &m.xdg_cache_home),
            ("XDG_CONFIG_DIRS", &m.xdg_config_dirs),
            ("XDG_DATA_DIRS", &m.xdg_data_dirs),
        ] {
            if !value.is_empty() {
                command.env(key, value);
            }
        }
        command.env("XDG_RUNTIME_DIR", &self.runtime).env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}/bus", self.bus_runtime.display()),
        );
        for key in SSH {
            command.env_remove(key);
        }
        if self.agy {
            for key in AGY_OVERRIDES {
                command.env_remove(key);
            }
        }
        command
    }

    async fn select_collection(&self, busctl: &str) -> Result<&'static str> {
        const LOGIN_COLLECTION: &str = "/org/freedesktop/secrets/collection/login";
        const DEFAULT_COLLECTION: &str = "/org/freedesktop/secrets/aliases/default";
        #[derive(Deserialize)]
        struct CollectionsProperty {
            #[serde(rename = "type")]
            kind: String,
            data: Vec<String>,
        }
        let mut command = self.command(busctl);
        command.args([
            "--user",
            "--auto-start=no",
            "--json=short",
            "get-property",
            "org.freedesktop.secrets",
            "/org/freedesktop/secrets",
            "org.freedesktop.Secret.Service",
            "Collections",
        ]);
        let bytes = output(&mut command, 64 * 1024).await?;
        let property: CollectionsProperty =
            serde_json::from_slice(&bytes).map_err(|_| DesktopUnavailable)?;
        if property.kind != "ao" {
            return Err(DesktopUnavailable);
        }
        // agy checks the literal `/org/freedesktop/secrets/collection/login` path
        // when present and falls back to the default alias only when absent.
        if property.data.iter().any(|path| path == LOGIN_COLLECTION) {
            Ok(LOGIN_COLLECTION)
        } else {
            Ok(DEFAULT_COLLECTION)
        }
    }

    async fn require_unlocked(&self, busctl: &str) -> Result<()> {
        let collection = self.select_collection(busctl).await?;
        let mut command = self.command(busctl);
        command.args([
            "--user",
            "--auto-start=no",
            "get-property",
            "org.freedesktop.secrets",
            collection,
            "org.freedesktop.Secret.Collection",
            "Locked",
        ]);
        let bytes = output(&mut command, 32).await?;
        if !matches!(&bytes[..], b"b false\n" | b"b false") {
            return Err(DesktopUnavailable);
        }
        Ok(())
    }

    /// Check the collection before *each* status invocation. The enclosing
    /// worker deadline can only shorten the ten-second status budget.
    pub(super) async fn signed_in(&self, executable: &str) -> Result<bool> {
        if !self.agy {
            return Ok(false);
        }
        self.require_unlocked("busctl").await?;
        self.agy_status(executable).await
    }

    async fn agy_status(&self, executable: &str) -> Result<bool> {
        let mut command = self.command(executable);
        command
            .args(["login", "--status"])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = OwnedChild::spawn(&mut command).map_err(|_| StatusFailed)?;
        let status = timeout(Duration::from_secs(10), child.wait())
            .await
            .map_err(|_| StatusFailed)?
            .map_err(|_| StatusFailed)?;
        match status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(StatusFailed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::OsStr, os::unix::fs::PermissionsExt};

    fn desktop(agy: bool) -> Desktop {
        Desktop {
            runtime: "/run/user/321".into(),
            bus_runtime: "/run/user/321".into(),
            manager: serde_json::from_str(r#"{"DISPLAY":":2","WAYLAND_DISPLAY":"wl","XDG_CONFIG_HOME":"/desktop/config","HOME":"/desktop","DBUS_SESSION_BUS_ADDRESS":"untrusted","GOOGLE_API_KEY":"discard"}"#).unwrap(),
            agy,
        }
    }

    fn executable(dir: &Path, name: &str, body: &str) -> String {
        let path = dir.join(name);
        // Write via child sh so parallel test forks cannot inherit a writable fd (ETXTBSY).
        let status = Command::new("/bin/sh")
            .args(["-c", r#"printf '%s' "$2" > "$1""#, "write-test-script"])
            .arg(&path)
            .arg(format!("#!/bin/sh\n{body}\n"))
            .status()
            .unwrap();
        assert!(status.success());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path.to_str().unwrap().to_owned()
    }

    #[test]
    fn imports_only_desktop_fields_and_strips_transport_and_credential_overrides() {
        for agy in [false, true] {
            let command = desktop(agy).command("native");
            let value = |key: &str| command.get_envs().find(|(k, _)| *k == key).map(|(_, v)| v);
            for key in SSH {
                assert_eq!(value(key), Some(None));
            }
            for key in AGY_OVERRIDES {
                assert_eq!(value(key), agy.then_some(None));
            }
            for (key, expected) in [
                ("DISPLAY", ":2"),
                ("WAYLAND_DISPLAY", "wl"),
                ("HOME", "/desktop"),
                ("XDG_CONFIG_HOME", "/desktop/config"),
                ("XDG_RUNTIME_DIR", "/run/user/321"),
                ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/321/bus"),
            ] {
                assert_eq!(value(key), Some(Some(OsStr::new(expected))));
            }
        }
    }

    #[tokio::test]
    async fn secret_service_must_be_accessible_and_unlocked_without_activation() {
        let dir = tempfile::tempdir().unwrap();
        let desktop = desktop(true);
        let default_unlocked = executable(
            dir.path(),
            "default-unlocked",
            r#"case "$*" in
  '--user --auto-start=no --json=short get-property org.freedesktop.secrets /org/freedesktop/secrets org.freedesktop.Secret.Service Collections')
    echo '{"type":"ao","data":["/org/freedesktop/secrets/collection/work"]}' ;;
  '--user --auto-start=no get-property org.freedesktop.secrets /org/freedesktop/secrets/aliases/default org.freedesktop.Secret.Collection Locked')
    echo 'b false' ;;
  *) exit 2 ;;
esac"#,
        );
        desktop.require_unlocked(&default_unlocked).await.unwrap();

        // When collection/login exists and is unlocked, it succeeds even if default is locked.
        let login_unlocked = executable(
            dir.path(),
            "login-unlocked",
            r#"case "$*" in
  '--user --auto-start=no --json=short get-property org.freedesktop.secrets /org/freedesktop/secrets org.freedesktop.Secret.Service Collections')
    echo '{"type":"ao","data":["/org/freedesktop/secrets/collection/login","/org/freedesktop/secrets/collection/work"]}' ;;
  '--user --auto-start=no get-property org.freedesktop.secrets /org/freedesktop/secrets/collection/login org.freedesktop.Secret.Collection Locked')
    echo 'b false' ;;
  '--user --auto-start=no get-property org.freedesktop.secrets /org/freedesktop/secrets/aliases/default org.freedesktop.Secret.Collection Locked')
    echo 'b true' ;;
  *) exit 2 ;;
esac"#,
        );
        desktop.require_unlocked(&login_unlocked).await.unwrap();

        // When collection/login exists and is locked, never fall back to an unlocked default.
        let login_locked = executable(
            dir.path(),
            "login-locked",
            r#"case "$*" in
  '--user --auto-start=no --json=short get-property org.freedesktop.secrets /org/freedesktop/secrets org.freedesktop.Secret.Service Collections')
    echo '{"type":"ao","data":["/org/freedesktop/secrets/collection/login","/org/freedesktop/secrets/collection/work"]}' ;;
  '--user --auto-start=no get-property org.freedesktop.secrets /org/freedesktop/secrets/collection/login org.freedesktop.Secret.Collection Locked')
    echo 'b true' ;;
  '--user --auto-start=no get-property org.freedesktop.secrets /org/freedesktop/secrets/aliases/default org.freedesktop.Secret.Collection Locked')
    echo 'b false' ;;
  *) exit 2 ;;
esac"#,
        );
        assert_eq!(
            desktop.require_unlocked(&login_locked).await,
            Err(DesktopUnavailable)
        );

        for (name, body) in [
            (
                "locked",
                r#"case "$*" in *Collections) echo '{"type":"ao","data":[]}' ;; *) echo 'b true' ;; esac"#,
            ),
            ("missing", "exit 1"),
            (
                "bad-type",
                r#"echo '{"type":"as","data":["/org/freedesktop/secrets/collection/login"]}'"#,
            ),
            (
                "extra",
                r#"case "$*" in *Collections) echo '{"type":"ao","data":[]}' ;; *) echo 'b false junk' ;; esac"#,
            ),
            (
                "denied",
                r#"case "$*" in *Collections) echo '{"type":"ao","data":[]}' ;; *) echo 'b false'; exit 2 ;; esac"#,
            ),
        ] {
            let check = executable(dir.path(), name, body);
            assert_eq!(
                desktop.require_unlocked(&check).await,
                Err(DesktopUnavailable)
            );
        }
        assert_eq!(
            desktop
                .require_unlocked(dir.path().join("absent").to_str().unwrap())
                .await,
            Err(DesktopUnavailable)
        );
    }

    #[tokio::test]
    async fn status_only_distinguishes_zero_and_one() {
        let dir = tempfile::tempdir().unwrap();
        for (code, expected) in [(0, Ok(true)), (1, Ok(false)), (2, Err(StatusFailed))] {
            let path = executable(
                dir.path(),
                &format!("agy-{code}"),
                &format!("[ \"$*\" = 'login --status' ] || exit 42\nexit {code}"),
            );
            assert_eq!(desktop(true).agy_status(&path).await, expected);
        }
    }

    #[test]
    fn runtime_dir_requires_private_owned_non_symlink_directory() {
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        let base = tempfile::tempdir().unwrap();
        let ok_dir = base.path().join("ok");
        fs::create_dir(&ok_dir).unwrap();
        fs::set_permissions(&ok_dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(is_private_dir(&ok_dir, uid));
        assert!(!is_private_dir(&ok_dir, uid ^ 1));

        let wide_dir = base.path().join("wide");
        fs::create_dir(&wide_dir).unwrap();
        fs::set_permissions(&wide_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!is_private_dir(&wide_dir, uid));
        assert_eq!(resolve_runtime_dir(uid, wide_dir), Err(DesktopUnavailable));

        let link = base.path().join("link");
        std::os::unix::fs::symlink(&ok_dir, &link).unwrap();
        assert!(!is_private_dir(&link, uid));
        assert_eq!(resolve_runtime_dir(uid, link), Err(DesktopUnavailable));
        assert!(!is_private_dir(Path::new("relative"), uid));
    }
}
