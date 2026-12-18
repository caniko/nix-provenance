//! Private, one-shot browser handoff. No URL ever crosses the worker's stderr.

use std::{
    env,
    ffi::{OsStr, OsString},
    fs, io,
    os::unix::{
        ffi::OsStringExt,
        fs::{PermissionsExt, symlink},
    },
    path::Path,
    process::{Command, ExitCode},
    time::Duration,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    runtime::Builder,
    time::timeout,
};
use zeroize::Zeroizing;

pub const BROWSER_SOCKET_ENV: &str = "PROVENANCE_BROWSER_SOCKET";
pub(super) const MAX_URL: usize = 16 * 1024;
const SOCKET: &str = "open.sock";
const ACK: u8 = 1;

fn dispatch(program: &OsStr, socket: Option<&OsStr>) -> bool {
    Path::new(program).file_name() == Some(OsStr::new("xdg-open"))
        && socket.is_some_and(|s| !s.is_empty())
}

/// Must run before Clap, including when invoked through the sandbox symlink.
pub fn should_dispatch_opener() -> bool {
    env::args_os()
        .next()
        .is_some_and(|program| dispatch(&program, env::var_os(BROWSER_SOCKET_ENV).as_deref()))
}

fn argument(mut args: impl Iterator<Item = OsString>) -> Option<Zeroizing<Vec<u8>>> {
    let url = Zeroizing::new(args.next()?.into_vec());
    if args.next().is_some() || !valid_url(&url) {
        return None;
    }
    Some(url)
}

fn valid_url(url: &[u8]) -> bool {
    url.len() <= MAX_URL
        && url
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case(b"https://"))
        && !url
            .iter()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        && str::from_utf8(url).is_ok()
}

async fn send(socket: &Path, url: &[u8]) -> io::Result<()> {
    let mut stream = UnixStream::connect(socket).await?;
    stream.write_u16(url.len() as u16).await?;
    stream.write_all(url).await?;
    stream.shutdown().await?;
    if stream.read_u8().await? != ACK {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

/// Report failure only by exit code. The invoking CLI may be waiting for us
/// to return before it starts processing HTTP requests.
pub fn capture_opener() -> ExitCode {
    let Some(url) = argument(env::args_os().skip(1)) else {
        return ExitCode::FAILURE;
    };
    let Some(socket) = env::var_os(BROWSER_SOCKET_ENV) else {
        return ExitCode::FAILURE;
    };
    let Ok(runtime) = Builder::new_current_thread().enable_all().build() else {
        return ExitCode::FAILURE;
    };
    match runtime
        .block_on(async { timeout(Duration::from_secs(5), send(Path::new(&socket), &url)).await })
    {
        Ok(Ok(())) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}

pub(super) struct OpenerSandbox {
    listener: Option<UnixListener>,
    directory: TempDir,
}

impl OpenerSandbox {
    pub(super) fn new(runtime: &Path) -> io::Result<Self> {
        let directory = tempfile::Builder::new()
            .prefix("oauth-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(runtime)?;
        let socket = directory.path().join(SOCKET);
        let listener = UnixListener::bind(&socket)?;
        fs::set_permissions(socket, fs::Permissions::from_mode(0o600))?;
        symlink(env::current_exe()?, directory.path().join("xdg-open"))?;
        Ok(Self {
            listener: Some(listener),
            directory,
        })
    }

    pub(super) fn configure(&self, command: &mut Command) -> io::Result<()> {
        let dir = self.directory.path();
        let path = env::var_os("PATH").ok_or(io::ErrorKind::NotFound)?;
        let path = env::join_paths(std::iter::once(dir.to_owned()).chain(env::split_paths(&path)))
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        command
            .env("PATH", path)
            .env("BROWSER", dir.join("xdg-open"))
            .env(BROWSER_SOCKET_ENV, dir.join(SOCKET));
        Ok(())
    }

    pub(super) async fn receive(&mut self) -> io::Result<Zeroizing<Vec<u8>>> {
        let listener = self.listener.take().ok_or(io::ErrorKind::NotConnected)?;
        let (mut peer, _) = listener.accept().await?;
        // Close the address as well as our descriptor. A concurrent fork
        // can retain a copy of the listening fd until exec.
        fs::remove_file(self.directory.path().join(SOCKET))?;
        drop(listener);
        // SAFETY: geteuid has no preconditions. On Linux peer_cred reads
        // SO_PEERCRED (struct ucred) on the accepted socket, not client data.
        check_uid(&peer, unsafe { libc::geteuid() })?;
        let len = peer.read_u16().await? as usize;
        if !(1..=MAX_URL).contains(&len) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut bytes = Zeroizing::new(vec![0; len]);
        peer.read_exact(&mut bytes).await?;
        if !valid_url(&bytes) || peer.read(&mut [0]).await? != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        peer.write_u8(ACK).await?;
        Ok(bytes)
    }
}

fn check_uid(stream: &UnixStream, uid: libc::uid_t) -> io::Result<()> {
    if stream.peer_cred()?.uid() != uid {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_and_argument_boundaries() {
        let socket = Some(OsStr::new("/run/user/123/open.sock"));
        assert!(dispatch(OsStr::new("/private/xdg-open"), socket));
        assert!(!dispatch(OsStr::new("xdg-open"), None));
        assert!(!dispatch(OsStr::new("xdg-open"), Some(OsStr::new(""))));
        assert!(!dispatch(OsStr::new("other-xdg-open"), socket));
        assert!(argument(std::iter::empty()).is_none());
        assert!(argument(["https://test".into(), "extra".into()].into_iter()).is_none());
        let mut url = String::from("https://");
        url.push_str(&"a".repeat(MAX_URL - url.len()));
        assert!(argument(std::iter::once(url.clone().into())).is_some());
        url.push('a');
        assert!(argument(std::iter::once(url.into())).is_none());
    }

    #[tokio::test]
    async fn private_single_handoff_and_cleanup() {
        let root = tempfile::tempdir().unwrap();
        let mut sandbox = OpenerSandbox::new(root.path()).unwrap();
        let dir = sandbox.directory.path().to_owned();
        let socket = dir.join(SOCKET);
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&socket), 0o600);
        assert_eq!(
            fs::read_link(dir.join("xdg-open")).unwrap(),
            env::current_exe().unwrap()
        );
        use std::os::fd::AsFd;
        let _inherited = sandbox
            .listener
            .as_ref()
            .unwrap()
            .as_fd()
            .try_clone_to_owned()
            .unwrap();
        let url = b"https://provider.test/auth?state=test";
        let (received, ()) = tokio::try_join!(sandbox.receive(), send(&socket, url)).unwrap();
        assert_eq!(&received[..], url);
        assert!(UnixStream::connect(socket).await.is_err());
        drop(sandbox);
        assert!(!dir.exists());
    }

    #[tokio::test]
    async fn kernel_credentials_and_oversize_wire_frame() {
        let (peer, _other) = UnixStream::pair().unwrap();
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        check_uid(&peer, uid).unwrap();
        assert_eq!(
            check_uid(&peer, uid ^ 1).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let root = tempfile::tempdir().unwrap();
        let mut sandbox = OpenerSandbox::new(root.path()).unwrap();
        let dir = sandbox.directory.path().to_owned();
        let mut client = UnixStream::connect(dir.join(SOCKET)).await.unwrap();
        client.write_u16((MAX_URL + 1) as u16).await.unwrap();
        assert_eq!(
            sandbox.receive().await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(client.read_u8().await.is_err());
        drop(sandbox);
        assert!(!dir.exists());
    }
}
