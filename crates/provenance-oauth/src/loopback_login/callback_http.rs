//! A single-use origin server. Only the accept loop can commit a callback.

use super::flow::{LoopbackFlow, LoopbackHost};
use std::{
    collections::VecDeque,
    future::{Future, poll_fn},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::AsRawFd,
    pin::Pin,
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, SemaphorePermit, watch},
    time::{Instant, timeout_at},
};
use zeroize::Zeroizing;

const MAX_CONNECTIONS: usize = 8;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_HEAD: usize = 32 * 1024;
const MAX_TARGET: usize = 16 * 1024;
const BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const NOT_FOUND: &[u8] = b"HTTP/1.1 404 Not Found\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const CAPTURED: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\nReturn to the terminal for the login result.\n";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum CallbackBindError {
    PortBusy,
    Unavailable,
}

impl From<io::Error> for CallbackBindError {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::AddrInUse {
            Self::PortBusy
        } else {
            Self::Unavailable
        }
    }
}

pub(super) struct CallbackListener {
    first: TcpListener,
    second: Option<TcpListener>,
}

impl CallbackListener {
    pub(super) fn bind(flow: &LoopbackFlow) -> Result<Self, CallbackBindError> {
        let bind = |ip: IpAddr| std::net::TcpListener::bind((ip, flow.redirect_port));
        let v4 = || bind(Ipv4Addr::LOCALHOST.into());
        let v6 = || bind(Ipv6Addr::LOCALHOST.into());
        let optional = |result: io::Result<_>| match result {
            Ok(socket) => Ok(Some(socket)),
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL)
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(CallbackBindError::from(e)),
        };
        let (first, second) = match flow.redirect_host {
            LoopbackHost::Ipv4Loopback => (v4()?, None),
            LoopbackHost::Ipv6Loopback => (v6()?, None),
            LoopbackHost::Localhost => match optional(v4())? {
                Some(first) => (first, optional(v6())?),
                None => (v6()?, None),
            },
        };
        let register = |socket: std::net::TcpListener| {
            socket.set_nonblocking(true)?;
            TcpListener::from_std(socket)
        };
        Ok(Self {
            first: register(first)?,
            second: second.map(register).transpose()?,
        })
    }

    async fn accept(&self) -> io::Result<TcpStream> {
        let (socket, _) = match &self.second {
            None => self.first.accept().await?,
            Some(second) => tokio::select! {
                result = self.first.accept() => result?,
                result = second.accept() => result?,
            },
        };
        Ok(socket)
    }

    pub(super) async fn accept_one(
        self,
        flow: &LoopbackFlow,
        mut cancel: watch::Receiver<()>,
    ) -> io::Result<Zeroizing<String>> {
        let slots = Semaphore::new(MAX_CONNECTIONS);
        let mut pending = VecDeque::with_capacity(MAX_CONNECTIONS);
        loop {
            tokio::select! {
                biased;
                _ = cancel.changed() => return Err(io::ErrorKind::Interrupted.into()),
                result = next_finished(&mut pending) => {
                    if let Some((mut socket, target)) = result {
                        drop(self);
                        drop(pending);
                        // Capture is final even if the browser closed before the reply.
                        let _ = socket.write_all(CAPTURED).await;
                        return Ok(target);
                    }
                }
                accepted = self.accept() => {
                    let socket = match accepted {
                        Ok(socket) => socket,
                        Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => continue,
                        Err(e) => return Err(e),
                    };
                    // Ready requests take priority above. Under pressure retire the
                    // oldest incomplete preconnect instead of queuing the ninth GET.
                    if slots.available_permits() == 0 {
                        pending.pop_front();
                    }
                    let permit = slots.try_acquire().map_err(io::Error::other)?;
                    let deadline = Instant::now() + REQUEST_TIMEOUT;
                    pending.push_back(Box::pin(handle(socket, flow, permit, deadline)));
                }
            }
        }
    }
}

impl Drop for CallbackListener {
    fn drop(&mut self) {
        // Transition listening sockets out of TCP_LISTEN immediately, even if
        // a concurrent fork momentarily retains a CLOEXEC descriptor before exec.
        // SAFETY: both descriptors are live owned sockets for the duration of Drop.
        unsafe {
            libc::shutdown(self.first.as_raw_fd(), libc::SHUT_RDWR);
            if let Some(second) = &self.second {
                libc::shutdown(second.as_raw_fd(), libc::SHUT_RDWR);
            }
        }
    }
}

// Keep the small, ordered set of borrowed futures local: dropping it closes every
// socket synchronously, including any other match, before sending a single 200.
type Capture = Option<(TcpStream, Zeroizing<String>)>;

async fn next_finished<F: Future<Output = Capture>>(
    pending: &mut VecDeque<Pin<Box<F>>>,
) -> Capture {
    poll_fn(|cx| {
        for (index, request) in pending.iter_mut().enumerate() {
            if let Poll::Ready(result) = request.as_mut().poll(cx) {
                pending.remove(index);
                return Poll::Ready(result);
            }
        }
        Poll::Pending
    })
    .await
}

async fn handle(
    mut socket: TcpStream,
    flow: &LoopbackFlow,
    _permit: SemaphorePermit<'_>,
    deadline: Instant,
) -> Capture {
    timeout_at(deadline, async {
        socket.readable().await.ok()?;
        let mut buf = Zeroizing::new(vec![0; MAX_HEAD]);
        let mut used = 0;
        let response = loop {
            let n = socket.read(&mut buf[used..]).await.ok()?;
            if n == 0 {
                break BAD_REQUEST;
            }
            // Look only at the new bytes plus a possible split delimiter. Parsing
            // the entire prefix after each byte makes a slow request quadratic.
            let from = used.saturating_sub(3);
            used += n;
            let tail = &buf[from..used];
            if tail.windows(3).any(|s| s == b"\n\r\n") || tail.windows(2).any(|s| s == b"\n\n") {
                let mut extra = Zeroizing::new([0u8; 1]);
                if matches!(socket.try_read(&mut *extra), Ok(1)) {
                    break BAD_REQUEST;
                }
                match parse(&buf[..used], flow) {
                    Ok(target) if Instant::now() < deadline => {
                        return Some((socket, Zeroizing::new(target.to_owned())));
                    }
                    Ok(_) => return None,
                    Err(reply) => break reply,
                }
            }
            if used == MAX_HEAD {
                break BAD_REQUEST;
            }
        };
        let _ = socket.write_all(response).await;
        // Closing with unread bytes can reset the connection and discard the
        // rejection. Send FIN first, then drain at most one more buffer.
        let _ = socket.shutdown().await;
        let _ = socket.read(&mut buf).await;
        None
    })
    .await
    .ok()?
}

fn parse<'a>(head: &'a [u8], flow: &LoopbackFlow) -> Result<&'a str, &'static [u8]> {
    let lines = head.iter().filter(|&&b| b == b'\n').count();
    if head.len() > MAX_HEAD || head.windows(2).filter(|s| *s == b"\r\n").count() != lines {
        return Err(BAD_REQUEST);
    }
    let mut headers = vec![httparse::EMPTY_HEADER; lines.saturating_sub(2)];
    let mut request = httparse::Request::new(&mut headers);
    if !head.starts_with(b"GET ")
        || !head.ends_with(b"\r\n\r\n")
        || request.parse(head) != Ok(httparse::Status::Complete(head.len()))
        || request.method != Some("GET")
        || request.version != Some(1)
    {
        return Err(BAD_REQUEST);
    }
    let mut host = false;
    let mut length = false;
    for header in request.headers {
        if header.name.eq_ignore_ascii_case("Host") {
            if host
                || !header
                    .value
                    .eq_ignore_ascii_case(flow.redirect_authority.as_bytes())
            {
                return Err(BAD_REQUEST);
            }
            host = true;
        } else if header.name.eq_ignore_ascii_case("Transfer-Encoding") {
            return Err(BAD_REQUEST);
        } else if header.name.eq_ignore_ascii_case("Content-Length") {
            if length || header.value.is_empty() || !header.value.iter().all(|&b| b == b'0') {
                return Err(BAD_REQUEST);
            }
            length = true;
        }
    }
    let target = request.path.ok_or(BAD_REQUEST)?;
    if !host || target.len() > MAX_TARGET || !target.starts_with('/') || target.starts_with("//") {
        return Err(BAD_REQUEST);
    }
    if target == "/favicon.ico" {
        return Err(NOT_FOUND);
    }
    flow.validate_target(target).map_err(|_| BAD_REQUEST)?;
    Ok(target)
}

// Reserve an ephemeral port across the handoff to bind() and subsequent
// closure checks. On Linux a non-listening SO_REUSEADDR socket permits the
// explicit bind but keeps parallel port-zero allocations off the same port.
#[cfg(test)]
pub(super) fn reserve_addr() -> (tokio::net::TcpSocket, std::net::SocketAddr) {
    let guard = tokio::net::TcpSocket::new_v4().unwrap();
    guard.set_reuseaddr(true).unwrap();
    guard.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let addr = guard.local_addr().unwrap();
    (guard, addr)
}

#[cfg(test)]
mod tests {
    use super::super::flow::CommandKind;
    use super::*;
    use std::net::{SocketAddr, TcpListener as StdListener};
    use tokio::time::timeout;

    const TARGET: &str = "/cb?x=a+b&code=c%2B%2f&x=%20&state=nonce";

    fn flow(host: &str, port: u16) -> LoopbackFlow {
        let url = format!(
            "https://accounts.google.com/o/oauth2/auth?response_type=code&state=nonce&redirect_uri=http://{host}:{port}/cb"
        );
        LoopbackFlow::parse_for_command(&url, &CommandKind::AgyLogin).unwrap()
    }

    fn server() -> (
        tokio::net::TcpSocket,
        CallbackListener,
        LoopbackFlow,
        SocketAddr,
    ) {
        let (guard, addr) = reserve_addr();
        let flow = flow("127.0.0.1", addr.port());
        (guard, CallbackListener::bind(&flow).unwrap(), flow, addr)
    }

    #[tokio::test]
    async fn exact_bind_and_conflict_in_either_family() {
        let (_guard, v4, flow4, addr) = server();
        assert_eq!(v4.first.local_addr().unwrap(), addr);
        assert!(v4.second.is_none());
        for flow in [flow4, flow("localhost", addr.port())] {
            assert!(matches!(
                CallbackListener::bind(&flow),
                Err(CallbackBindError::PortBusy)
            ));
        }
        drop(v4);
        let local = flow("localhost", addr.port());
        let ipv6 = flow("[::1]", addr.port());
        let addr6 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), addr.port());
        match StdListener::bind(addr6) {
            Ok(busy) => {
                for flow in [&ipv6, &local] {
                    assert!(matches!(
                        CallbackListener::bind(flow),
                        Err(CallbackBindError::PortBusy)
                    ));
                }
                // A failed second bind must release the first socket.
                drop(StdListener::bind(addr).unwrap());
                drop(busy);
                let bind_after_drop = |target: &LoopbackFlow| {
                    // A sibling test thread's concurrent fork can momentarily retain
                    // the dropped CLOEXEC listener fd until exec completes.
                    let deadline = Instant::now() + Duration::from_millis(500);
                    loop {
                        match CallbackListener::bind(target) {
                            Err(CallbackBindError::PortBusy) if Instant::now() < deadline => {
                                std::thread::sleep(Duration::from_millis(5));
                            }
                            other => return other.unwrap(),
                        }
                    }
                };
                let v6 = bind_after_drop(&ipv6);
                assert_eq!(v6.first.local_addr().unwrap(), addr6);
                assert!(v6.second.is_none());
                drop(v6);
                let both = bind_after_drop(&local);
                assert_eq!(both.first.local_addr().unwrap(), addr);
                assert_eq!(both.second.as_ref().unwrap().local_addr().unwrap(), addr6);
            }
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL)
                ) =>
            {
                assert!(matches!(
                    CallbackListener::bind(&ipv6),
                    Err(CallbackBindError::Unavailable)
                ));
                let only = CallbackListener::bind(&local).unwrap();
                assert_eq!(only.first.local_addr().unwrap(), addr);
                assert!(only.second.is_none());
            }
            Err(e) => panic!("unexpected IPv6 bind failure: {e}"),
        }
    }

    async fn request(addr: SocketAddr, head: &str) -> String {
        let mut socket = TcpStream::connect(addr).await.unwrap();
        socket.write_all(head.as_bytes()).await.unwrap();
        let mut reply = String::new();
        timeout(Duration::from_secs(3), socket.read_to_string(&mut reply))
            .await
            .unwrap()
            .unwrap();
        reply
    }

    fn get(addr: SocketAddr) -> String {
        format!("GET {TARGET} HTTP/1.1\r\nHost: {addr}\r\n\r\n")
    }

    #[tokio::test]
    async fn rejects_invalid_requests_without_consuming_or_reflecting_then_closes() {
        let (_guard, listener, flow, addr) = server();
        let (_sender, cancel) = watch::channel(());
        let task = tokio::spawn(async move { listener.accept_one(&flow, cancel).await });
        for invalid in [
            get(addr).replace("GET ", "POST "),
            get(addr).replace("1.1\r", "1.0\r"),
            get(addr).replace("nonce", "wrong"),
            get(addr).replace(TARGET, &format!("http://{addr}{TARGET}")),
            get(addr).replace("Host:", "Missing:"),
            get(addr).replace("Host:", &format!("hOST: {addr}\r\nHost:")),
            get(addr).replace(&addr.to_string(), "localhost:1234"),
            get(addr).replace(&addr.to_string(), "127.0.0.1:1"),
            get(addr).replace("Host:", "Transfer-Encoding: chunked\r\nHost:"),
            get(addr).replace("Host:", "Content-Length: 1\r\nHost:"),
            get(addr).replace("Host:", "Content-Length: 0\r\nHost:") + "z",
            get(addr) + "z",
            get(addr).replace(TARGET, &format!("{TARGET}&z={}", "x".repeat(MAX_TARGET))),
            get(addr).replace("Host:", &format!("X: {}\r\nHost:", "x".repeat(MAX_HEAD))),
            get(addr).replace("HTTP/1.1\r\n", "HTTP/1.1\n"),
        ] {
            assert_eq!(request(addr, &invalid).await.as_bytes(), BAD_REQUEST);
        }
        assert_eq!(
            request(addr, &get(addr).replace(TARGET, "/favicon.ico"))
                .await
                .as_bytes(),
            NOT_FOUND
        );
        let response = request(
            addr,
            &get(addr).replace("Host:", "Content-Length: 0\r\nhOsT:"),
        )
        .await;
        assert!(TcpStream::connect(addr).await.is_err());
        assert_eq!(*task.await.unwrap().unwrap(), TARGET);
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        for line in [
            "HTTP/1.1 200 OK",
            "Content-Type: text/plain; charset=utf-8",
            "Cache-Control: no-store",
            "Referrer-Policy: no-referrer",
            "Connection: close",
        ] {
            assert!(headers.lines().any(|h| h == line));
        }
        assert_eq!(body, "Return to the terminal for the login result.\n");
        assert!(!response.contains("nonce") && !response.contains("c%2B"));
    }

    #[tokio::test]
    async fn localhost_case_insensitive_host_and_exact_byte_limits() {
        let local = flow("localhost", 12345);
        let mut target = TARGET.to_owned();
        target.push_str("&x=");
        target.push_str(&"x".repeat(MAX_TARGET - target.len()));
        let base = format!("GET {target} HTTP/1.1\r\nHost: LOCALHOST:12345\r\nX: ");
        let head = format!("{base}{}\r\n\r\n", "a".repeat(MAX_HEAD - base.len() - 4));
        assert_eq!(parse(head.as_bytes(), &local).unwrap(), target);
        assert!(parse(head.replace(":12345", ":012345").as_bytes(), &local).is_err());
        assert!(parse(head.replace("GET /", "GET //").as_bytes(), &local).is_err());
    }

    #[tokio::test]
    async fn ninth_connection_bypasses_eight_preconnects_and_closes_them() {
        let (_guard, listener, flow, addr) = server();
        let (_sender, cancel) = watch::channel(());
        let task = tokio::spawn(async move { listener.accept_one(&flow, cancel).await });
        let mut idle = Vec::new();
        for _ in 0..8 {
            idle.push(TcpStream::connect(addr).await.unwrap());
        }
        let reply = timeout(Duration::from_secs(1), request(addr, &get(addr)))
            .await
            .unwrap();
        assert!(reply.starts_with("HTTP/1.1 200"));
        assert_eq!(*task.await.unwrap().unwrap(), TARGET);
        for mut socket in idle {
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        }
    }

    #[tokio::test]
    async fn partial_request_has_one_two_second_deadline_and_cancellation_closes_listener() {
        let (_guard, listener, flow, addr) = server();
        let (sender, cancel) = watch::channel(());
        let task = tokio::spawn(async move { listener.accept_one(&flow, cancel).await });
        let mut idle = TcpStream::connect(addr).await.unwrap();
        let start = Instant::now();
        idle.write_all(b"GET ").await.unwrap();
        tokio::time::sleep(Duration::from_millis(800)).await;
        idle.write_all(b"/cb").await.unwrap();
        assert_eq!(
            timeout(Duration::from_millis(1800), idle.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(start.elapsed() >= Duration::from_millis(1900));
        let mut other = TcpStream::connect(addr).await.unwrap();
        sender.send(()).unwrap();
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        assert!(!matches!(other.read(&mut [0]).await, Ok(1)));
        assert!(TcpStream::connect(addr).await.is_err());
    }

    #[tokio::test]
    async fn only_one_of_two_queued_matches_gets_a_reply_even_on_provider_error() {
        let (_guard, listener, flow, addr) = server();
        let (_sender, cancel) = watch::channel(());
        let mut first = TcpStream::connect(addr).await.unwrap();
        let mut second = TcpStream::connect(addr).await.unwrap();
        first
            .write_all(get(addr).replace("code=", "error=").as_bytes())
            .await
            .unwrap();
        second.write_all(get(addr).as_bytes()).await.unwrap();
        let captured = listener.accept_one(&flow, cancel).await.unwrap();
        assert_eq!(*captured, TARGET.replace("code=", "error="));
        let mut response = String::new();
        first.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(!matches!(second.read(&mut [0]).await, Ok(1)));
    }

    #[tokio::test]
    async fn browser_disconnect_does_not_undo_capture() {
        let (_guard, listener, flow, addr) = server();
        let (_sender, cancel) = watch::channel(());
        let mut socket = TcpStream::connect(addr).await.unwrap();
        socket.write_all(get(addr).as_bytes()).await.unwrap();
        drop(socket);
        let target = timeout(Duration::from_secs(1), listener.accept_one(&flow, cancel))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(*target, TARGET);
        assert!(TcpStream::connect(addr).await.is_err());
    }
}
