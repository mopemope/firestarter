use anyhow::{Error, Result};
use nix::sys::socket;
use std::fmt::Display;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Debug)]
pub enum ListenFd {
    TcpListener(SocketAddr),
    UnixListener(PathBuf),
    UdpSocket(SocketAddr),
}

// Only unlink a pathname still referring to the socket we bound.
pub struct SocketPath {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        if let Ok(m) = fs::symlink_metadata(&self.path) {
            if (m.dev(), m.ino()) == (self.dev, self.ino) {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

// Both endpoints must use the filesystem name, never the address prefix.
pub fn control_path(spec: &str) -> Result<String> {
    match spec.parse::<ListenFd>()? {
        ListenFd::UnixListener(path) => path
            .into_os_string()
            .into_string()
            .map_err(|_| anyhow::anyhow!("invalid control socket path")),
        _ => anyhow::bail!("expected a Unix control socket"),
    }
}

#[test]
fn test_control_path() {
    assert_eq!(control_path("unix::./a::b").unwrap(), "./a::b");
    assert_eq!(control_path("unix::monitor.sock").unwrap(), "monitor.sock");
    assert_eq!(control_path("/tmp/a::b").unwrap(), "/tmp/a::b");
    for invalid in [
        "",
        "unix::",
        "udp::1234",
        "tcp::1234",
        "1234",
        "127.0.0.1:80",
    ] {
        assert!(control_path(invalid).is_err());
    }
}

impl ListenFd {
    /// Creates a new listener from a string.
    pub fn new_listener(s: &str) -> Result<ListenFd> {
        if let Ok(port) = s.parse() {
            Ok(ListenFd::TcpListener(SocketAddr::new(
                Ipv4Addr::new(127, 0, 0, 1).into(),
                port,
            )))
        } else if let Ok(socket_addr) = s.parse() {
            Ok(ListenFd::TcpListener(socket_addr))
        } else if s.contains('/') {
            ListenFd::new_unix_listener(s)
        } else {
            Err(anyhow::format_err!(
                "unsupported specification '{}'. please provide \
                 an explicit socket type",
                s
            ))
        }
    }

    /// Creates a new tcp listener from a string.
    pub fn new_tcp_listener(s: &str) -> Result<ListenFd> {
        if let Ok(port) = s.parse() {
            Ok(ListenFd::TcpListener(SocketAddr::new(
                Ipv4Addr::new(127, 0, 0, 1).into(),
                port,
            )))
        } else {
            Ok(ListenFd::TcpListener(s.parse()?))
        }
    }

    /// Creates a new unix listener from a string.
    pub fn new_unix_listener(s: &str) -> Result<ListenFd> {
        Ok(ListenFd::UnixListener(PathBuf::from(s)))
    }

    /// Creates a new udp socket from a string.
    pub fn new_udp_socket(s: &str) -> Result<ListenFd> {
        if let Ok(port) = s.parse() {
            Ok(ListenFd::UdpSocket(SocketAddr::new(
                Ipv4Addr::new(127, 0, 0, 1).into(),
                port,
            )))
        } else {
            Ok(ListenFd::UdpSocket(s.parse()?))
        }
    }

    fn should_listen(&self) -> bool {
        match self {
            ListenFd::TcpListener(..) => true,
            ListenFd::UnixListener(..) => true,
            ListenFd::UdpSocket(..) => false,
        }
    }

    pub fn bind(&self, backlog: i32) -> Result<(OwnedFd, Option<SocketPath>)> {
        let (fam, ty) = sock_info(self)?;
        let sock = socket::socket(fam, ty, socket::SockFlag::empty(), None)?;
        bind_sock(&sock, self, socket::Backlog::new(backlog)?)?;
        let path = if let Self::UnixListener(path) = self {
            let m = fs::symlink_metadata(path)?;
            Some(SocketPath {
                path: path.clone(),
                dev: m.dev(),
                ino: m.ino(),
            })
        } else {
            None
        };
        Ok((sock, path))
    }

    pub fn bind_control(path: &str) -> Result<(std::os::unix::net::UnixListener, SocketPath)> {
        let spec = Self::UnixListener(PathBuf::from(path));
        let (fd, path) = spec.bind(1)?;
        let listener = std::os::unix::net::UnixListener::from(fd);
        listener.set_nonblocking(true)?;
        crate::utils::cvt(unsafe {
            libc::fcntl(listener.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC)
        })?;
        Ok((listener, path.unwrap()))
    }

    pub fn describe_raw_fd(&self, raw_fd: RawFd) -> Result<String> {
        let addr = describe_addr(raw_fd)?;
        Ok(match self {
            ListenFd::TcpListener(..) => format!("{} fd:{} (tcp listener)", addr, raw_fd),
            ListenFd::UnixListener(..) => format!("{} fd:{} (unix listener)", addr, raw_fd),
            ListenFd::UdpSocket(..) => format!("{} fd:{} (udp)", addr, raw_fd),
        })
    }
}

impl FromStr for ListenFd {
    type Err = Error;

    fn from_str(s: &str) -> Result<ListenFd, Error> {
        match s.split_once("::").filter(|(ty, val)| {
            !ty.is_empty() && ty.bytes().all(|b| b.is_ascii_alphabetic()) && !val.is_empty()
        }) {
            Some(("tcp", val)) => ListenFd::new_tcp_listener(val),
            Some(("unix", val)) => ListenFd::new_unix_listener(val),
            Some(("udp", val)) => ListenFd::new_udp_socket(val),
            Some((ty, _)) => Err(anyhow::format_err!("unknown socket type '{}'", ty)),
            None => ListenFd::new_listener(s),
        }
    }
}

fn bind_sock(sock: &OwnedFd, fd: &ListenFd, backlog: socket::Backlog) -> Result<()> {
    socket::setsockopt(sock, socket::sockopt::ReuseAddr, &true)?;
    match fd {
        ListenFd::TcpListener(addr) | ListenFd::UdpSocket(addr) => {
            let sa = socket::SockaddrStorage::from(*addr);
            socket::bind(sock.as_raw_fd(), &sa)?;
        }
        ListenFd::UnixListener(path) => {
            let ua = socket::UnixAddr::new(path)?;
            socket::bind(sock.as_raw_fd(), &ua)?;
        }
    }
    if fd.should_listen() {
        socket::listen(sock, backlog)?;
    }
    Ok(())
}

pub fn describe_addr(raw_fd: RawFd) -> Result<impl Display> {
    Ok(socket::getsockname::<socket::SockaddrStorage>(raw_fd)?)
}

fn sock_info(fd: &ListenFd) -> Result<(socket::AddressFamily, socket::SockType)> {
    Ok(match fd {
        ListenFd::TcpListener(addr) => (
            if addr.is_ipv4() {
                socket::AddressFamily::Inet
            } else {
                socket::AddressFamily::Inet6
            },
            socket::SockType::Stream,
        ),
        ListenFd::UdpSocket(addr) => (
            if addr.is_ipv4() {
                socket::AddressFamily::Inet
            } else {
                socket::AddressFamily::Inet6
            },
            socket::SockType::Datagram,
        ),
        ListenFd::UnixListener(_) => (socket::AddressFamily::Unix, socket::SockType::Stream),
    })
}

#[test]
fn test_listen_fd_from_str() {
    // bare port -> loopback tcp
    match "4000".parse::<ListenFd>().unwrap() {
        ListenFd::TcpListener(addr) => assert_eq!("127.0.0.1:4000", addr.to_string()),
        fd => panic!("unexpected {:?}", fd),
    }
    assert!(matches!(
        "127.0.0.1:4001".parse::<ListenFd>().unwrap(),
        ListenFd::TcpListener(_)
    ));
    // a path is a unix socket
    assert!(matches!(
        "/tmp/foo.sock".parse::<ListenFd>().unwrap(),
        ListenFd::UnixListener(_)
    ));
    assert!(matches!(
        "udp::127.0.0.1:4002".parse::<ListenFd>().unwrap(),
        ListenFd::UdpSocket(_)
    ));
    assert!(matches!(
        "[::1]:4000".parse::<ListenFd>().unwrap(),
        ListenFd::TcpListener(_)
    ));
    assert!(
        matches!("unix::/tmp/a::b".parse::<ListenFd>().unwrap(), ListenFd::UnixListener(p) if p == std::path::Path::new("/tmp/a::b"))
    );
    assert!("foo".parse::<ListenFd>().is_err());
    assert!("bar::1234".parse::<ListenFd>().is_err());
}
