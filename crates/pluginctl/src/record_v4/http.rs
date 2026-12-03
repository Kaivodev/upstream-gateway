//! A single HTTP/1 exchange on an explicitly pinned socket.
use super::*;
use plugin_host::environment::{Cancellation, MissingResponse};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

pub const TIMEOUT: Duration = Duration::from_secs(5);
const BODY: usize = 262144;
pub fn peer(origin: &str) -> Result<SocketAddr> {
    let addr: SocketAddr = origin.strip_prefix("http://").context("origin")?.parse()?;
    ensure!(addr.ip().is_loopback() && addr.port() != 0 && !origin.contains('%'));
    Ok(addr)
}
pub fn business_path(target: &str) -> Result<()> {
    ensure!(
        target.starts_with('/')
            && !target.starts_with("//")
            && target
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'#' | b'\\'))
    );
    let path = target.split('?').next().unwrap();
    // Encoded delimiters, encoded dots and percent signs can be interpreted
    // differently at an intermediary. Control routing always uses literal segments.
    let mut decoded = Vec::new();
    let mut i = 0;
    let b = path.as_bytes();
    while i < b.len() {
        if b[i] == b'%' {
            let n = u8::from_str_radix(path.get(i + 1..i + 3).context("path")?, 16)?;
            ensure!(n.is_ascii_alphanumeric() || b"_-~".contains(&n));
            decoded.push(n);
            i += 3;
        } else {
            decoded.push(b[i]);
            i += 1;
        }
    }
    let path = std::str::from_utf8(&decoded)?;
    ensure!(
        !path.contains("//")
            && !path.split('/').any(|s| matches!(s, "." | ".."))
            && !path
                .trim_start_matches('/')
                .to_ascii_lowercase()
                .starts_with("__test")
    );
    Ok(())
}
pub fn target<'a>(url: &'a str, origins: &[String]) -> Result<(&'a str, &'a str)> {
    let (_, rest) = url.split_once("://").context("origin")?;
    let (authority, path) = rest.split_once('/').context("origin")?;
    let path = &url[url.len() - path.len() - 1..];
    let origin = &url[..url.len() - path.len()];
    ensure!(origins.iter().any(|s| s == origin));
    business_path(path)?;
    Ok((authority, path))
}
struct Timed<'a> {
    socket: &'a TcpStream,
    deadline: Instant,
    cancel: &'a Cancellation,
}
impl Timed<'_> {
    fn io(
        &self,
        mut f: impl FnMut(&TcpStream, Duration) -> io::Result<usize>,
    ) -> io::Result<usize> {
        loop {
            let wait = self
                .deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(100));
            if wait.is_zero() || self.cancel.cancelled() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match f(self.socket, wait) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                r => return r,
            }
        }
    }
}
impl Read for Timed<'_> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.io(|mut s, t| {
            s.set_read_timeout(Some(t))?;
            s.read(b)
        })
    }
}
impl Write for Timed<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.io(|mut s, t| {
            s.set_write_timeout(Some(t))?;
            s.write(b)
        })
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
pub struct Message {
    pub headers: BTreeMap<String, Vec<String>>,
    pub body: Vec<u8>,
    pub first: String,
}
fn line(r: &mut impl BufRead, budget: &mut usize) -> Result<Vec<u8>> {
    let mut b = vec![];
    r.take(*budget as u64).read_until(b'\n', &mut b)?;
    ensure!(b.ends_with(b"\r\n"), "invalid framing");
    *budget -= b.len();
    b.truncate(b.len() - 2);
    Ok(b)
}
fn message(r: &mut impl BufRead, callback: bool) -> Result<Message> {
    let mut budget = 16 << 10;
    if r.fill_buf()?.is_empty() {
        return Err(MissingResponse.into());
    }
    let first = String::from_utf8(line(r, &mut budget)?)?;
    let mut headers = BTreeMap::<String, Vec<String>>::new();
    loop {
        let b = line(r, &mut budget)?;
        if b.is_empty() {
            break;
        }
        let (k, v) = std::str::from_utf8(&b)?.split_once(':').context("header")?;
        ensure!(plugin_host::package::token(k) && v.bytes().all(|b| b == 9 || b >= 32 && b != 127));
        headers
            .entry(k.to_ascii_lowercase())
            .or_default()
            .push(v.trim_matches([' ', '\t']).into());
    }
    let limit = if callback { 65536 } else { BODY };
    let mut body = vec![];
    if let Some(te) = headers.get("transfer-encoding") {
        ensure!(
            te.len() == 1
                && te[0].eq_ignore_ascii_case("chunked")
                && !headers.contains_key("content-length")
        );
        let mut framing = 16 << 10;
        loop {
            let size = line(r, &mut framing)?;
            let digits = size.split(|b| *b == b';').next().unwrap();
            ensure!(!digits.is_empty() && digits.iter().all(u8::is_ascii_hexdigit));
            let n = usize::from_str_radix(std::str::from_utf8(digits)?, 16)?;
            if n == 0 {
                ensure!(line(r, &mut framing)?.is_empty());
                break;
            }
            ensure!(n <= limit - body.len());
            let start = body.len();
            body.resize(start + n, 0);
            r.read_exact(&mut body[start..])?;
            ensure!(line(r, &mut framing)?.is_empty());
        }
    } else if let Some(cl) = headers.get("content-length") {
        ensure!(cl.len() == 1 && !cl[0].is_empty() && cl[0].bytes().all(|b| b.is_ascii_digit()));
        let n: usize = cl[0].parse()?;
        ensure!(n <= limit);
        body.resize(n, 0);
        r.read_exact(&mut body)?;
    } else if !callback {
        r.take(limit as u64 + 1).read_to_end(&mut body)?;
        ensure!(body.len() <= limit);
    }
    Ok(Message {
        first,
        headers,
        body,
    })
}
pub fn callback(s: &TcpStream, addr: SocketAddr) -> Result<Message> {
    ensure!(addr.ip().is_loopback());
    s.set_nonblocking(false)?;
    message(
        &mut BufReader::new(Timed {
            socket: s,
            deadline: Instant::now() + TIMEOUT,
            cancel: &Cancellation::default(),
        }),
        true,
    )
}
pub struct Outgoing<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub authority: &'a str,
    pub headers: &'a plugin_host::types::Headers,
    pub body: &'a [u8],
}
pub fn send(
    s: &TcpStream,
    q: Outgoing<'_>,
    deadline: Instant,
    cancel: &Cancellation,
) -> Result<(u16, Message)> {
    ensure!(
        plugin_host::package::token(q.method)
            && q.authority.bytes().all(|b| b.is_ascii_graphic())
            && q.path.bytes().all(|b| b.is_ascii_graphic())
    );
    let mut io = Timed {
        socket: s,
        deadline,
        cancel,
    };
    write!(
        io,
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n",
        q.method,
        q.path,
        q.authority,
        q.body.len()
    )?;
    for (k, vs) in q.headers {
        ensure!(plugin_host::package::token(k));
        for v in vs {
            ensure!(v.bytes().all(|b| b == 9 || b >= 32 && b != 127));
            write!(io, "{k}: {v}\r\n")?;
        }
    }
    io.write_all(b"\r\n")?;
    io.write_all(q.body)?;
    let m = message(&mut BufReader::new(io), false)?;
    let mut parts = m.first.splitn(3, ' ');
    ensure!(matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0")));
    let code = parts.next().context("status")?;
    ensure!(code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()));
    let code = code.parse()?;
    ensure!((200..=599).contains(&code));
    Ok((code, m))
}
pub fn driver(
    peer: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &[u8],
) -> Result<Message> {
    let mut headers = vec![];
    if let Some(t) = token {
        ensure!(
            path.starts_with("/__test/")
                && t.len() >= 16
                && t.bytes().all(|b| b.is_ascii_graphic())
        );
        headers.push(("Authorization".into(), vec![format!("Bearer {t}")]));
    } else {
        business_path(path)?;
    }
    if !body.is_empty() {
        headers.push(("Content-Type".into(), vec!["application/json".into()]));
    }
    let end = Instant::now() + TIMEOUT;
    let s = TcpStream::connect_timeout(&peer, TIMEOUT)?;
    let (status, msg) = send(
        &s,
        Outgoing {
            method,
            path,
            authority: &peer.to_string(),
            headers: &headers,
            body,
        },
        end,
        &Default::default(),
    )?;
    ensure!((200..=299).contains(&status));
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cashier_and_business_routes_stay_on_the_bound_peer() {
        let ok = vec!["https://api.example.com".to_owned()];
        assert!(target("https://api.example.com/cashier?id=a%2Fb", &ok).is_ok());
        for url in [
            "https://foreign.example/cashier",
            "https://api.example.com.evil/cashier",
            "https://api.example.com/__test/credentials",
            "https://api.example.com/%5f_test/reset",
            "https://api.example.com/api/../__test/reset",
            "https://api.example.com/api/%252f__test/reset",
        ] {
            assert!(target(url, &ok).is_err());
        }
    }
    #[test]
    fn a_callback_from_a_non_loopback_peer_is_refused_before_reading() -> Result<()> {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let mut client = TcpStream::connect(listener.local_addr()?)?;
        let (socket, peer) = listener.accept()?;
        client.write_all(b"POST /callback/test HTTP/1.1\r\nContent-Length: 0\r\n\r\n")?;
        // Only the metadata supplied by accept changes. All traffic stays on loopback.
        let other = SocketAddr::from((std::net::Ipv4Addr::BROADCAST, peer.port()));
        ensure!(callback(&socket, other).is_err(), "accepted foreign peer");
        ensure!(callback(&socket, peer)?.first == "POST /callback/test HTTP/1.1");
        Ok(())
    }
    #[test]
    fn callback_parser_preserves_percent_bytes_and_repeated_headers() {
        let mut raw=b"POST /callback/order?q=a%2fb HTTP/1.1\r\nX-Test: one\r\nx-test: two\r\nContent-Length: 3\r\n\r\n\xff\0a".as_slice();
        let msg = message(&mut raw, true).unwrap();
        assert_eq!(msg.headers["x-test"], ["one", "two"]);
        assert_eq!(msg.body, b"\xff\0a");
        assert!(msg.first.contains("q=a%2fb"));
    }
}
