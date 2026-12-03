//! A test sender can connect only to its independently registered listener.
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};
pub fn notify(bound: SocketAddr, url: &str, header: &str) -> anyhow::Result<()> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| anyhow::anyhow!("origin"))?;
    let (authority, path) = rest
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("path"))?;
    anyhow::ensure!(
        bound.ip().is_loopback()
            && authority.parse::<SocketAddr>()? == bound
            && path.starts_with("callback/")
    );
    let mut s = TcpStream::connect_timeout(&bound, Duration::from_secs(1))?;
    s.set_read_timeout(Some(Duration::from_secs(1)))?;
    write!(
        s,
        "POST /{path} HTTP/1.1\r\nHost: {authority}\r\nX-Test: one\r\nX-Test: {header}\r\nContent-Length: 3\r\n\r\n"
    )?;
    s.write_all(b"a\0b")?;
    let mut ack = String::new();
    s.read_to_string(&mut ack)?;
    anyhow::ensure!(ack.starts_with("HTTP/1.1 200 ") && ack.ends_with("\r\n\r\nok"));
    Ok(())
}
