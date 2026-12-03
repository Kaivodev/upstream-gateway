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

#[test]
fn callback_input_without_wait_still_binds_and_checks_delivery() -> anyhow::Result<()> {
    use super::*;
    let recipe = serde_json::from_value(json!({
        "version":1,"role":"trade","account":"a","credentials":{},"endpoints":{},
        "scenarios":[{"name":"create_payment/success","actions":[{
            "run":"create_payment","input":{"callback_url":"{{callback}}/callback"},
            "expect":{"category":"completed","requests":0,"responses":0}}]}]
    }))?;
    let bind = || Listener::bind(&recipe, &BTreeMap::new(), |_, _, _| unreachable!());
    let listener = bind()?;
    let path = "{{callback}}/callback";
    listener.register(path, "first", None, false)?;
    assert!(listener.register(path, "second", None, false).is_err());
    listener.finish()?;

    let listener = bind()?;
    let url = listener.register(path, "first", None, true)?;
    listener.register(path, "second", None, true)?;
    let mut conn = TcpStream::connect(listener.origin.strip_prefix("http://").unwrap())?;
    write!(
        conn,
        "POST /callback HTTP/1.1\r\nHost: {}\r\nContent-Length: 0\r\n\r\n",
        url.split('/').nth(2).unwrap()
    )?;
    // The complete delivery is queued before finish, without waiting for an acknowledgement.
    assert_eq!(
        listener.finish().unwrap_err().to_string(),
        "unexpected callback"
    );
    Ok(())
}

#[test]
fn content_routed_orders_share_the_root_callback_and_keep_the_routed_subject() -> anyhow::Result<()>
{
    use super::*;
    let recipe = serde_json::from_value(json!({
        "version":1,"role":"trade","account":"a","credentials":{},"endpoints":{},
        "scenarios":[{"name":"verify_callback/success","actions":[{"wait_callback":{
            "path":"/callback","ack":{"status":200,"body":"ok"},
            "shape":{"method":"POST","path_suffix":"","raw_query":"","body":"","headers":{}}
        }}]}]
    }))?;
    let listener = Listener::bind(&recipe, &BTreeMap::new(), |_, _, _| unreachable!())?;
    for order in ["first", "second"] {
        listener.register("{{callback}}/callback", order, None, true)?;
    }
    let authority = listener.origin.strip_prefix("http://").unwrap();
    let mut stream = TcpStream::connect(authority)?;
    write!(
        stream,
        "POST /callback HTTP/1.1\r\nHost: {authority}\r\nContent-Length: 0\r\n\r\n"
    )?;
    let delivery = listener.wait("/callback")?;
    let selected = delivery.verify(json!({"order":{"order_id":"second"}}),
        Some(json!([{"kind":"order","order_id":"first","wire_id":"one"},{"kind":"order","order_id":"second","wire_id":"two"}])), true)?;
    assert_eq!(selected["subject"], json!({"kind":"order","wire_id":"two"}));
    listener.finish()
}
