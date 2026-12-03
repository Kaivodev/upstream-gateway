//! HTTP templates passed to the host. Credential references contain only manifest names.
use crate::{form, json, types::Request};
#[derive(Clone, Copy)]
pub struct SecretName<'a>(&'a str);
impl<'a> SecretName<'a> {
    pub fn new(s: &'a str) -> Option<Self> {
        (s.len() <= 64
            && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'))
        .then_some(Self(s))
    }
    pub fn as_str(self) -> &'a str {
        self.0
    }
    pub fn placeholder(self) -> String {
        format!("{{{{secret:{}}}}}", self.0)
    }
}
pub fn http(endpoint: &str, method: &str, target: &str) -> Request {
    Request {
        transport: "http".into(),
        endpoint: endpoint.into(),
        method: method.into(),
        target: target.into(),
        headers: vec![],
        body: vec![],
    }
}
fn field(name: &str, key: SecretName<'_>) -> String {
    format!(
        "{}={}",
        form::query_escape(name.as_bytes()),
        form::query_escape(key.placeholder().as_bytes())
    )
}
pub fn query_secret(req: &mut Request, name: &str, key: SecretName<'_>) {
    match req.target.split_once('?') {
        None => req.target.push('?'),
        Some((_, query)) if !query.is_empty() && !query.ends_with('&') => req.target.push('&'),
        _ => (),
    }
    req.target.push_str(&field(name, key));
}
pub fn header_secret(
    req: &mut Request,
    name: &str,
    prefix: &str,
    key: SecretName<'_>,
    suffix: &str,
) {
    req.headers.push((
        name.into(),
        vec![format!("{prefix}{}{suffix}", key.placeholder())],
    ));
}
pub fn form_secret(req: &mut Request, name: &str, key: SecretName<'_>) {
    if !req
        .headers
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case("content-type"))
    {
        req.headers.push((
            "Content-Type".into(),
            vec!["application/x-www-form-urlencoded".into()],
        ));
    }
    if !req.body.is_empty() {
        req.body.push(b'&');
    }
    req.body.extend_from_slice(field(name, key).as_bytes());
}
/// Replace one string token at an RFC 6901 pointer and preserve the surrounding bytes.
pub fn json_secret(body: &[u8], pointer: &str, key: SecretName<'_>) -> Option<Vec<u8>> {
    let doc = json::object(body)?;
    let node = doc.pointer(pointer)?;
    node.string()?;
    let raw = node.raw();
    let start = raw.as_ptr() as usize - body.as_ptr() as usize;
    let mut out = body[..start].to_vec();
    out.extend_from_slice(format!("\"{}\"", key.placeholder()).as_bytes());
    out.extend_from_slice(&body[start + raw.len()..]);
    Some(out)
}
