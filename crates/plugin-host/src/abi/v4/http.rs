use super::{
    Check, Config,
    scan::{decoded, encoded, escaped_match},
    state::Secrets,
    types::{Headers, Request},
};
use crate::{engine::Options, types::HttpRequest};
use memchr::memmem;
use plugin_package::{Endpoint, Manifest, Placement, PlacementCredential};
mod json;
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};
use zeroize::Zeroizing;

pub(super) const BODY_LIMIT: usize = 256 << 10;
pub(super) const URL_LIMIT: usize = 65534;
const MARKER: &[u8] = b"{{secret:";
const BAD: &str = "secret_placeholder";

fn has(b: &[u8], needle: &[u8]) -> bool {
    memmem::find(b, needle).is_some()
}
fn marker(b: &[u8]) -> bool {
    let hit = |v: &[u8]| {
        if has(v, MARKER) {
            return true;
        }
        let bytes = decoded(v);
        if has(&bytes, MARKER) {
            return true;
        }
        // An opaque field or non-JSON body can still carry JSON unicode escapes.
        if !has(&bytes, br"\u00") {
            return false;
        }
        let mut plain = Vec::with_capacity(bytes.len());
        let mut rest = bytes.as_ref();
        while let [b, tail @ ..] = rest {
            if let [b'\\', b'u', b'0', b'0', hi, lo, more @ ..] = rest
                && let (Some(hi), Some(lo)) =
                    ((*hi as char).to_digit(16), (*lo as char).to_digit(16))
            {
                plain.push((hi * 16 + lo) as u8);
                rest = more;
            } else {
                plain.push(*b);
                rest = tail;
            }
        }
        has(&plain, MARKER)
    };
    hit(b) || escaped_match(b, hit)
}
fn braces(b: &[u8]) -> bool {
    has(b, b"{{") || has(b, b"}}")
}
fn placeholder(key: &PlacementCredential) -> String {
    format!("{{{{secret:{}}}}}", key.name)
}

fn token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}
fn invalid_header_byte(b: u8) -> bool {
    b != b'\t' && b.is_ascii_control()
}

fn coding_matches(value: &[u8], expected: &[u8]) -> bool {
    value.trim_ascii().eq_ignore_ascii_case(expected)
}

pub(super) fn supported_response_codings(headers: &[(String, Vec<Vec<u8>>)]) -> bool {
    let absent_or_single = |name: &str, expected: &[u8]| {
        let mut fields = headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name));
        let Some((_, values)) = fields.next() else {
            return true;
        };
        matches!(values.as_slice(), [v] if coding_matches(v, expected)) && fields.next().is_none()
    };
    // Hyper removes one layer of chunk framing and preserves the field.
    absent_or_single("Content-Encoding", b"identity")
        && absent_or_single("Transfer-Encoding", b"chunked")
}

pub(super) fn normalize(headers: Headers, outbound: bool) -> Check<Headers> {
    let error = if outbound {
        "request_headers"
    } else {
        "response_headers"
    };
    let mut sorted = BTreeMap::new();
    let mut bytes = 0;
    for (name, vs) in headers {
        if !token(&name) || vs.is_empty() {
            return Err(error);
        }
        let mut upper = true;
        let name: String = name
            .bytes()
            .map(|b| {
                let c = if upper {
                    b.to_ascii_uppercase()
                } else {
                    b.to_ascii_lowercase()
                };
                upper = b == b'-';
                char::from(c)
            })
            .collect();
        if outbound
            && matches!(
                name.as_str(),
                "Host"
                    | "Content-Length"
                    | "Transfer-Encoding"
                    | "Connection"
                    | "Proxy-Authorization"
                    | "Proxy-Connection"
                    | "Upgrade"
                    | "Trailer"
                    | "Te"
            )
        {
            return Err(error);
        }
        for value in &vs {
            bytes += name.len() + value.len();
            if bytes > 16384
                || value.bytes().any(invalid_header_byte)
                || (outbound
                    && name == "Accept-Encoding"
                    && !coding_matches(value.as_bytes(), b"identity"))
            {
                return Err(error);
            }
        }
        if sorted.insert(name, vs).is_some() {
            return Err(error);
        }
    }
    Ok(sorted.into_iter().collect())
}

pub(super) fn base<'a>(
    m: &'a Manifest,
    endpoint: &str,
    config: &'a Config,
    options: &Options,
) -> Check<&'a str> {
    let (url, hosts) = match m.endpoints.get(endpoint).ok_or("endpoint_unknown")? {
        Endpoint::Fixed { fixed } => (fixed, None),
        Endpoint::Config { config: key, hosts } => {
            (config.get(key).ok_or("config_unavailable")?, Some(hosts))
        }
    };
    let host = plugin_package::base_url_host(url, true).ok_or("request_url")?;
    let authority = url.split_once("://").unwrap().1.split('/').next().unwrap();
    let development = hosts.is_some() && options.development_hosts.contains(authority);
    if hosts.is_some_and(|h| !h.iter().any(|x| x == host)) && !development {
        return Err("domain_forbidden");
    }
    if !url.starts_with("https://") && !development {
        return Err("https_required");
    }
    Ok(url.strip_suffix('/').unwrap_or(url))
}

struct Edit<'a> {
    at: Range<usize>,
    key: &'a PlacementCredential,
}
type Edits<'a> = Vec<Edit<'a>>;

fn opaque_body<'a>(body: &[u8]) -> Check<Edits<'a>> {
    if marker(body) { Err(BAD) } else { Ok(vec![]) }
}

pub(super) struct Template<'a> {
    pub request: HttpRequest,
    query: Edits<'a>,
    headers: Vec<(usize, Edit<'a>)>,
    body: Edits<'a>,
    json: bool,
}

fn fields<'a>(m: &'a Manifest, input: &[u8], mut offset: usize, query: bool) -> Check<Edits<'a>> {
    let mut edits = vec![];
    let mut seen = BTreeSet::new();
    for pair in input.split(|&b| b == b'&') {
        let start = offset;
        offset += pair.len() + 1;
        let eq = pair.iter().position(|&b| b == b'=').unwrap_or(pair.len());
        let key = decoded(&pair[..eq]);
        let raw = pair.get(eq + 1..).unwrap_or_default();
        let val = decoded(raw);
        if marker(&key) {
            return Err(BAD);
        }
        let mut declared = false;
        let mut matched = false;
        for p in &m.secret_placements {
            let (name, credential) = match p {
                Placement::Query { name, credential } if query => (name, credential),
                Placement::Form { name, credential } if !query => (name, credential),
                _ => continue,
            };
            if name.as_bytes() != &*key {
                continue;
            }
            declared = true;
            if val.as_ref() == placeholder(credential).as_bytes() {
                edits.push(Edit {
                    at: start + eq + 1..start + pair.len(),
                    key: credential,
                });
                matched = true;
                break;
            }
        }
        if declared {
            if !seen.insert(key) {
                return Err(BAD);
            }
            let has_braces = if query {
                val.iter().any(|b| matches!(b, b'{' | b'}'))
            } else {
                braces(&val)
            };
            if !matched && has_braces {
                return Err(BAD);
            }
        }
        if !matched && marker(&val) {
            return Err(BAD);
        }
    }
    Ok(edits)
}

impl<'a> Template<'a> {
    pub(super) fn validate(
        m: &'a Manifest,
        r: Request,
        config: &Config,
        options: &Options,
    ) -> Check<Self> {
        if [&r.transport, &r.endpoint, &r.method]
            .iter()
            .any(|s| marker(s.as_bytes()))
        {
            return Err(BAD);
        }
        if r.transport != "http" {
            return Err("output_structure");
        }
        let base = base(m, &r.endpoint, config, options)?;
        if !token(&r.method)
            || r.method.bytes().any(|b| b.is_ascii_lowercase())
            || matches!(r.method.as_str(), "CONNECT" | "TRACE")
        {
            return Err("request_method");
        }
        let (path, query) = r.target.split_once('?').unwrap_or((&r.target, ""));
        if marker(path.as_bytes())
            || r.target
                .split_once('#')
                .is_some_and(|(_, f)| marker(f.as_bytes()))
        {
            return Err(BAD);
        }
        if !path.starts_with('/')
            || !path.split('/').all(plugin_package::path_segment)
            || !query
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'#' | b'<' | b'>' | b'\\'))
            || base.len() + r.target.len() > URL_LIMIT
        {
            return Err("request_url");
        }
        let query = fields(m, query.as_bytes(), base.len() + path.len() + 1, true)?;
        if r.body.len() > BODY_LIMIT {
            return Err("request_limit");
        }
        let headers = normalize(r.headers, true)?;
        let mut header_edits = vec![];
        let mut media = None;
        for (i, (name, vs)) in headers.iter().enumerate() {
            if name == "Content-Type"
                && let [v] = vs.as_slice()
            {
                media = plugin_package::media(v);
            }
            for v in vs {
                let mut used = false;
                let mut declared = false;
                for p in &m.secret_placements {
                    let Placement::Header {
                        name: field,
                        credential,
                    } = p
                    else {
                        continue;
                    };
                    if !field.eq_ignore_ascii_case(name) {
                        continue;
                    }
                    declared = true;
                    let token = placeholder(credential);
                    if let Some((pre, post)) = v.split_once(&token) {
                        if vs.len() != 1
                            || [pre, post]
                                .iter()
                                .any(|s| braces(&decoded(s.as_bytes())) || marker(s.as_bytes()))
                        {
                            return Err(BAD);
                        }
                        header_edits.push((
                            i,
                            Edit {
                                at: pre.len()..pre.len() + token.len(),
                                key: credential,
                            },
                        ));
                        used = true;
                        break;
                    }
                }
                if !used && (marker(v.as_bytes()) || declared && braces(&decoded(v.as_bytes()))) {
                    return Err(BAD);
                }
            }
        }
        let form = media.as_deref() == Some("application/x-www-form-urlencoded");
        let json = !form
            && m.secret_placements
                .iter()
                .any(|p| matches!(p, Placement::Json { .. }));
        let body = if form {
            fields(m, &r.body, 0, false)?
        } else if json {
            json::edits(m, &r.body)?
        } else {
            opaque_body(&r.body)?
        };
        let url = format!("{base}{}", r.target);
        Ok(Self {
            request: HttpRequest {
                method: r.method,
                url,
                headers,
                body: r.body,
            },
            query,
            headers: header_edits,
            body,
            json,
        })
    }

    pub(super) fn expand(&self, secrets: &Secrets) -> Check<Zeroizing<HttpRequest>> {
        let secret = |key: &PlacementCredential| secrets.placement(key).ok_or(BAD);
        let mut wire = Zeroizing::new(self.request.clone());
        let mut header_bytes: usize = wire
            .headers
            .iter()
            .flat_map(|(k, vs)| vs.iter().map(move |v| k.len() + v.len()))
            .sum();
        for (i, e) in &self.headers {
            let text = std::str::from_utf8(secret(e.key)?).map_err(|_| BAD)?;
            if text.bytes().any(invalid_header_byte) {
                return Err(BAD);
            }
            header_bytes = header_bytes - e.at.len() + text.len();
            wire.headers[*i].1[0].replace_range(e.at.clone(), text);
        }
        if header_bytes > 16384 {
            return Err("request_headers");
        }
        let replace = |input: &[u8], edits: &[Edit], query: bool| -> Check<Vec<u8>> {
            let limit = if query { URL_LIMIT } else { BODY_LIMIT };
            let json = self.json && !query;
            // Bound by length alone: an exact size would reveal credential contents.
            let mut size = input.len() - edits.iter().map(|e| e.at.len()).sum::<usize>();
            for e in edits {
                let len = secret(e.key)?.len();
                size += if json { 6 * len + 2 } else { 3 * len };
            }
            if size > limit {
                return Err("request_limit");
            }
            let mut out = Zeroizing::new(Vec::with_capacity(size));
            let mut start = 0;
            for e in edits {
                let s = secret(e.key)?;
                let value = Zeroizing::new(if json {
                    serde_json::to_vec(std::str::from_utf8(s).map_err(|_| BAD)?).unwrap()
                } else {
                    encoded(s, !query, false)
                });
                out.extend_from_slice(&input[start..e.at.start]);
                out.extend_from_slice(&value);
                start = e.at.end;
            }
            out.extend_from_slice(&input[start..]);
            Ok(std::mem::take(&mut *out))
        };
        if !self.query.is_empty() {
            wire.url = String::from_utf8(replace(wire.url.as_bytes(), &self.query, true)?)
                .expect("ASCII query encoding");
        }
        if !self.body.is_empty() {
            wire.body = replace(&wire.body, &self.body, false)?;
        }
        Ok(wire)
    }
}

#[cfg(test)]
mod sdk_vectors {
    use crate::{form, time, valid_money};
    fn encode_bytes(format: &str, raw: &[u8]) -> Vec<u8> {
        super::super::crypto::encode(raw.to_vec().into(), format)
            .unwrap()
            .to_vec()
    }
    fn decode_bytes(format: &str, raw: &[u8]) -> Option<Vec<u8>> {
        super::super::crypto::unencoded_result(raw, format).map(|bytes| bytes.to_vec())
    }
    fn strict_canonical(bytes: &[u8]) -> Option<Vec<u8>> {
        Some(plugin_package::json::canonical(
            &plugin_package::json::object(bytes).ok()?,
        ))
    }
    fn placeholder(name: &str) -> Option<String> {
        use crate::abi::v4::tests::manifest;
        let mut m = manifest("payment", &["query_payment"], "standard");
        m.credentials.insert(name.into(), "shared".into());
        plugin_package::Manifest::parse(&plugin_package::json::canonical(&serde_json::json!(m)))
            .ok()?;
        Some(super::placeholder(&name.into()))
    }
    include!("../../../../../testdata/v4-sdk-vectors.rs");
}
