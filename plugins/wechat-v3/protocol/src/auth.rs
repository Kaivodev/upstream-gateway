use kaivo_upstream_sdk::{
    graph::{self, Encoding, Graph, Rsa, data, secret},
    request::SecretName,
    types::{Failure, Headers, Request},
};

use crate::Config;
use kaivo_upstream_sdk::encoding::{base64_decode, hex_encode};

const SCHEME: &str = "WECHATPAY2-SHA256-RSA2048";
const PLATFORM_KEYS: &str = "wechatpay_public_keys";

pub trait Crypto {
    fn sign_base64(&self, key: &str, message: &[u8]) -> Result<String, Failure>;
    fn verify(&self, key: &str, serial: &str, message: &[u8], signature: &[u8]) -> bool;
    fn open(&self, key: &str, nonce: &[u8], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>>;
}

pub struct HostCrypto;

impl Crypto for HostCrypto {
    fn sign_base64(&self, key: &str, message: &[u8]) -> Result<String, Failure> {
        let failed = || Failure::Failed("sign_error".into());
        let mut graph = Graph::default();
        graph
            .sign(
                Rsa::Sha256,
                SecretName::new(key).ok_or_else(failed)?,
                vec![data(message)],
                Encoding::Base64,
            )
            .map_err(|_| failed())?;
        String::from_utf8(graph.compute().map_err(|_| failed())?).map_err(|_| failed())
    }

    fn verify(&self, key: &str, serial: &str, message: &[u8], signature: &[u8]) -> bool {
        SecretName::new(key).is_some_and(|name| {
            graph::verify(Rsa::Sha256, name, Some(serial), &[data(message)], signature)
        })
    }

    fn open(&self, key: &str, nonce: &[u8], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        Graph::default()
            .open(&secret(SecretName::new(key)?), nonce, aad, sealed)
            .ok()
    }
}

pub fn request_nonce(random: &[u8]) -> Result<String, Failure> {
    if random.len() != 16 {
        return Err(Failure::Failed("nonce_invalid".into()));
    }
    Ok(hex_encode(random, true))
}

pub(crate) fn authorize(
    crypto: &impl Crypto,
    config: &Config,
    ts: i64,
    nonce: &str,
    mut req: Request,
) -> Result<Request, Failure> {
    if nonce.len() != 32
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'A'..=b'F'))
    {
        return Err(Failure::Failed("nonce_invalid".into()));
    }
    let mut message = format!("{}\n{}\n{ts}\n{nonce}\n", req.method, req.target).into_bytes();
    message.extend_from_slice(&req.body);
    message.push(b'\n');
    let signature = crypto.sign_base64(config.signing_key, &message)?;
    let auth = format!(
        "{SCHEME} mchid=\"{}\",nonce_str=\"{nonce}\",signature=\"{signature}\",timestamp=\"{ts}\",serial_no=\"{}\"",
        config.mchid, config.serial
    );
    req.headers = vec![
        ("Authorization".into(), vec![auth]),
        ("Accept".into(), vec!["application/json".into()]),
        ("User-Agent".into(), vec!["kaivo-upstream-gateway".into()]),
    ];
    if !req.body.is_empty() {
        req.headers
            .push(("Content-Type".into(), vec!["application/json".into()]));
    }
    Ok(req)
}

fn header<'a>(headers: &'a Headers, name: &str) -> Result<Option<&'a str>, &'static str> {
    let mut matches = headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name));
    match (matches.next(), matches.next()) {
        (None, None) => Ok(None),
        (Some((_, values)), None) => match values.as_slice() {
            [v] if !v.is_empty() => Ok(Some(v)),
            _ => Err("signature_error"),
        },
        _ => Err("signature_error"),
    }
}

pub(crate) fn authenticate(
    crypto: &impl Crypto,
    headers: &Headers,
    body: &[u8],
    now: Option<kaivo_upstream_sdk::time::Timestamp>,
) -> Result<(), &'static str> {
    let err = "signature_error";
    let required = |name| header(headers, name)?.ok_or(err);
    let stamp = required("Wechatpay-Timestamp")?;
    let nonce = required("Wechatpay-Nonce")?;
    let serial = required("Wechatpay-Serial")?;
    let sig = base64_decode(required("Wechatpay-Signature")?.as_bytes())
        .filter(|s| !s.is_empty())
        .ok_or(err)?;
    if header(headers, "Wechatpay-Signature-Type")?.is_some_and(|s| s != SCHEME)
        || !stamp.bytes().all(|b| b.is_ascii_digit())
        || !nonce.bytes().all(|b| b.is_ascii_graphic())
        || serial.len() > 128
        || !serial.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(err);
    }
    let seconds = stamp.parse::<i64>().map_err(|_| err)?;
    let mut message = format!("{stamp}\n{nonce}\n").into_bytes();
    message.extend_from_slice(body);
    message.push(b'\n');
    if !crypto.verify(PLATFORM_KEYS, serial, &message, &sig) {
        return Err(err);
    }
    if now.is_some_and(|(s, ns)| {
        s.abs_diff(seconds) > 300 || (s > seconds && s.abs_diff(seconds) == 300 && ns != 0)
    }) {
        return Err("stale_response");
    }
    Ok(())
}
