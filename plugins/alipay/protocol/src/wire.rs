use crate::{Gateway, failed, malformed, mismatch, unknown};
use kaivo_upstream_sdk::{
    encoding, form,
    graph::{self, Encoding, Graph, Rsa},
    json::{self, Value},
    money,
    request::{self, SecretName},
    time,
    types::*,
};
use std::collections::BTreeMap;

pub trait Crypto {
    fn sign_base64(&self, key: &str, message: &[u8]) -> Result<String, Failure>;
    fn verify(&self, key: &str, id: Option<&str>, message: &[u8], signature: &[u8]) -> bool;
}
pub struct HostCrypto;
impl Crypto for HostCrypto {
    fn sign_base64(&self, key: &str, message: &[u8]) -> Result<String, Failure> {
        let error = || failed("signing_error");
        let mut graph = Graph::default();
        graph
            .sign(
                Rsa::Sha256,
                SecretName::new(key).ok_or_else(error)?,
                vec![graph::data(message)],
                // The host must see the transmitted spelling (standard 4.13 item 3), so the
                // graph, not guest code, produces the Base64 text.
                Encoding::Base64,
            )
            .map_err(|_| error())?;
        let signature =
            String::from_utf8(graph.compute().map_err(|_| error())?).map_err(|_| error())?;
        if signature.is_empty() {
            return Err(error());
        }
        Ok(signature)
    }
    fn verify(&self, key: &str, id: Option<&str>, message: &[u8], signature: &[u8]) -> bool {
        SecretName::new(key).is_some_and(|name| {
            graph::verify(Rsa::Sha256, name, id, &[graph::data(message)], signature)
        })
    }
}

pub(crate) const PRECREATE: &str = "alipay.trade.precreate";
pub(crate) const PAGE: &str = "alipay.trade.page.pay";
pub(crate) const QUERY: &str = "alipay.trade.query";
pub(crate) const CLOSE: &str = "alipay.trade.close";
pub(crate) const REFUND: &str = "alipay.trade.refund";
pub(crate) const QUERY_REFUND: &str = "alipay.trade.fastpay.refund.query";
pub(crate) const TARGET: &str = "/gateway.do";

pub(crate) type Params = BTreeMap<String, String>;

pub(crate) fn canonical(params: &Params, notification: bool) -> String {
    params
        .iter()
        .filter(|(k, v)| {
            !v.is_empty() && k.as_str() != "sign" && !(notification && k.as_str() == "sign_type")
        })
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

pub(crate) fn biz(fields: &[(&str, &str)]) -> String {
    let mut out = String::from("{");
    for (i, (name, value)) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json::quote(name));
        out.push(':');
        out.push_str(&json::quote(value));
    }
    out.push('}');
    out
}

pub(crate) fn china_time(s: &str) -> Option<UtcTime> {
    if s.len() != 19 || !s.is_ascii() || s.as_bytes()[10] != b' ' {
        return None;
    }
    time::parse(&format!("{}T{}+08:00", &s[..10], &s[11..])).map(crate::utc)
}

pub(crate) fn local_timestamp(now: time::Timestamp) -> Option<String> {
    if !time::valid(now) {
        return None;
    }
    let text = time::format((now.0.checked_add(8 * 3600)?, 0))?;
    Some(text[..19].replace('T', " "))
}

pub(crate) trait Fields {
    fn field(&self, name: &str) -> Result<Option<&str>, Failure>;

    fn required(&self, name: &str) -> Result<&str, Failure> {
        self.field(name)?
            .filter(|s| !s.is_empty())
            .ok_or_else(malformed)
    }
    fn amount(&self, name: &str) -> Result<Option<String>, Failure> {
        self.field(name)?
            .map(|s| money::parse_decimal(s, 2).ok_or_else(malformed))
            .transpose()
    }
    fn required_amount(&self, name: &str) -> Result<String, Failure> {
        self.amount(name)?.ok_or_else(malformed)
    }
    fn trade_no(&self, order: &Order) -> Result<&str, Failure> {
        let id = self.required("trade_no")?;
        if order
            .upstream_id
            .as_deref()
            .is_some_and(|known| known != id)
        {
            return Err(mismatch());
        }
        if !visible(id) {
            return Err(malformed());
        }
        Ok(id)
    }
    fn date(&self, name: &str) -> Result<Option<UtcTime>, Failure> {
        self.field(name)?
            .map(|s| china_time(s).ok_or_else(malformed))
            .transpose()
    }
}
impl Fields for Value<'_> {
    fn field(&self, name: &str) -> Result<Option<&str>, Failure> {
        self.pointer(&format!("/{name}"))
            .map(|v| v.string().ok_or_else(malformed))
            .transpose()
    }
}
impl Fields for Params {
    fn field(&self, name: &str) -> Result<Option<&str>, Failure> {
        Ok(self.get(name).map(String::as_str))
    }
}

impl Gateway<'_> {
    pub(crate) fn signed_form(
        &self,
        method: &str,
        content: String,
        notify: Option<&str>,
        return_url: Option<&str>,
    ) -> Result<String, Failure> {
        let (app_id, key) = self.config.signer();
        let mut fields: Params = [
            ("app_id", app_id.to_owned()),
            ("method", method.to_owned()),
            ("charset", "utf-8".into()),
            ("sign_type", "RSA2".into()),
            (
                "timestamp",
                local_timestamp(self.now).ok_or_else(|| failed("input_time"))?,
            ),
            ("version", "1.0".into()),
            ("biz_content", content),
        ]
        .into_iter()
        .map(|(k, v)| (k.into(), v))
        .collect();
        if let Some((app, root)) = &self.config.serials {
            fields.insert("app_cert_sn".into(), app.clone());
            fields.insert("alipay_root_cert_sn".into(), root.clone());
        }
        for (name, value) in [("notify_url", notify), ("return_url", return_url)] {
            if let Some(v) = value {
                fields.insert(name.into(), v.into());
            }
        }
        let sig = self
            .crypto
            .sign_base64(key, canonical(&fields, false).as_bytes())?;
        fields.insert("sign".into(), sig);
        let mut values = form::Values::new();
        for (k, v) in fields {
            form::set(&mut values, k.as_bytes(), v.as_bytes());
        }
        Ok(form::encode(&values))
    }

    pub(crate) fn authenticated(&self, serial: Option<&str>, message: &[u8], sig: &str) -> bool {
        !sig.is_empty()
            && encoding::base64_decode(sig.as_bytes()).is_some_and(|bytes| {
                self.crypto
                    .verify("alipay_public_keys", serial, message, &bytes)
            })
    }

    // Only the expected method node can carry a successful result.
    pub(crate) fn response<T>(
        &self,
        method: &str,
        r: &Response,
        order: &Order,
        refund: Option<&str>,
        handle: impl FnOnce(&Value) -> crate::Step<T>,
    ) -> crate::Step<T> {
        if r.transport != "http" || r.status != 200 {
            return Err(unknown("unexpected_response"));
        }
        let root = kaivo_upstream_sdk::json::object(&r.body).ok_or_else(malformed)?;
        let signature_error = || unknown("signature_error");
        let sig = root.required("sign").map_err(|_| signature_error())?;
        let name = format!("/{}_response", method.replace('.', "_"));
        let (node, error_node) = match (root.pointer(&name), root.pointer("/error_response")) {
            (Some(n), None) => (n, false),
            (None, Some(n)) => (n, true),
            _ => return Err(malformed()),
        };
        let members = node.members().ok_or_else(malformed)?;
        let serial = if self.config.serials.is_some() {
            Some(
                root.required("alipay_cert_sn")
                    .map_err(|_| signature_error())?,
            )
        } else {
            None
        };
        if !self.authenticated(serial, node.raw(), sig) {
            return Err(signature_error());
        }
        // Signed errors may omit every identifier. A conflicting one still invalidates
        // the response before refusal classification. Success handlers also require
        // the identifiers defined by their method.
        for (name, value) in members {
            let expected = match name {
                "app_id" => Some(self.config.trade_id.as_str()),
                "seller_id" => Some(self.config.seller_id.as_str()),
                "out_trade_no" => Some(order.wire_id.as_str()),
                "trade_no" => order.upstream_id.as_deref(),
                "out_request_no" => refund,
                _ => None,
            };
            if expected.is_some() && value.string() != expected {
                return Err(mismatch());
            }
        }
        if error_node && node.required("code")? == "10000" {
            return Err(malformed());
        }
        handle(node)
    }
}

pub(crate) fn post(body: String) -> Request {
    let mut r = request::http("api", "POST", TARGET);
    r.headers.push((
        "Content-Type".into(),
        vec!["application/x-www-form-urlencoded;charset=utf-8".into()],
    ));
    r.body = body.into_bytes();
    r
}

// Only diagnostics shaped like protocol codes may leave the gateway.
fn subcode<'a>(node: &'a Value<'_>) -> Option<&'a str> {
    let raw = node.pointer("/sub_code")?.string()?;
    let suffix = raw
        .strip_prefix("ACQ.")
        .or_else(|| raw.strip_prefix("isv."))?;
    (raw.len() <= 64
        && suffix
            .split(['.', '_', '-'])
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric())))
    .then_some(raw)
}

pub(crate) fn success(node: &Value, method: &str) -> Result<(), Failure> {
    let code = node.required("code")?;
    if code == "10000" {
        return Ok(());
    }
    let sub = subcode(node).ok_or_else(|| unknown("upstream_unknown"))?;
    let refused = match code {
        "40001" => sub.starts_with("isv.missing-"),
        "40002" => matches!(
            sub,
            "isv.invalid-signature"
                | "isv.invalid-app-id"
                | "isv.invalid-timestamp"
                | "isv.invalid-parameter"
        ),
        "40004" => matches!(
            (method, sub),
            (PRECREATE, "ACQ.ACCESS_FORBIDDEN" | "ACQ.INVALID_PARAMETER")
                | (QUERY, "ACQ.INVALID_PARAMETER")
                | (
                    CLOSE | REFUND,
                    "ACQ.TRADE_NOT_EXIST" | "ACQ.TRADE_STATUS_ERROR"
                )
                | (
                    REFUND,
                    "ACQ.REFUND_AMT_NOT_EQUAL_TOTAL"
                        | "ACQ.SELLER_BALANCE_NOT_ENOUGH"
                        | "ACQ.INVALID_PARAMETER"
                )
                | (QUERY_REFUND, "ACQ.TRADE_NOT_EXIST")
        ),
        _ => false,
    };
    let diagnostic = sub.to_ascii_lowercase().replace(['.', '-'], "_");
    Err(if refused {
        Failure::Rejected(diagnostic)
    } else {
        Failure::Unknown(diagnostic)
    })
}

// SDK money amounts are canonical decimal integers of up to 78 digits.
pub(crate) fn amount_exceeds(amount: &str, limit: &str) -> bool {
    (amount.len(), amount) > (limit.len(), limit)
}

pub(crate) fn visible(id: &str) -> bool {
    (1..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic())
}
