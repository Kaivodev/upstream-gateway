//! Parse untrusted routing fields separately from authenticated notification data.
use super::{Account, wire::*};
use kaivo_upstream_sdk::{
    encoding::hex_decode,
    graph::{self, Decode, Encoding, Graph, Hash},
    request::SecretName,
    types::{Failure, Headers, Order, Payment, UtcTime},
};

const BUSINESS: &[&str] = &[
    "amount",
    "currency",
    "merchant_no",
    "notify_id",
    "notify_time",
    "notify_type",
    "order_no",
    "out_order_no",
    "status",
    "paid_time",
];
fn reserved(k: &str) -> bool {
    k == "sign" || BUSINESS.contains(&k)
}

pub(crate) fn valid_url(s: &str) -> bool {
    let Some(rest) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    let port_valid = |port: &str| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    let host_valid = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split_once(']').is_some_and(|(host, tail)| {
            host.parse::<std::net::Ipv6Addr>().is_ok()
                && (tail.is_empty() || tail.strip_prefix(':').is_some_and(port_valid))
        })
    } else {
        let (host, port) = authority
            .split_once(':')
            .map_or((authority, None), |(host, port)| (host, Some(port)));
        !host.is_empty() && !host.contains(['[', ']', '%']) && port.is_none_or(port_valid)
    };
    if s.len() > 2048
        || !host_valid
        || kaivo_upstream_sdk::form::unescape(s.as_bytes()).is_none()
        || authority.contains('@')
        || s.contains(['#', '\\'])
        || s.bytes().any(|b| b <= 32 || b == 127)
    {
        return false;
    }
    s.split_once('?').is_none_or(|(_, query)| {
        kaivo_upstream_sdk::form::ordered(query.as_bytes()).is_some_and(|pairs| {
            pairs
                .iter()
                .all(|(k, _)| std::str::from_utf8(k).is_ok_and(|s| !reserved(s)))
        })
    })
}

pub struct Inbound<'a> {
    pub method: &'a str,
    pub headers: &'a Headers,
    pub query: &'a [u8],
    pub body: &'a [u8],
}
pub struct Notification {
    fields: Fields,
    signature: Vec<u8>,
}
pub struct Authenticated {
    pub id: String,
    pub at: UtcTime,
    pub payment: Payment,
    pub ack: &'static str,
}

fn signature(headers: &Headers) -> Option<Vec<u8>> {
    let mut matching = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-legacy-sign"));
    let (_, values) = matching.next()?;
    let [value] = values.as_slice() else {
        return None;
    };
    if matching.next().is_some()
        || value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return None;
    }
    hex_decode(value.as_bytes())
}
fn malformed() -> String {
    "invalid_notification".into()
}
impl Notification {
    pub fn parse(raw: Inbound<'_>) -> std::result::Result<Self, String> {
        if raw.method != "PUT" {
            return Err(malformed());
        }
        let signature = signature(raw.headers).ok_or_else(malformed)?;
        let pairs = kaivo_upstream_sdk::form::ordered(raw.query).ok_or_else(malformed)?;
        let mut query = Fields::new();
        for (key, value) in pairs {
            let key = String::from_utf8(key).map_err(|_| malformed())?;
            if reserved(&key)
                && query
                    .insert(key, String::from_utf8(value).map_err(|_| malformed())?)
                    .is_some()
            {
                return Err(malformed());
            }
        }
        let fields = if raw.body.is_empty() {
            if raw
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                return Err(malformed());
            }
            query
        } else {
            if !media(raw.headers)
                .is_some_and(|s| s.eq_ignore_ascii_case("text/plain; charset=utf-8"))
                || !query.is_empty()
            {
                return Err(malformed());
            }
            let s = std::str::from_utf8(raw.body)
                .ok()
                .and_then(|s| s.strip_suffix('\n'))
                .ok_or_else(malformed)?;
            let mut f = Fields::new();
            let mut prev = "";
            for line in s.split('\n') {
                let (k, v) = line.split_once('=').ok_or_else(malformed)?;
                if prev >= k || !reserved(k) || v.is_empty() || v.contains(['=', '\r']) {
                    return Err(malformed());
                }
                prev = k;
                f.insert(k.into(), v.into());
            }
            f
        };
        let get = |k: &str| fields.get(k).map(String::as_str).ok_or_else(malformed);
        let status = match get("notify_type")? {
            "order.paid" => "paid",
            "order.closed" => "closed",
            _ => return Err(malformed()),
        };
        let amount = get("amount")?;
        let minor = kaivo_upstream_sdk::money::parse_decimal(amount, 2)
            .filter(|n| n.parse::<i64>().is_ok_and(|v| v > 0))
            .and_then(|n| kaivo_upstream_sdk::money::format_decimal(&n, 2));
        if !fields.keys().all(|k| BUSINESS.contains(&k.as_str()))
            || !merchant(get("merchant_no")?)
            || !opaque(get("notify_id")?, "ntf_")
            || utc(get("notify_time")?).is_err()
            || !reference(get("out_order_no")?)
            || !opaque(get("order_no")?, "ord_")
            || get("currency")? != "CNY"
            || get("status")? != status
            || minor.as_deref() != Some(amount)
            || (status == "paid" && utc(get("paid_time")?).is_err())
        {
            return Err(malformed());
        }
        // Routing only identifies the candidate. Verify authenticates all supplied
        // fields before ruling on a closed snapshot that carries a payment time.
        Ok(Self { fields, signature })
    }

    pub fn order_id(&self) -> &str {
        &self.fields["out_order_no"]
    }
    pub fn authenticate(
        &self,
        account: &Account,
        order: Option<&Order>,
        verify: impl FnOnce(&[u8], &[u8]) -> bool,
    ) -> std::result::Result<Authenticated, String> {
        let mut message = String::new();
        for (k, v) in &self.fields {
            message.push_str(k);
            message.push('=');
            message.push_str(v);
            message.push('\n');
        }
        if !verify(message.as_bytes(), &self.signature) {
            return Err("signature_error".into());
        }
        if self.fields["merchant_no"] != account.merchant {
            return Err("identity_mismatch".into());
        }

        let order = order.ok_or("order_required")?;
        let payment =
            snapshot(&self.fields, &account.merchant, order).map_err(|error| match error {
                Failure::Unknown(code) | Failure::Rejected(code) | Failure::Failed(code) => code,
            })?;
        Ok(Authenticated {
            id: self.fields["notify_id"].clone(),
            at: utc(&self.fields["notify_time"]).map_err(|_| malformed())?,
            ack: if self.fields["notify_type"] == "order.closed" {
                "gone"
            } else {
                "ok"
            },
            payment,
        })
    }
}

pub fn host_hmac(message: &[u8], signature: &[u8]) -> bool {
    let mut g = Graph::default();
    let key = g
        .decode(SecretName::new("notify_key").unwrap(), Decode::Hex)
        .unwrap();
    g.hmac(Hash::Sha256, key, vec![graph::data(message)], Encoding::Raw)
        .unwrap();
    g.compute()
        .is_ok_and(|expected| graph::equal(&expected, signature))
}
