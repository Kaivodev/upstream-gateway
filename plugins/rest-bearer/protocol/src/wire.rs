use crate::{Error, Result, unknown};
use kaivo_upstream_sdk::{
    json::{self, Value},
    money, time,
    types::{Money, Response, UtcTime},
};

pub(crate) fn field<'a, 'b>(v: &'a Value<'b>, pointer: &str) -> Result<&'a Value<'b>> {
    v.pointer(pointer).ok_or_else(|| unknown("malformed"))
}
pub(crate) fn text<'a>(v: &'a Value, pointer: &str) -> Result<&'a str> {
    field(v, pointer)?
        .string()
        .ok_or_else(|| unknown("malformed"))
}
pub(crate) fn keys(v: &Value, allowed: &[&str]) -> Result<()> {
    if v.members()
        .is_some_and(|mut members| members.all(|(k, _)| allowed.contains(&k)))
    {
        Ok(())
    } else {
        Err(unknown("malformed"))
    }
}
pub(crate) fn date(s: &str) -> Result<UtcTime> {
    let t = time::parse(s)
        .filter(|_| s.len() == 24 && s.ends_with('Z') && s.as_bytes()[19] == b'.')
        .ok_or_else(|| unknown("invalid_time"))?;
    Ok(UtcTime {
        seconds: t.0,
        nanos: t.1,
    })
}
pub(crate) fn optional_date(v: &Value, pointer: &str) -> Result<Option<UtcTime>> {
    let t = field(v, pointer)?;
    if t.is_null() {
        Ok(None)
    } else {
        date(t.string().ok_or_else(|| unknown("invalid_time"))?).map(Some)
    }
}
pub(crate) fn minor(s: &str, negative: bool) -> Result<String> {
    let s = if negative {
        s.strip_prefix('-')
            .ok_or_else(|| unknown("invalid_amount"))?
    } else {
        s
    };
    if !s.split_once('.').is_some_and(|(_, f)| f.len() == 2) {
        return Err(unknown("invalid_amount"));
    }
    money::parse_decimal(s, 2)
        .filter(|n| !negative || n != "0")
        .ok_or_else(|| unknown("invalid_amount"))
}
pub(crate) fn amount(v: &Value, p: &str) -> Result<String> {
    minor(text(v, p)?, false)
}
pub(crate) fn cny(amount: String) -> Money {
    Money {
        amount,
        currency: "CNY".into(),
    }
}
// Canonical minor units can exceed machine integers. Add from the units column.
pub(crate) fn add(left: &str, right: &str) -> Result<String> {
    let mut a = left.bytes().rev();
    let mut b = right.bytes().rev();
    let mut carry = 0;
    let mut result = Vec::new();
    loop {
        match (a.next(), b.next()) {
            (None, None) => break,
            (x, y) => {
                let n = x.unwrap_or(b'0') - b'0' + (y.unwrap_or(b'0') - b'0') + carry;
                result.push(b'0' + n % 10);
                carry = n / 10;
            }
        }
    }
    if carry != 0 {
        result.push(b'0' + carry)
    }
    if result.len() > 78 {
        return Err(unknown("invalid_amount"));
    }
    result.reverse();
    Ok(String::from_utf8(result).expect("decimal digits"))
}
pub(crate) fn greater(a: &str, b: &str) -> bool {
    (a.len(), a) > (b.len(), b)
}
pub(crate) fn valid_id(id: &str) -> bool {
    id.len() == 29
        && id.strip_prefix("pm_").is_some_and(|s| {
            s.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
}
pub(crate) fn reference(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._".contains(&c))
}
pub(crate) fn common<'a>(v: &'a Value, account: &str, kind: &str) -> Result<&'a str> {
    if text(v, "/account")? != account || text(v, "/type")? != kind {
        return Err(unknown("identity_mismatch"));
    }
    let id = text(v, "/id")?;
    if !valid_id(id) || !reference(text(v, "/merchant_reference")?) {
        return Err(unknown("identity_mismatch"));
    }
    if text(v, "/currency")? != "CNY" {
        return Err(unknown("invalid_currency"));
    }
    date(text(v, "/created_at")?)?;
    if !field(v, "/sequence")?.as_u64().is_some_and(|n| n > 0) {
        return Err(unknown("malformed"));
    }
    Ok(id)
}
pub(crate) fn doc<'a>(
    r: &'a Response,
    accepted: &[u16],
    payment_absence: bool,
) -> Result<Value<'a>> {
    if r.status >= 500 {
        return Err(unknown("temporarily_unavailable"));
    }
    let mut media = r
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("content-type"));
    let json_type = media.next().is_some_and(|(_, values)| {
        matches!(values.as_slice(), [v] if
        v.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("application/json"))
    });
    if !json_type || media.next().is_some() {
        return Err(unknown("invalid_content_type"));
    }
    if !accepted.contains(&r.status) {
        let v = json::object(&r.body).ok_or_else(|| unknown("malformed"))?;
        keys(&v, &["error"])?;
        keys(field(&v, "/error")?, &["code", "message"])?;
        let code = text(&v, "/error/code")?;
        text(&v, "/error/message")?;
        return Err(match (r.status, code) {
            (409, "reference_conflict") => unknown("reference_conflict"),
            (404, "not_found") => absent(payment_absence),
            (400, "malformed")
            | (401, "unauthenticated")
            | (422, "invalid_state" | "amount_exceeded" | "rejected") => {
                Error::Rejected(code.into())
            }
            _ => unknown("unexpected_response"),
        });
    }
    json::object(&r.body).ok_or_else(|| unknown("malformed"))
}
pub(crate) fn absent(payment: bool) -> Error {
    Error::Rejected(
        if payment {
            "not_found"
        } else {
            "resource_not_found"
        }
        .into(),
    )
}
pub(crate) fn one<'a, 'b>(v: &'a Value<'b>, payment: bool) -> Result<&'a Value<'b>> {
    keys(v, &["data"])?;
    match field(v, "/data")?.array() {
        Some([v]) => Ok(v),
        Some([]) => Err(absent(payment)),
        _ => Err(unknown("malformed")),
    }
}
