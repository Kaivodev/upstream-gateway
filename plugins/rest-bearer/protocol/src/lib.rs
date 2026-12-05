//! REST Bearer v1 translates one authenticated account's charges and refunds.
pub mod callback;
mod observation;
mod wire;
use kaivo_upstream_sdk::{
    json::quote,
    money::format_decimal,
    request::{self, SecretName},
    types::*,
};
use wire::*;
pub type Error = Failure;
pub type Result<T> = std::result::Result<T, Error>;
fn unknown(code: &str) -> Error {
    Failure::Unknown(code.into())
}
fn invalid(code: &str) -> Error {
    Failure::Failed(code.into())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Trade,
    Verify,
}
pub struct Call {
    role: Role,
    account: String,
    now: (i64, u32),
}
pub enum Step<T> {
    Request(Request),
    Done(T),
}
pub struct Sale<'a> {
    pub order: &'a Order,
    pub method: &'a str,
    pub intent: &'a str,
    pub callback_url: Option<&'a str>,
    pub attributes: &'a [Attribute],
}
pub struct RefundInput<'a> {
    pub order: &'a Order,
    pub refund_id: &'a str,
    pub wire_refund_id: &'a str,
    pub upstream_refund_id: Option<&'a str>,
    pub total: &'a Money,
    pub money: &'a Money,
}

fn http_url(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return false;
    }
    let bytes = url.as_bytes();
    if url.match_indices('%').any(|(at, _)| {
        !bytes
            .get(at + 1..at + 3)
            .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
    }) {
        return false;
    }
    let host = rest.split(['/', '?']).next().unwrap_or("");
    if host.is_empty()
        || host.contains('@')
        || url.contains(['\\', '#'])
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let port = if let Some(ipv6) = host.strip_prefix('[') {
        let Some((ip, tail)) = ipv6.split_once(']') else {
            return false;
        };
        if ip.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if tail.is_empty() {
            return true;
        }
        tail.strip_prefix(':')
    } else {
        let (name, port) = host
            .split_once(':')
            .map_or((host, None), |(n, p)| (n, Some(p)));
        if name.is_empty() || name.contains(['[', ']']) {
            return false;
        }
        if port.is_none() {
            return true;
        }
        port
    };
    port.is_some_and(|p| {
        !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok()
    })
}
impl Call {
    pub fn new(role: Role, account: Option<String>, now: UtcTime) -> Result<Self> {
        let account = account
            .filter(|a| {
                a.len() == 21
                    && a.strip_prefix("acct_").is_some_and(|s| {
                        s.bytes()
                            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
                    })
            })
            .ok_or_else(|| invalid("invalid_account"))?;
        Ok(Self {
            role,
            account,
            now: (now.seconds, now.nanos),
        })
    }
    fn request(&self, method: &str, target: &str, body: Option<String>) -> Result<Request> {
        let token = match self.role {
            Role::Trade => "trade_token",
            Role::Verify if method == "GET" => "read_token",
            Role::Verify => return Err(invalid("read_only")),
        };
        let mut r = request::http("api", method, target);
        request::header_secret(
            &mut r,
            "Authorization",
            "Bearer ",
            SecretName::new(token).unwrap(),
            "",
        );
        if let Some(body) = body {
            if body.len() > 65536 {
                return Err(invalid("request_limit"));
            }
            r.headers
                .push(("Content-Type".into(), vec!["application/json".into()]));
            r.body = body.into_bytes();
        }
        Ok(r)
    }
    fn lookup(&self, reference_id: &str) -> Result<Request> {
        if !reference(reference_id) {
            return Err(invalid("invalid_reference"));
        }
        self.request(
            "GET",
            &format!("/v1/payments?merchant_reference={reference_id}"),
            None,
        )
    }
    pub fn create_payment(&self, i: Sale, rs: &[Response]) -> Result<Step<Payment>> {
        match rs {
            [] => {
                let url = i
                    .callback_url
                    .filter(|v| http_url(v))
                    .ok_or_else(|| invalid("invalid_callback_url"))?;
                if i.intent != "sale"
                    || !matches!(i.method, "alipay" | "wxpay" | "bank")
                    || i.order.money.currency != "CNY"
                    || !reference(&i.order.wire_id)
                {
                    return Err(invalid("invalid_sale"));
                }
                let description = i
                    .attributes
                    .iter()
                    .find(|a| a.name == "order.subject")
                    .map_or(i.order.wire_id.as_str(), |a| a.value.as_str());
                if !(1..=128).contains(&description.chars().count()) {
                    return Err(invalid("invalid_description"));
                }
                let amount = format_decimal(&i.order.money.amount, 2)
                    .filter(|_| i.order.money.amount != "0")
                    .ok_or_else(|| invalid("invalid_amount"))?;
                let mut body = format!(
                    r#"{{"type":"charge","merchant_reference":{},"amount":{},"currency":"CNY","method":{},"description":{},"notify_url":{}"#,
                    quote(&i.order.wire_id),
                    quote(&amount),
                    quote(i.method),
                    quote(description),
                    quote(url)
                );
                if let Some(end) = &i.order.pay_before {
                    // Use the immutable dispatch time so an idempotent retry has the same content.
                    let seconds = end.seconds
                        - i.order.created_at.seconds
                        - i64::from(end.nanos < i.order.created_at.nanos);
                    if !(60..=86400).contains(&seconds) {
                        return Err(invalid("invalid_expiry"));
                    }
                    body.push_str(&format!(r#","expires_in":{seconds}"#));
                }
                body.push('}');
                Ok(Step::Request(self.request(
                    "POST",
                    "/v1/payments",
                    Some(body),
                )?))
            }
            [r] => {
                let v = doc(r, &[200, 201], false)?;
                if r.status == 201 && text(&v, "/status")? != "open" {
                    return Err(unknown("unexpected_response"));
                }
                self.payment(i.order, &v, true).map(Step::Done)
            }
            _ => Err(invalid("exchange_count")),
        }
    }
    pub fn query_payment(&self, order: &Order, rs: &[Response]) -> Result<Step<Payment>> {
        match rs {
            [] => Ok(Step::Request(self.lookup(&order.wire_id)?)),
            [r] => {
                let v = doc(r, &[200], true)?;
                self.payment(order, one(&v, true)?, self.role == Role::Trade)
                    .map(Step::Done)
            }
            _ => Err(invalid("exchange_count")),
        }
    }
    pub fn close_payment(&self, order: &Order, rs: &[Response]) -> Result<Step<Payment>> {
        if rs.len() > 4 {
            return Err(invalid("exchange_count"));
        }
        if rs.is_empty() {
            return Ok(Step::Request(self.lookup(&order.wire_id)?));
        }
        let r = rs.last().unwrap();
        if rs.len() % 2 == 1 {
            let list = doc(r, &[200], false)?;
            let object = one(&list, false)?;
            let payment = self.payment(order, object, false)?;
            if payment.money.amount != order.money.amount {
                return Ok(Step::Done(payment));
            }
            let id = text(object, "/id")?;
            return Ok(Step::Request(self.request(
                "POST",
                &format!("/v1/payments/{id}/cancel"),
                Some("{}".into()),
            )?));
        }
        let obj = match doc(r, &[200], false) {
            Err(Error::Rejected(code)) if code == "resource_not_found" && rs.len() == 2 => {
                return Ok(Step::Request(self.lookup(&order.wire_id)?));
            }
            Err(Error::Rejected(code)) if code == "resource_not_found" => {
                return Err(unknown("stale_id"));
            }
            other => other?,
        };
        if text(&obj, "/status")? != "cancelled" {
            return Err(unknown("unexpected_response"));
        }
        self.payment(order, &obj, false).map(Step::Done)
    }
    fn refund_operation(
        &self,
        i: RefundInput,
        create: bool,
        reason: Option<&str>,
        rs: &[Response],
    ) -> Result<Step<Refund>> {
        if !reference(i.wire_refund_id) || i.order.wire_id == i.wire_refund_id {
            return Err(invalid("invalid_reference"));
        }
        // Reject an invalid local request before the optional parent lookup.
        if reason.is_some_and(|s| !(1..=128).contains(&s.chars().count())) {
            return Err(invalid("invalid_reason"));
        }
        let (parent, rest) = if let Some(id) = i.order.upstream_id.as_deref() {
            if !valid_id(id) {
                return Err(invalid("invalid_parent"));
            }
            (id.to_owned(), rs)
        } else {
            let Some((r, rest)) = rs.split_first() else {
                return Ok(Step::Request(self.lookup(&i.order.wire_id)?));
            };
            let list = doc(r, &[200], false)?;
            let object = one(&list, false)?;
            let p = self.payment(i.order, object, false)?;
            if p.money.amount != i.order.money.amount {
                return Err(unknown("parent_amount_mismatch"));
            }
            let id = p.upstream_id.ok_or_else(|| unknown("parent_unconfirmed"))?;
            (id, rest)
        };
        match rest {
            [] if create => {
                if i.money.currency != "CNY" || i.money.amount == "0" {
                    return Err(invalid("invalid_amount"));
                }
                let amount =
                    format_decimal(&i.money.amount, 2).ok_or_else(|| invalid("invalid_amount"))?;
                let mut body = format!(
                    r#"{{"type":"refund","merchant_reference":{},"parent_id":{},"amount":"-{amount}","currency":"CNY""#,
                    quote(i.wire_refund_id),
                    quote(&parent)
                );
                if let Some(s) = reason {
                    body.push_str(&format!(r#","reason":{}"#, quote(s)));
                }
                body.push('}');
                Ok(Step::Request(self.request(
                    "POST",
                    "/v1/payments",
                    Some(body),
                )?))
            }
            [] => Ok(Step::Request(self.lookup(i.wire_refund_id)?)),
            [r] => {
                let v = doc(r, if create { &[200, 201] } else { &[200] }, false)?;
                self.refund(&i, if create { &v } else { one(&v, false)? }, &parent)
                    .map(Step::Done)
            }
            _ => Err(invalid("exchange_count")),
        }
    }
    pub fn create_refund(
        &self,
        i: RefundInput,
        reason: Option<&str>,
        rs: &[Response],
    ) -> Result<Step<Refund>> {
        self.refund_operation(i, true, reason, rs)
    }
    pub fn query_refund(&self, i: RefundInput, rs: &[Response]) -> Result<Step<Refund>> {
        self.refund_operation(i, false, None, rs)
    }
}
#[cfg(test)]
mod tests;
