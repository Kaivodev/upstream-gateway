//! Frozen sim-legacy-form v1. Only the query roles report active payment observations.
pub mod callback;
mod wire;
use kaivo_upstream_sdk::{
    form, json,
    request::{self, SecretName},
    result,
    types::{Attribute, Extra, Failure, Order, Payment, Request, Response},
};
use wire::*;

pub enum Step {
    Request(Request),
    Done(Box<Payment>, Extra),
}

pub struct Account {
    merchant: String,
    origin: String,
}

impl Account {
    pub fn new(merchant_no: Option<String>, base_url: Option<String>) -> Result<Self> {
        let merchant = merchant_no
            .filter(|s| merchant(s))
            .ok_or_else(|| Failure::Failed("invalid_account".into()))?;
        let origin = base_url.ok_or_else(|| Failure::Failed("invalid_origin".into()))?;
        let origin = origin.trim_end_matches('/');
        let valid = origin
            .strip_prefix("https://")
            .or_else(|| origin.strip_prefix("http://"))
            .is_some_and(|a| !a.is_empty() && !a.contains(['/', '?', '#', '@']));
        if !valid {
            return Err(Failure::Failed("invalid_origin".into()));
        }
        Ok(Self {
            merchant,
            origin: origin.into(),
        })
    }

    fn trade(&self, path: &str, order: &Order, fields: &[(&str, &str)]) -> Step {
        let mut r = request::http("api", "POST", path);
        let mut values = form::Values::new();
        for (k, v) in [
            ("merchant_no", self.merchant.as_str()),
            ("out_order_no", order.wire_id.as_str()),
        ]
        .iter()
        .chain(fields)
        {
            form::set(&mut values, k.as_bytes(), v.as_bytes());
        }
        r.body = form::encode(&values).into_bytes();
        request::form_secret(&mut r, "api_key", SecretName::new("api_key").unwrap());
        Step::Request(r)
    }

    pub fn create(
        &self,
        order: &Order,
        method: &str,
        intent: &str,
        url: Option<&str>,
        attrs: &[Attribute],
        responses: &[Response],
    ) -> Result<Step> {
        match responses {
            [] => {
                if method != "bank" || intent != "sale" || !reference(&order.wire_id) {
                    return Err(Failure::Failed("unsupported_order".into()));
                }
                let amount = decimal(order)?;
                let url = url
                    .filter(|s| callback::valid_url(s))
                    .ok_or_else(|| Failure::Failed("invalid_notify_url".into()))?;
                let mut fields = vec![
                    ("amount", amount.as_str()),
                    ("currency", "CNY"),
                    ("notify_url", url),
                ];
                if let Some(a) = attrs.iter().find(|a| a.name == "order.subject") {
                    if !(1..=128).contains(&a.value.chars().count()) {
                        return Err(Failure::Failed("invalid_description".into()));
                    }
                    fields.push(("description", &a.value));
                }
                Ok(self.trade("/gateway/create", order, &fields))
            }
            [r] => {
                let f = response(r, Api::Create)?;
                let mut p = snapshot(&f, &self.merchant, order)?;
                let session = session(&f)?;
                let id = field(&f, "order_no")?;
                if p.status == "pending" {
                    let action = field(&f, "form_action")?;
                    let ticket = field(&f, "form_ticket")?;
                    if f.len() != 10
                        || action != format!("{}/gateway/cashier", self.origin)
                        || field(&f, "form_order_no")? != id
                        || !opaque(ticket, "tkt_")
                    {
                        return Err(unknown("invalid_instruction"));
                    }
                    p.instruction = Some(result::form_post(
                        action,
                        vec![
                            result::attribute("order_no", id),
                            result::attribute("ticket", ticket),
                        ],
                    ));
                } else {
                    if f.len() != 7 + usize::from(p.paid_at.is_some()) {
                        return Err(unknown("malformed"));
                    }
                    // Idempotent create can return an existing terminal order. Query to confirm.
                    p.status = "unknown".into();
                    p.paid_at = None;
                    p.movements.clear();
                }
                // Preserve the adjacent wire fields so the host can recognize the protected
                // state in create responses and in later form requests.
                let state =
                    format!("out_order_no={}&session_token={session}", order.wire_id).into_bytes();
                Ok(Step::Done(
                    Box::new(p),
                    Extra {
                        state: Some(state),
                        code: None,
                    },
                ))
            }
            _ => Err(unknown("response_count")),
        }
    }

    fn cached(order: &Order) -> Option<&str> {
        let state = std::str::from_utf8(order.state.as_ref()?).ok()?;
        let (wire, token) = state
            .strip_prefix("out_order_no=")?
            .split_once("&session_token=")?;
        (wire == order.wire_id && opaque(token, "ses_")).then_some(token)
    }

    pub fn trade_order(&self, order: &Order, close: bool, responses: &[Response]) -> Result<Step> {
        let (api, recover, path) = if close {
            (Api::Close, Api::RecoverClose, "/gateway/close")
        } else {
            (Api::Query, Api::RecoverQuery, "/gateway/query")
        };
        let request = |token| self.trade(path, order, &[("session_token", token)]);
        if let Some(token) = Self::cached(order) {
            return if responses.is_empty() {
                Ok(request(token))
            } else {
                self.finish(order, api, responses, None)
            };
        }
        let Some((first, rest)) = responses.split_first() else {
            return Ok(self.trade("/gateway/recover", order, &[]));
        };
        let recovered = response(first, recover)?;
        let id = identity(&recovered, &self.merchant, order)?;
        let token = session(&recovered)?;
        if recovered.len() != 4 {
            return Err(unknown("malformed"));
        }
        if rest.is_empty() {
            Ok(request(token))
        } else {
            self.finish(order, api, rest, Some(id))
        }
    }

    fn finish(
        &self,
        order: &Order,
        api: Api,
        responses: &[Response],
        known: Option<&str>,
    ) -> Result<Step> {
        let [r] = responses else {
            return Err(unknown("response_count"));
        };
        let f = response(r, api)?;
        let p = snapshot(&f, &self.merchant, order)?;
        if known.is_some_and(|s| p.upstream_id.as_deref() != Some(s)) {
            return Err(unknown("identity_mismatch"));
        }
        if f.len() != 6 + usize::from(p.paid_at.is_some())
            || api == Api::Close && p.status != "closed"
        {
            return Err(unknown("malformed"));
        }
        Ok(Step::Done(
            Box::new(p),
            Extra {
                state: None,
                code: None,
            },
        ))
    }

    pub fn read(&self, order: &Order, responses: &[Response]) -> Result<Step> {
        if !responses.is_empty() {
            return self.finish(order, Api::Read, responses, None);
        }
        let mut r = request::http("api", "POST", "/api/v1/orders/query");
        r.headers
            .push(("Content-Type".into(), vec!["application/json".into()]));
        let body = format!(
            r#"{{"auth":{{"key":""}},"merchant_no":{},"out_order_no":{}}}"#,
            json::quote(&self.merchant),
            json::quote(&order.wire_id)
        );
        r.body = request::json_secret(
            body.as_bytes(),
            "/auth/key",
            SecretName::new("read_key").unwrap(),
        )
        .unwrap();
        Ok(Step::Request(r))
    }
}

fn session(f: &Fields) -> Result<&str> {
    let s = field(f, "session_token")?;
    if opaque(s, "ses_") {
        Ok(s)
    } else {
        Err(unknown("invalid_session"))
    }
}
#[cfg(test)]
mod tests;
