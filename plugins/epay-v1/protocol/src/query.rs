use crate::{
    Endpoint, Step, cny, done, failed, merchant_key, minor_units, rejected,
    response::{Fields, api_response, matches_pid, provider_rejection, string_field},
    set, unknown,
};
use kaivo_upstream_sdk::{
    form, request,
    result::{self, PaymentBinding, PaymentStatus},
    time,
    types::{Order, Response, UtcTime},
};

pub fn query_payment(
    order: &Order,
    responses: &[Response],
    endpoint: Option<&Endpoint>,
    now: impl FnOnce() -> UtcTime,
) -> Step {
    let Some(endpoint) = endpoint else {
        return failed("config");
    };
    match responses {
        [] => {
            let mut fields = form::Values::new();
            for (key, value) in [
                ("act", "order"),
                ("pid", &endpoint.pid),
                ("key", &merchant_key().placeholder()),
                ("out_trade_no", &order.wire_id),
            ] {
                set(&mut fields, key.as_bytes(), value.as_bytes());
            }
            let target = format!("/api.php?{}", form::encode(&fields));
            Step::Request(request::http("api", "GET", &target))
        }
        [r] => {
            if r.status == 200 && std::str::from_utf8(&r.body).is_err() {
                return unknown("response_json");
            }
            api_response(
                r.status,
                r.body.trim_ascii(),
                &[
                    "msg",
                    "trade_no",
                    "out_trade_no",
                    "pid",
                    "money",
                    "status",
                    "addtime",
                    "endtime",
                ],
                |code, fields| match code {
                    1 => order_response(order, fields, endpoint, now),
                    -1 if string_field(fields, "msg").as_deref() == Some("订单号不存在") => {
                        rejected(result::NOT_FOUND)
                    }
                    _ => provider_rejection(code),
                },
            )
        }
        _ => failed("response_count"),
    }
}

fn shanghai_time(s: &str) -> Option<UtcTime> {
    if s.len() != 19 || s.as_bytes()[10] != b' ' {
        return None;
    }
    let (date, clock) = s.split_once(' ')?;
    let (seconds, nanos) = time::parse(&format!("{date}T{clock}+08:00"))?;
    Some(UtcTime { seconds, nanos })
}

fn inferred_close(
    created: UtcTime,
    order: &Order,
    timeout: i64,
    now: impl FnOnce() -> UtcTime,
) -> bool {
    let Some(end) = order
        .pay_before
        .and_then(|t| Some((t.seconds.checked_add(timeout)?, t.nanos)))
    else {
        return false;
    };
    let now = now();
    created.seconds <= now.seconds.saturating_add(300)
        && now.seconds >= created.seconds + timeout
        && (now.seconds, now.nanos) >= end
}

fn order_response(
    order: &Order,
    fields: &Fields<'_>,
    endpoint: &Endpoint,
    now: impl FnOnce() -> UtcTime,
) -> Step {
    let Some(upstream_id) = string_field(fields, "trade_no").filter(|s| !s.is_empty()) else {
        return unknown("response_identity");
    };
    if string_field(fields, "out_trade_no").as_deref() != Some(&order.wire_id)
        || order
            .upstream_id
            .as_ref()
            .is_some_and(|id| id != &upstream_id)
        || !fields
            .get("pid")
            .is_some_and(|raw| matches_pid(raw, &endpoint.pid))
    {
        return unknown("response_identity");
    }
    let Some(amount) = string_field(fields, "money").and_then(|s| minor_units(&s)) else {
        return unknown("response_amount");
    };
    let (status, paid_at, code) = match fields.get("status").copied() {
        Some(b"0") => {
            // The inferred close counts from the creation time, so an unpaid
            // order needs a valid addtime.
            let Some(created) = string_field(fields, "addtime").and_then(|s| shanghai_time(&s))
            else {
                return unknown("response_time");
            };
            if inferred_close(created, order, endpoint.unpaid_timeout_seconds, now) {
                (
                    PaymentStatus::Closed,
                    None,
                    Some(result::TIMEOUT_INFERRED_CLOSE),
                )
            } else {
                (PaymentStatus::Pending, None, None)
            }
        }
        Some(b"1") => {
            let paid_at = match string_field(fields, "endtime") {
                Some(s) if s.is_empty() => None,
                Some(s) => match shanghai_time(&s) {
                    Some(t) => Some(t),
                    None => return unknown("response_time"),
                },
                None => return unknown("response_time"),
            };
            (PaymentStatus::Paid, paid_at, None)
        }
        _ => return unknown("response_status"),
    };
    let mut p = result::payment(order, status, PaymentBinding::OrderId);
    p.money = cny(amount);
    p.upstream_id = Some(upstream_id);
    p.paid_at = paid_at;
    done(p, code)
}
