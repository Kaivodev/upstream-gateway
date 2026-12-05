use super::{Call, RefundInput, Result, unknown};
use crate::wire::*;
use kaivo_upstream_sdk::{
    json::Value,
    result::{self, MovementKind, PaymentBinding, PaymentStatus, RefundBinding, RefundStatus},
    types::*,
};

impl Call {
    pub(crate) fn payment(&self, order: &Order, v: &Value, instructions: bool) -> Result<Payment> {
        let id = common(v, &self.account, "charge")?;
        if text(v, "/merchant_reference")? != order.wire_id {
            return Err(unknown("identity_mismatch"));
        }
        keys(
            v,
            &[
                "id",
                "account",
                "type",
                "merchant_reference",
                "status",
                "confirmed",
                "amount",
                "currency",
                "received",
                "fee",
                "net",
                "refunded",
                "method",
                "description",
                "checkout",
                "parts",
                "created_at",
                "expires_at",
                "paid_at",
                "sequence",
            ],
        )?;
        let mut p = result::payment(order, PaymentStatus::Pending, PaymentBinding::OrderId);
        p.money = cny(amount(v, "/amount")?);
        // Supply the independently observed money to the host's amount_mismatch check.
        if p.money.amount != order.money.amount {
            return Ok(p);
        }
        if !matches!(text(v, "/method")?, "alipay" | "wxpay" | "bank")
            || !(1..=128).contains(&text(v, "/description")?.chars().count())
        {
            return Err(unknown("malformed"));
        }
        let received = amount(v, "/received")?;
        let fee = amount(v, "/fee")?;
        let refunded = amount(v, "/refunded")?;
        let net = amount(v, "/net")?;
        if add(&net, &fee)? != received
            || greater(&received, &p.money.amount)
            || greater(&refunded, &received)
        {
            return Err(unknown("inconsistent_amounts"));
        }
        let confirmed = field(v, "/confirmed")?
            .as_bool()
            .ok_or_else(|| unknown("malformed"))?;
        let status = text(v, "/status")?;
        let at = optional_date(v, "/paid_at")?;
        let expires = date(text(v, "/expires_at")?)?;
        let settled = status == "paid" && confirmed && received == p.money.amount && at.is_some();
        let mut sum = "0".to_owned();
        let mut previous = None;
        for part in field(v, "/parts")?
            .array()
            .ok_or_else(|| unknown("malformed"))?
        {
            keys(part, &["amount", "at"])?;
            let n = amount(part, "/amount")?;
            let t = date(text(part, "/at")?)?;
            let stamp = (t.seconds, t.nanos);
            if previous.is_some_and(|prev| prev > stamp) {
                return Err(unknown("invalid_time"));
            }
            previous = Some(stamp);
            sum = add(&sum, &n)?;
            if n != "0" {
                let mut movement = result::movement(MovementKind::Charge, cny(n), settled);
                movement.occurred_at = Some(t);
                p.movements.push(movement);
            }
        }
        if sum != received {
            return Err(unknown("inconsistent_parts"));
        }
        if fee != "0" {
            p.movements
                .push(result::movement(MovementKind::Fee, cny(fee), settled))
        }
        if refunded != "0" {
            p.movements.push(result::movement(
                MovementKind::Refund,
                cny(refunded.clone()),
                false,
            ))
        }
        let checkout = match (v.pointer("/checkout"), status) {
            (Some(c), "open") => Some(match text(c, "/kind")? {
                "redirect" => {
                    keys(c, &["kind", "url"])?;
                    result::redirect(text(c, "/url")?)
                }
                "qr" => {
                    keys(c, &["kind", "content"])?;
                    result::qr(text(c, "/content")?)
                }
                _ => return Err(unknown("invalid_instruction")),
            }),
            (None, _) => None,
            _ => return Err(unknown("invalid_instruction")),
        };
        let closed = matches!(status, "expired" | "cancelled") && received == "0" && at.is_none();
        if settled || closed {
            if order
                .upstream_id
                .as_deref()
                .is_some_and(|known| known != id)
            {
                return Err(unknown("identity_mismatch"));
            }
            p.upstream_id = Some(id.into());
        }
        let state = match status {
            "open" if at.is_none() && refunded == "0" => PaymentStatus::Pending,
            "paid" if settled && refunded == "0" => PaymentStatus::Paid,
            "paid"
                if !confirmed && received == p.money.amount && refunded == "0" && at.is_some() =>
            {
                PaymentStatus::Pending
            }
            _ if closed => PaymentStatus::Closed,
            _ => PaymentStatus::Unknown,
        };
        p.status = state.as_str().into();
        if matches!(state, PaymentStatus::Paid | PaymentStatus::Unknown) {
            p.paid_at = at
        }
        // An open read can lag. An unfunded checkout expires, whereas a partial
        // payment remains collectible beyond the original deadline.
        let partial = received != "0" && received != p.money.amount;
        let unexpired = (expires.seconds, expires.nanos) > self.now;
        if instructions
            && p.status == "pending"
            && status == "open"
            && (partial || (received == "0" && unexpired))
        {
            p.instruction = checkout;
            if p.instruction.is_some() && !partial {
                p.expires_at = Some(expires);
            }
        }
        Ok(p)
    }
    pub(crate) fn refund_fields<'a>(
        &self,
        v: &'a Value,
        parent: &str,
    ) -> Result<(&'a str, String, RefundStatus, Option<UtcTime>)> {
        let id = common(v, &self.account, "refund")?;
        keys(
            v,
            &[
                "id",
                "type",
                "account",
                "merchant_reference",
                "parent_id",
                "status",
                "amount",
                "currency",
                "created_at",
                "completed_at",
                "failure_reason",
                "sequence",
            ],
        )?;
        if !valid_id(parent) || text(v, "/parent_id")? != parent || id == parent {
            return Err(unknown("identity_mismatch"));
        }
        let amount = minor(text(v, "/amount")?, true)?;
        let completed = optional_date(v, "/completed_at")?;
        let reason = field(v, "/failure_reason")?;
        if !reason.is_null() && reason.string().is_none() {
            return Err(unknown("malformed"));
        }
        let status = match text(v, "/status")? {
            "pending" => RefundStatus::Pending,
            "succeeded" => RefundStatus::Succeeded,
            "failed" => RefundStatus::Failed,
            _ => RefundStatus::Unknown,
        };
        Ok((id, amount, status, completed))
    }
    pub(crate) fn refund(&self, i: &RefundInput, v: &Value, parent: &str) -> Result<Refund> {
        let (id, amount, status, completed) = self.refund_fields(v, parent)?;
        if text(v, "/merchant_reference")? != i.wire_refund_id
            || i.upstream_refund_id.is_some_and(|known| known != id)
        {
            return Err(unknown("identity_mismatch"));
        }
        let mut r = result::refund(
            &i.order.order_id,
            i.refund_id,
            i.total.clone(),
            cny(amount),
            status,
            RefundBinding::RefundId,
        );
        r.upstream_refund_id = Some(id.into());
        if r.status == "succeeded" {
            r.succeeded_at = completed
        }
        Ok(r)
    }
}
