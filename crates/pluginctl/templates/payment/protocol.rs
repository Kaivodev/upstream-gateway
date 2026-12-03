//! Synthetic lookup response: wire order ID, minor units, currency and transaction ID.
use kaivo_upstream_sdk::{
    result::{PaymentBinding, PaymentStatus, extra, payment},
    types::{Extra, Failure, Order, Payment, Response},
};

fn lookup(body: &[u8], wire_id: &str) -> Option<(String, String, String)> {
    let mut parts = std::str::from_utf8(body).ok()?.split('|');
    if parts.next()? != wire_id {
        return None;
    }
    let amount = parts.next()?;
    let currency = parts.next()?;
    let txn = parts.next()?;
    if !kaivo_upstream_sdk::money::valid_money(amount, currency)
        || txn.is_empty()
        || parts.next().is_some()
    {
        return None;
    }
    Some((amount.into(), currency.into(), txn.into()))
}

pub fn classify(order: &Order, response: &Response) -> Result<(Payment, Extra), Failure> {
    match response.status {
        401 => return Err(Failure::Unknown("signature_error".into())),
        403 => return Err(Failure::Rejected("declined".into())),
        200 => (),
        _ => return Err(Failure::Unknown("unexpected_response".into())),
    }
    let (amount, currency, txn) = lookup(&response.body, &order.wire_id)
        .ok_or_else(|| Failure::Unknown("invalid_response".into()))?;
    let mut observed = payment(order, PaymentStatus::Pending, PaymentBinding::OrderId);
    // Preserve the upstream amount and currency so the host can classify a mismatch.
    observed.money.amount = amount;
    observed.money.currency = currency;
    observed.upstream_id = Some(txn);
    Ok((observed, extra(None, None).unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lookup_requires_the_requested_order_and_all_four_fields() {
        assert_eq!(
            lookup(b"sample|73|USD|txn", "sample"),
            Some(("73".into(), "USD".into(), "txn".into()))
        );
        for body in [
            b"other|73|USD|txn".as_slice(),
            b"sample|7.3|USD|txn",
            b"sample|073|USD|txn",
            b"sample|73|USD|txn|extra",
            b"sample|73|USD|",
            b"sample|73|uSd|txn",
        ] {
            assert_eq!(lookup(body, "sample"), None);
        }
    }
}
