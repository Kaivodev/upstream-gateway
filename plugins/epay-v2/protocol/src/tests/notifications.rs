use super::*;
use crate::callback::{self, Event, Inbound, Subject};

const QUERY: &str = "extra=first&pid=2088000000000001&trade_no=T0000000000000001&out_trade_no=0000000000000001&api_trade_no=A0000000000000001&type=alipay&trade_status=TRADE_SUCCESS&addtime=2023-11-15+06%3A13%3A19&endtime=2023-11-15+06%3A13%3A20&name=Demo+tea&money=2.50&param=&buyer=&timestamp=1000000000&sign=ZmFrZS1zaWduYXR1cmU%3D&sign_type=RSA&extra=second";
const MESSAGE: &str = "addtime=2023-11-15 06:13:19&api_trade_no=A0000000000000001&endtime=2023-11-15 06:13:20&money=2.50&name=Demo tea&out_trade_no=0000000000000001&pid=2088000000000001&timestamp=1000000000&trade_no=T0000000000000001&trade_status=TRADE_SUCCESS&type=alipay";

fn subject(o: &Order) -> Subject<'_> {
    Subject {
        kind: "order",
        wire_id: Some(ORDER),
        reference: Some(TXN),
        order: Some(o),
    }
}
fn verify(query: &str, message: &str, s: Subject<'_>) -> Result<Event, &'static str> {
    let a = api(message, false);
    let verified = callback::verify(
        &a.config,
        &a.crypto,
        s,
        Inbound {
            method: "GET",
            raw_query: query.as_bytes(),
            headers: &[],
            body: &[],
        },
    )?;
    assert_eq!(verified.ack, "success");
    Ok(verified.event)
}
fn route(query: &str) -> Result<callback::Route, &'static str> {
    callback::route(Inbound {
        method: "GET",
        raw_query: query.as_bytes(),
        headers: &[],
        body: &[],
    })
}

#[test]
fn signs_nonempty_notification_buyer_and_param() {
    let query = QUERY.replace("param=&buyer=", "param=test-param&buyer=test-buyer");
    let message = MESSAGE
        .replace("&endtime=", "&buyer=test-buyer&endtime=")
        .replace("&pid=", "&param=test-param&pid=");
    assert!(verify(&query, &message, subject(&order())).is_ok());
    assert!(verify(QUERY, MESSAGE, subject(&order())).is_ok());
}

#[test]
fn routes_one_order_and_verifies_only_protocol_fields_even_on_old_retries() {
    let r = route(QUERY).unwrap();
    assert_eq!((r.wire_id.as_str(), r.reference.as_str()), (ORDER, TXN));
    let o = order();
    for sig in ["ZmFrZS1zaWduYXR1cmU%3D", "ZmFrZS1zZWNvbmRhcnk%3D"] {
        let q = QUERY.replace("ZmFrZS1zaWduYXR1cmU%3D", sig);
        let Event::Payment {
            event_id,
            payment: p,
        } = verify(&q, MESSAGE, subject(&o)).unwrap();
        assert_eq!(event_id, TXN);
        assert_eq!(p.upstream_id.as_deref(), Some(TXN));
        assert_eq!(p.status, "paid");
        assert_eq!(p.money.amount, "250");
        assert_eq!(p.money.currency, "CNY");
        assert_eq!(p.binding, "order-id");
        assert_eq!(p.paid_at.unwrap().seconds, NOW.0);
        assert!(
            p.references.is_empty()
                && p.movements.is_empty()
                && p.instruction.is_none()
                && p.facts.is_empty()
        );
    }
}

#[test]
fn callback_rejects_invalid_encoding_and_repeated_protocol_fields() {
    let o = order();
    for q in [
        format!("{QUERY}&out_trade_no={ORDER}"),
        format!("{QUERY}&%70id={PID}"),
        format!("{QUERY}&trade_no={TXN}"),
        format!("{QUERY}&money=2.50"),
        format!("{QUERY}&sign=x"),
        format!("{QUERY}&junk=%gg"),
        format!("{QUERY};"),
        QUERY.replace("Demo+tea", "%ff"),
        QUERY.replace("out_trade_no=", "missing="),
        QUERY.replace(ORDER, ""),
    ] {
        assert_eq!(route(&q).err(), Some("malformed"));
    }
    for q in [
        format!("{QUERY}&sign_type=RSA"),
        format!("{QUERY}&out_trade_no={ORDER}"),
        format!("{QUERY}&extra=%"),
        QUERY.replace("Demo+tea", "%ff"),
    ] {
        assert_eq!(verify(&q, MESSAGE, subject(&o)).err(), Some("malformed"));
    }
    for (method, body) in [("POST", b"".as_slice()), ("GET", b"body")] {
        let headers = vec![];
        let raw = || Inbound {
            method,
            raw_query: QUERY.as_bytes(),
            headers: &headers,
            body,
        };
        assert_eq!(callback::route(raw()).err(), Some("malformed"));
        let a = api(MESSAGE, false);
        assert_eq!(
            callback::verify(&a.config, &a.crypto, subject(&o), raw()).err(),
            Some("malformed")
        );
    }
}

#[test]
fn callbacks_check_signatures_and_bind_subject_order_pid_and_reference() {
    let mut o = order();
    for q in [
        QUERY.replace("2.50", "2.51"),
        QUERY.replace("sign=", "missing="),
        QUERY.replace("sign_type=RSA", "sign_type=MD5"),
        QUERY.replace("ZmFrZS1zaWduYXR1cmU%3D", "Zh%3D%3D"),
        QUERY.replace("ZmFrZS1zaWduYXR1cmU%3D", "%ff"),
        QUERY.replace("ZmFrZS1zaWduYXR1cmU%3D", "ZmFrZS11bmFwcHJvdmVk"),
    ] {
        assert_eq!(
            verify(&q, MESSAGE, subject(&o)).err(),
            Some("signature_error")
        );
    }
    for (old, new) in [(PID, "1"), (ORDER, "0000000000000009")] {
        // Change the exact pair only; the upstream transaction number also ends in ORDER.
        let key = if old == PID { "pid" } else { "out_trade_no" };
        let from = format!("{key}={old}");
        let to = format!("{key}={new}");
        assert_eq!(
            verify(
                &QUERY.replace(&from, &to),
                &MESSAGE.replace(&from, &to),
                subject(&o)
            )
            .err(),
            Some("identity_mismatch")
        );
    }
    for s in [
        Subject {
            order: None,
            ..subject(&o)
        },
        Subject {
            wire_id: Some("other"),
            ..subject(&o)
        },
        Subject {
            reference: Some("other"),
            ..subject(&o)
        },
    ] {
        assert_eq!(verify(QUERY, MESSAGE, s).err(), Some("identity_mismatch"));
    }
    assert_eq!(
        verify(
            QUERY,
            MESSAGE,
            Subject {
                kind: "refund",
                ..subject(&o)
            }
        )
        .err(),
        Some("unsupported_event")
    );
    o.upstream_id = Some("other".into());
    assert_eq!(
        verify(QUERY, MESSAGE, subject(&o)).err(),
        Some("identity_mismatch")
    );
}

#[test]
fn callback_only_reports_success_and_uses_observed_money_and_time() {
    let o = order();
    for (old, new, error) in [
        ("TRADE_SUCCESS", "TRADE_PENDING", "unsupported_event"),
        ("money=2.50", "money=2.501", "malformed"),
        ("timestamp=1000000000", "timestamp=short", "malformed"),
    ] {
        assert_eq!(
            verify(
                &QUERY.replace(old, new),
                &MESSAGE.replace(old, new),
                subject(&o)
            )
            .err(),
            Some(error)
        );
    }
    let Event::Payment { payment: p, .. } = verify(
        &QUERY.replace("money=2.50", "money=7"),
        &MESSAGE.replace("money=2.50", "money=7"),
        subject(&o),
    )
    .unwrap();
    assert_eq!(p.money.amount, "700");
    let Event::Payment { payment: p, .. } = verify(
        &QUERY.replace("&endtime=2023-11-15+06%3A13%3A20", ""),
        &MESSAGE.replace("&endtime=2023-11-15 06:13:20", ""),
        subject(&o),
    )
    .unwrap();
    assert!(p.paid_at.is_none());
    let bad_time = QUERY.replace("&endtime=2023-11-15+06%3A13%3A20", "&endtime=invalid");
    assert_eq!(
        verify(
            &bad_time,
            &MESSAGE.replace("&endtime=2023-11-15 06:13:20", "&endtime=invalid"),
            subject(&o)
        )
        .err(),
        Some("malformed")
    );
}

#[test]
fn notification_requires_signed_money_before_acknowledgement() {
    let o = order();
    for replacement in ["", "&money="] {
        let q = QUERY.replace("&money=2.50", replacement);
        let canonical = MESSAGE.replace("&money=2.50", "");
        assert_eq!(verify(&q, &canonical, subject(&o)).err(), Some("malformed"));
    }
}
