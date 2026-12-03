use super::*;
use crate::callback::{Event, EventBody, Inbound, Subject};

const ENVELOPE: &str = r#"{"id":"00000000-0000-0000-0000-000000000006","create_time":"2024-01-01T08:00:00+08:00","event_type":"TRANSACTION.SUCCESS","resource_type":"encrypt-resource","resource":{"algorithm":"AEAD_AES_256_GCM","original_type":"transaction","associated_data":"transaction","nonce":"000000000001","ciphertext":"ZmFrZS1zZWFsZWQtcmVzb3VyY2U="}}"#;

fn raw(r: &Response) -> Inbound<'_> {
    Inbound {
        method: "POST",
        raw_query: b"one=1&two=2",
        body: &r.body,
        headers: &r.headers,
    }
}
fn subject(o: &Order) -> Subject<'_> {
    Subject {
        kind: "order",
        wire_id: None,
        order: Some(o),
    }
}
fn verify(c: &Call<Fake>, r: &Response, o: &Order) -> Result<Event, &'static str> {
    callback::verify(&c.config, &c.crypto, subject(o), &raw(r))
}

#[test]
fn url_routing_and_payment_subject_requirements() {
    let mut c = call(Role::Trade);
    let r = signed_response(&mut c, 200, ENVELOPE);
    let o = order();
    let inbound = raw(&r);
    assert_eq!(callback::route(&inbound).unwrap_err(), "unsupported");
    for (s, code) in [
        (
            Subject {
                kind: "refund",
                ..subject(&o)
            },
            "unsupported_event",
        ),
        (
            Subject {
                order: None,
                ..subject(&o)
            },
            "malformed",
        ),
        (
            Subject {
                wire_id: Some("wrong"),
                ..subject(&o)
            },
            "identity_mismatch",
        ),
    ] {
        assert_eq!(
            callback::verify(&c.config, &c.crypto, s, &inbound).unwrap_err(),
            code
        );
    }
    let get = Inbound {
        method: "GET",
        ..inbound
    };
    assert_eq!(
        callback::verify(&c.config, &c.crypto, subject(&o), &get).unwrap_err(),
        "malformed"
    );
    assert_eq!(c.crypto.opens.get(), 0);
}

#[test]
fn old_retries_keep_signed_headers_and_event_identity_and_preserve_mismatched_amount() {
    let mut c = call(Role::Trade);
    let r = signed_response(&mut c, 200, ENVELOPE);
    c.now = (TS + 86400, 0);
    c.crypto.plaintext = Some(
        append_field(
            &transaction("SUCCESS").replace(":150", ":151"),
            r#""success_time":"2024-01-01T08:00:01+08:00""#,
        )
        .into_bytes(),
    );
    let o = order();
    for wire_id in [None, Some(WIRE)] {
        let event = callback::verify(
            &c.config,
            &c.crypto,
            Subject {
                wire_id,
                ..subject(&o)
            },
            &raw(&r),
        )
        .unwrap();
        assert_eq!(event.id, "00000000-0000-0000-0000-000000000006");
        assert_eq!(event.occurred_at.map(|t| timestamp(&t)), Some((TS, 0)));
        let EventBody::Payment(p) = event.body;
        assert_eq!(
            (
                p.status.as_str(),
                p.money.amount.as_str(),
                p.binding.as_str()
            ),
            ("paid", "151", "order-id")
        );
        assert_eq!(p.paid_at.map(|t| timestamp(&t)), Some((TS + 1, 0)));
        assert!(p.movements.is_empty() && p.instruction.is_none() && p.expires_at.is_none());
    }
    let r = signed_response(
        &mut c,
        200,
        &ENVELOPE.replace("2024-01-01T08:00:00+08:00", "invalid-time"),
    );
    assert!(verify(&c, &r, &o).unwrap().occurred_at.is_none());
}

#[test]
fn signature_failures_never_reach_decryption() {
    let mut c = call(Role::Trade);
    let r = signed_response(&mut c, 200, ENVELOPE);
    for i in 0..7 {
        let mut bad = r.clone();
        match i {
            0 => bad.headers.clear(),
            1 => bad.headers[3].1[0] = "YmFk".into(),
            2 => bad.headers[2].1[0] = "FA0011".into(),
            3 => bad
                .headers
                .push(header("wechatpay-timestamp", "1704067200")),
            4 => bad.headers[1].1.push("duplicate".into()),
            5 => bad.body.push(b' '),
            _ => bad.headers[0].1[0] = "-1".into(),
        }
        assert_eq!(verify(&c, &bad, &order()).unwrap_err(), "signature_error");
    }
    assert_eq!(c.crypto.opens.get(), 0);
}

#[test]
fn parses_signed_envelope_strictly_and_accepts_only_transaction_resources() {
    let mut c = call(Role::Trade);
    let o = order();
    for (body, error) in [
        ("{".into(), "malformed"),
        ("{}".into(), "malformed"),
        ("".into(), "malformed"),
        (append_field(ENVELOPE, r#""id":"duplicate""#), "malformed"),
        (
            ENVELOPE.replace(r#""nonce":"#, r#""nonce":"duplicate","nonce":"#),
            "malformed",
        ),
        (ENVELOPE.replace("create_time", "missing"), "malformed"),
        (ENVELOPE.replace("resource_type", "missing"), "malformed"),
        (ENVELOPE.replace("event_type", "missing"), "malformed"),
        (ENVELOPE.replace("original_type", "missing"), "malformed"),
        (ENVELOPE.replace("associated_data", "missing"), "malformed"),
        (ENVELOPE.replace("encrypt-resource", "clear"), "malformed"),
        (ENVELOPE.replace("AEAD_AES_256_GCM", "unknown"), "malformed"),
        (ENVELOPE.replace("000000000001", "short"), "malformed"),
        (ENVELOPE.replace("000000000001", "0000000000é"), "malformed"),
        (
            ENVELOPE.replace("ZmFrZS1zZWFsZWQtcmVzb3VyY2U=", "Zh=="),
            "malformed",
        ),
        (
            ENVELOPE.replace("TRANSACTION.SUCCESS", "REFUND.SUCCESS"),
            "unsupported_event",
        ),
        (
            ENVELOPE.replace(
                r#""original_type":"transaction""#,
                r#""original_type":"refund""#,
            ),
            "unsupported_event",
        ),
        (
            ENVELOPE.replace(
                r#""associated_data":"transaction""#,
                r#""associated_data":"refund""#,
            ),
            "unsupported_event",
        ),
    ] {
        let r = signed_response(&mut c, 200, &body);
        assert_eq!(verify(&c, &r, &o).unwrap_err(), error);
    }
    assert_eq!(c.crypto.opens.get(), 0);
}

#[test]
fn authentic_ciphertext_failure_and_malformed_plaintext_have_distinct_outcomes() {
    let mut c = call(Role::Trade);
    let o = order();
    let r = signed_response(&mut c, 200, ENVELOPE);
    assert_eq!(verify(&c, &r, &o).unwrap_err(), "decrypt_error");
    c.crypto.plaintext = Some(transaction("SUCCESS").into_bytes());
    let corrupt = signed_response(
        &mut c,
        200,
        &ENVELOPE.replace("ZmFrZS1zZWFsZWQtcmVzb3VyY2U=", "YmFk"),
    );
    assert_eq!(verify(&c, &corrupt, &o).unwrap_err(), "decrypt_error");
    let r = signed_response(&mut c, 200, ENVELOPE);
    for bad in [
        b"{".to_vec(),
        vec![255],
        append_field(&transaction("SUCCESS"), r#""mchid":"duplicate""#).into_bytes(),
    ] {
        c.crypto.plaintext = Some(bad);
        assert_eq!(verify(&c, &r, &o).unwrap_err(), "malformed");
    }
}

#[test]
fn verifies_every_decrypted_identity() {
    let mut c = call(Role::Trade);
    let o = order();
    let r = signed_response(&mut c, 200, ENVELOPE);
    for value in [MCH, APP, WIRE] {
        c.crypto.plaintext = Some(
            transaction("SUCCESS")
                .replace(&format!("\"{value}\""), "\"wrong\"")
                .into_bytes(),
        );
        assert_eq!(verify(&c, &r, &o).unwrap_err(), "identity_mismatch");
    }
    for field in ["appid", "mchid", "out_trade_no", "transaction_id"] {
        c.crypto.plaintext = Some(
            transaction("SUCCESS")
                .replace(field, "omitted")
                .into_bytes(),
        );
        assert_eq!(verify(&c, &r, &o).unwrap_err(), "malformed");
    }
}

#[test]
fn callback_requires_observed_total_and_currency() {
    let mut c = call(Role::Trade);
    let r = signed_response(&mut c, 200, ENVELOPE);
    for field in ["amount", "total", "currency"] {
        c.crypto.plaintext = Some(
            transaction("SUCCESS")
                .replace(field, "omitted")
                .into_bytes(),
        );
        assert_eq!(verify(&c, &r, &order()).unwrap_err(), "malformed");
    }
}

#[test]
fn payment_notification_requires_the_success_event_type() {
    let mut c = call(Role::Trade);
    c.crypto.plaintext = Some(transaction("SUCCESS").into_bytes());
    let r = signed_response(
        &mut c,
        200,
        &ENVELOPE.replace("TRANSACTION.SUCCESS", "TRANSACTION.FUTURE"),
    );
    assert_eq!(verify(&c, &r, &order()).unwrap_err(), "unsupported_event");
    assert_eq!(c.crypto.opens.get(), 0);
}

#[test]
fn success_notification_requires_consistent_decrypted_evidence() {
    let mut c = call(Role::Trade);
    let r = signed_response(&mut c, 200, ENVELOPE);
    for state in ["CLOSED", "NOTPAY", "REFUND", "PAYERROR", "SUCCESS"] {
        c.crypto.plaintext = Some(transaction(state).into_bytes());
        let EventBody::Payment(p) = verify(&c, &r, &order()).unwrap().body;
        assert_eq!(p.status, "unknown");
        assert!(p.instruction.is_none() && p.movements.is_empty() && p.paid_at.is_none());
    }
    c.crypto.plaintext = Some(
        transaction("CLOSED")
            .replace("transaction_id", "omitted")
            .into_bytes(),
    );
    assert_eq!(verify(&c, &r, &order()).unwrap_err(), "malformed");
}
