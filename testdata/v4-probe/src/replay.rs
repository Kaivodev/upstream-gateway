//! Synthetic upstream protocol for offline registration tests.
use super::*;
use crypto::{Node, Operand};

fn compute(op: &str, alg: &str, key: Option<&str>, parts: Vec<Operand>, encoding: &str) -> Vec<u8> {
    crypto::compute(&[Node {
        op: op.into(),
        algorithm: alg.into(),
        key: key.map(|n| Operand::Secret(n.into())),
        operands: parts,
        encoding: encoding.into(),
    }])
}
fn hmac(data: &[u8]) -> Vec<u8> {
    compute(
        "hmac",
        "sha256",
        Some("shared"),
        vec![Operand::Data(data.to_vec())],
        "hex",
    )
}
pub(super) fn signed(id: &str, mode: &str, step: usize) -> Request {
    let msg = id.as_bytes();
    // The second step returns a new value before it repeats any first-step computation.
    let rsa = (step != 0).then(|| {
        compute(
            "sign",
            "rsa-pkcs1-sha256",
            Some("sign"),
            vec![Operand::Data(msg.to_vec())],
            "base64",
        )
    });
    let mac = || match mode {
        "replay-other-message" => hmac(b"other order"),
        "replay-other-key" => compute(
            "hmac",
            "sha256",
            Some("other"),
            vec![Operand::Data(msg.to_vec())],
            "hex",
        ),
        "replay-other-algorithm" => compute(
            "hmac",
            "sha512",
            Some("shared"),
            vec![Operand::Data(msg.to_vec())],
            "hex",
        ),
        // The same value through a longer graph: the recipe is part of the recording.
        "replay-extra-node" => crypto::compute(&[
            Node {
                op: "hmac".into(),
                algorithm: "sha256".into(),
                key: Some(Operand::Secret("shared".into())),
                operands: vec![Operand::Data(msg.to_vec())],
                encoding: "hex".into(),
            },
            Node {
                op: "concat".into(),
                algorithm: String::new(),
                key: None,
                operands: vec![Operand::Node(0)],
                encoding: "raw".into(),
            },
        ]),
        // The same credential name, but the key is its decoded bytes.
        "replay-derived-key" => crypto::compute(&[
            Node {
                op: "decode".into(),
                algorithm: String::new(),
                key: None,
                operands: vec![Operand::Secret("shared".into())],
                encoding: "base64".into(),
            },
            Node {
                op: "hmac".into(),
                algorithm: "sha256".into(),
                key: Some(Operand::Node(0)),
                operands: vec![Operand::Data(msg.to_vec())],
                encoding: "hex".into(),
            },
        ]),
        "replay-extra-operand" => compute(
            "hmac",
            "sha256",
            Some("shared"),
            vec![Operand::Data(msg.to_vec()), Operand::Data(b"!".to_vec())],
            "hex",
        ),
        "replay-three-nodes" | "replay-three-nodes-swap" => crypto::compute(&[
            Node {
                op: "digest".into(),
                algorithm: "sha256".into(),
                key: None,
                operands: vec![Operand::Data(b"first".to_vec())],
                encoding: "raw".into(),
            },
            Node {
                op: "digest".into(),
                algorithm: "sha256".into(),
                key: None,
                operands: vec![Operand::Data(b"second".to_vec())],
                encoding: "raw".into(),
            },
            Node {
                op: "hmac".into(),
                algorithm: "sha256".into(),
                key: Some(Operand::Secret("shared".into())),
                operands: if mode == "replay-three-nodes" {
                    vec![Operand::Node(0), Operand::Node(1)]
                } else {
                    vec![Operand::Node(1), Operand::Node(0)]
                },
                encoding: "hex".into(),
            },
        ]),
        "replay-decode-key" | "replay-encode-key" => crypto::compute(&[
            Node {
                op: if mode == "replay-decode-key" {
                    "decode"
                } else {
                    "encode"
                }
                .into(),
                algorithm: String::new(),
                key: None,
                operands: vec![Operand::Secret("shared".into())],
                encoding: "base64".into(),
            },
            Node {
                op: "hmac".into(),
                algorithm: "sha256".into(),
                key: Some(Operand::Node(0)),
                operands: vec![Operand::Data(msg.to_vec())],
                encoding: "hex".into(),
            },
        ]),
        "replay-other-encoding" => compute(
            "hmac",
            "sha256",
            Some("shared"),
            vec![Operand::Data(msg.to_vec())],
            "hex-upper",
        ),
        _ => hmac(msg),
    };
    let form = || {
        compute(
            "digest",
            "md5",
            None,
            vec![
                Operand::Data([msg, b"&key="].concat()),
                Operand::Secret("shared".into()),
            ],
            "hex",
        )
    };
    let (mac, form) = if mode == "replay-other-order" {
        (form(), mac())
    } else {
        (mac(), form())
    };
    // A second compute consumes an earlier secret-dependent result as ordinary data.
    let derived = compute(
        "digest",
        "sha256",
        None,
        vec![Operand::Data(if mode == "replay-derived-suffix" {
            [b"nested:", &mac[..], b"!"].concat()
        } else {
            [b"nested:", &mac[..]].concat()
        })],
        "hex",
    );
    let text = |v| String::from_utf8(v).unwrap();
    let mut header = text(mac);
    let mut derived = text(derived);
    if mode == "replay-swap-headers" {
        std::mem::swap(&mut header, &mut derived);
    }
    let mut form = form.iter().map(|b| format!("%{b:02x}")).collect::<String>();
    let mut target = format!("/lookup/{step}");
    match mode {
        "replay-marker" => header = "TEST_SIGNATURE_REGENERATED_AT_REPLAY".into(),
        "replay-numbered" => header = "TEST_SIGNATURE_REGENERATED_AT_REPLAY_1".into(),
        "replay-invalid" => target = "/..".into(),
        "replay-moved" => {
            target.push_str(&header);
            header.clear();
        }
        "replay-moved-percent" => {
            target.push_str(
                &header
                    .bytes()
                    .map(|b| format!("%{b:02x}"))
                    .collect::<String>(),
            );
            header.clear();
        }
        "replay-swapped" => std::mem::swap(&mut form, &mut header),
        "replay-dropped" => header.clear(),
        "replay-percent-header" => header = header.bytes().map(|b| format!("%{b:02x}")).collect(),
        "replay-duplicate" => header = header.repeat(2),
        "replay-encoded" => {
            header = header
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        }
        _ => (),
    }
    let (media, body) = match rsa {
        Some(sig) => (
            "application/json",
            if mode == "replay-percent-json" {
                let spelled: String = sig.iter().map(|b| format!("%{b:02X}")).collect();
                format!("{{\"signature\":\"{spelled}\"}}")
            } else {
                format!("{{\"signature\":\"{}\"}}", text(sig))
            },
        ),
        None => (
            "application/x-www-form-urlencoded",
            format!("id={id}&sign={form}"),
        ),
    };
    Request {
        transport: "http".into(),
        endpoint: "api".into(),
        method: "POST".into(),
        target,
        headers: vec![
            (
                "Authorization".into(),
                vec!["Bearer {{secret:shared}}".into()],
            ),
            ("Content-Type".into(), vec![media.into()]),
            ("x-signature".into(), vec![header]),
            ("X-Derived".into(), vec![derived]),
        ],
        body: body.into_bytes(),
    }
}
pub(super) fn payment_result(
    order: Order,
    response: Response,
    mode: &str,
) -> Result<(Payment, Extra), Failure> {
    if response.status == 403 {
        let code = if mode == "replay-guest-code" {
            String::from_utf8(response.body).unwrap()
        } else {
            "declined".into()
        };
        return Err(Failure::Rejected(code));
    }
    if response.status == 401 {
        return Err(Failure::Unknown("signature_error".into()));
    }
    let text = String::from_utf8(response.body).unwrap();
    let fields = text.split('|').collect::<Vec<_>>();
    let mut p = payment(order, fields[2].into());
    p.order_id = fields[0].into();
    p.money.amount = fields[1].into();
    p.upstream_id = Some(if mode == "replay-leak" {
        String::from_utf8(hmac(b"receipt")).unwrap()
    } else if mode == "replay-upper-lowered" {
        String::from_utf8(compute(
            "hmac",
            "sha256",
            Some("shared"),
            vec![Operand::Data(b"receipt".to_vec())],
            "hex-upper",
        ))
        .unwrap()
        .to_ascii_lowercase()
    } else if mode == "replay-receipt-upper" {
        String::from_utf8(hmac(b"receipt"))
            .unwrap()
            .to_ascii_uppercase()
    } else if mode == "replay-receipt-bytes" {
        // The final node encodes printable bytes, so the outcome can carry its raw input exactly.
        let encoded = crypto::compute(&[
            Node {
                op: "hmac".into(),
                algorithm: "sha256".into(),
                encoding: "hex".into(),
                key: Some(Operand::Secret("shared".into())),
                operands: vec![Operand::Data(b"receipt".to_vec())],
            },
            Node {
                op: "encode".into(),
                algorithm: String::new(),
                encoding: "hex".into(),
                key: None,
                operands: vec![Operand::Node(0)],
            },
        ]);
        String::from_utf8(
            encoded
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect(),
        )
        .unwrap()
    } else {
        fields[3].into()
    });
    Ok((
        p,
        Extra {
            code: None,
            state: None,
        },
    ))
}

pub(super) fn verify(raw: &callback::Inbound, mode: &str) -> Result<(), String> {
    let header = |name: &str| {
        raw.headers
            .iter()
            .find(|(k, _)| k == name)
            .and_then(|(_, vs)| vs.first())
            .map(String::as_bytes)
            .unwrap_or_default()
    };
    let valid = match mode {
        "callback-replay-hmac" => crypto::equal(&hmac(&raw.body), header("X-Signature")),
        "callback-replay-rsa" | "callback-replay-sealed" => {
            let verified = crypto::verify(
                "rsa-pkcs1-sha256",
                "verify",
                Some("a"),
                &[Operand::Data(raw.body.clone())],
                &raw.raw_query,
            );
            verified
                && (mode != "callback-replay-sealed"
                    || crypto::open(
                        "aes-256-gcm",
                        &[],
                        &Operand::Secret("shared".into()),
                        &[7; 12],
                        b"receipt",
                        &raw.body,
                    )
                    .is_ok_and(|p| p == b"order-id"))
        }
        _ => true,
    };
    valid.then_some(()).ok_or_else(|| "bad_signature".into())
}
