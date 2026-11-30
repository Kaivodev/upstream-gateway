//! Synthetic component responses and import calls for host admission tests.
use kaivo_upstream_sdk::trade::*;

struct Probe;

fn request() -> HttpRequest {
    HttpRequest {
        method: "POST".into(),
        url: "https://example.test/query".into(),
        headers: vec![],
        body: vec![],
    }
}

fn parts_of_key() -> Vec<u8> {
    // Separate reads avoid returning an entire credential from an import.
    let mut data = host::random(16);
    data.extend(host::random(16));
    data
}

impl Trade for Probe {
    fn query_payment(c: PaymentCall) -> Step {
        let mode = host::config("mode");
        let mut r = request();
        match mode.as_str() {
            "unknown" => return unknown(None),
            "empty rejection" if !c.responses.is_empty() => return rejected(String::new()),
            "bad code" => return error("bad code"),
            "result limit" => return error(&"<".repeat(180_000)),
            "output limit" => r.url.push_str(&"<".repeat(180_000)),
            "request limit" => r.body.resize(262_145, 0),
            "request projection" => r.body = host::random(24),
            "method" => r.method = "post".into(),
            "domain" => r.url = "https://outside.test/query".into(),
            "header syntax" => r.headers.push(("X Name".into(), vec!["x".into()])),
            "forbidden header" => r.headers.push(("Connection".into(), vec!["close".into()])),
            "header limit" => r.headers.push((
                "X".into(),
                vec![String::from("{{secret:shared}}") + &"x".repeat(16360)],
            )),
            "malformed header" => r.headers.push(("X".into(), vec!["{{wrong}}".into()])),
            "open header" => r.headers.push(("X".into(), vec!["{{secret:shared".into()])),
            "unknown header" => r
                .headers
                .push(("X".into(), vec!["{{secret:other}}".into()])),
            "header bytes" | "header encoding" => r
                .headers
                .push(("X".into(), vec!["{{secret:shared}}".into()])),
            "url" => r.url = "missing-scheme".into(),
            "path" => r.url.push_str("/%xx"),
            "authority" => r.url = "https://a@example.test".into(),
            "port" => r.url = "https://example.test:65536".into(),
            "numeric" => r.url = "https://127.1".into(),
            "scheme" => r.url = "ftp://example.test".into(),
            "url space" => r.url.push(' '),
            "host syntax" => r.url = "https://EXAMPLE.test".into(),
            "loopback" => r.url = "https://127.0.0.1/query".into(),
            "wrong variant" => {
                return completed(Output::Route(RouteCallbackOutput {
                    order_id: "o".into(),
                }));
            }
            "wrong payment" => {
                return completed(Output::Payment(payment("other".into(), c.input.money)));
            }
            "invalid time" => {
                let mut p = payment(c.input.order_id, c.input.money);
                p.paid_at = Some(host::UtcTime {
                    seconds: 0,
                    nanos: 1_000_000_000,
                });
                return completed(Output::Payment(p));
            }
            "clock" => {
                host::now();
            }
            "cancel import" | "random service" | "random leak" => {
                host::random(32);
            }
            "large import" => {
                host::equal(&"<".repeat(180_000), "");
            }
            "many parts" => {
                host::sign(
                    "sha256",
                    None,
                    &(0..129)
                        .map(|_| host::Part::Data(vec![]))
                        .collect::<Vec<_>>(),
                );
            }
            "secret part" => {
                host::sign("sha256", None, &[host::Part::Secret("missing".into())]);
            }
            "parts size" => {
                host::sign(
                    "sha256",
                    None,
                    &(0..65)
                        .map(|_| host::Part::Secret("shared".into()))
                        .collect::<Vec<_>>(),
                );
            }
            "leaking part" => {
                // An unaligned prefix prevents base64 projection from matching the encoded key.
                let mut data = vec![0];
                data.extend(parts_of_key());
                host::sign("sha256", None, &[host::Part::Data(data)]);
            }
            "bad private key" => {
                host::sign("rsa-sha256", Some("private"), &[]);
            }
            "algorithm" => {
                host::sign("unavailable", None, &[]);
            }
            "verify key" | "verify service" => {
                let key = if mode == "verify key" {
                    "other"
                } else {
                    "public"
                };
                host::verify("rsa-sha256", key, &[], "");
            }
            "duplicate fields" => {
                host::log(
                    "info",
                    "event",
                    &[("x".into(), "a".into()), ("x".into(), "b".into())],
                );
            }
            "field stream" => {
                for _ in 0..2 {
                    host::log(
                        "info",
                        "event",
                        &[("x".into(), String::from_utf8(host::random(16)).unwrap())],
                    );
                }
            }
            _ => {}
        }
        Step::Request(r)
    }

    fn create_payment(c: CreateCall) -> Step {
        let mut p = payment(c.input.order_id, c.input.money);
        p.status = PaymentStatus::Pending;
        p.url = Some("https://example.test/pay".into());
        p.expires_at = Some(host::UtcTime {
            seconds: 1,
            nanos: 0,
        });
        completed(Output::Payment(p))
    }

    fn refund(c: RefundCall) -> Step {
        let mut money = c.input.money;
        let mut refund_id = c.input.refund_id;
        if host::config("mode") == "wrong refund" {
            refund_id.push('x')
        } else {
            money.amount.push('0')
        }
        completed(Output::Refund(RefundOutput {
            order_id: c.input.order_id,
            refund_id,
            upstream_refund_id: "upstream".into(),
            money,
            status: RefundStatus::Pending,
        }))
    }

    fn route_callback(_: RouteCall) -> Step {
        completed(Output::Route(RouteCallbackOutput {
            order_id: "bad id".into(),
        }))
    }

    fn verify_callback(c: CallbackCall) -> Step {
        let mode = host::config("mode");
        let mut p = CallbackOutput {
            order_id: c.input.order_id,
            event_id: "event".into(),
            upstream_id: "upstream".into(),
            money: c.input.money,
            status: PaymentStatus::Paid,
            ack: HttpResponse {
                status: 200,
                headers: vec![("Content-Type".into(), vec!["text/plain".into()])],
                body: b"success".to_vec(),
            },
        };
        match mode.as_str() {
            "wrong callback" => p.event_id.clear(),
            "callback amount" => p.money.amount.push('0'),
            "ack headers" => p.ack.headers[0].0.push(' '),
            "ack body" => p.ack.body.clear(),
            "ack leak" => p.ack.body = parts_of_key(),
            "result projection" => p.ack.body = host::random(24),
            _ => {}
        }
        completed(Output::Callback(p))
    }
}

fn payment(order_id: String, money: Money) -> PaymentOutput {
    PaymentOutput {
        order_id,
        upstream_id: "upstream".into(),
        money,
        status: PaymentStatus::Paid,
        url: None,
        qrcode: None,
        paid_at: None,
        expires_at: None,
    }
}

kaivo_upstream_sdk::export_trade!(Probe);
