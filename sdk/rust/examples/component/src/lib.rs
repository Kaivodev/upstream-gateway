//! Synthetic protocol functions used by the host integration tests.
#[allow(unused_imports)]
use kaivo_upstream_sdk as sdk;
#[allow(dead_code)]
struct Plugin;

#[cfg(feature = "query-payment")]
sdk::export_query_payment!(Plugin);
#[cfg(feature = "query-payment")]
impl sdk::query_payment::Guest for Plugin {
    fn run(
        order: sdk::types::Order,
        responses: Vec<sdk::types::Response>,
    ) -> sdk::query_payment::Step {
        use sdk::{query_payment::Step, request::http, result::*};
        if responses.is_empty() {
            let mut request = http("api", "POST", "/query");
            request.body = order.wire_id.into_bytes();
            return Step::Request(request);
        }
        #[cfg(feature = "host-crypto")]
        if sdk::services::config("mode").as_deref() == Some("digest") {
            use sdk::graph::*;
            let Some(doc) = sdk::json::object(&responses[0].body) else {
                return Step::Fail(Unknown("invalid_json".into()));
            };
            let Some(signed) = doc.pointer("/signed") else {
                return Step::Fail(Unknown("missing_signed_object".into()));
            };
            let mut graph = Graph::default();
            graph
                .digest(Hash::Sha256, vec![data(signed.raw())], Encoding::Hex)
                .unwrap();
            let mut receipt = http("api", "POST", "/receipt");
            receipt.body = graph.compute().unwrap();
            return Step::Request(receipt);
        }
        let mut p = payment(&order, PaymentStatus::Pending, PaymentBinding::None);
        #[cfg(not(feature = "host-crypto"))]
        {
            let response = &responses[0];
            let mut fields = std::str::from_utf8(&response.body).unwrap_or("").split('|');
            if response.status != 200
                || fields.next() != Some(order.wire_id.as_str())
                || fields.next() != Some(order.money.amount.as_str())
                || fields.next() != Some(order.money.currency.as_str())
                || fields.next() != Some("pending")
            {
                return Step::Fail(Unknown("invalid_response".into()));
            }
            let Some(txn) = fields
                .next()
                .filter(|s| !s.is_empty() && fields.next().is_none())
            else {
                return Step::Fail(Unknown("invalid_response".into()));
            };
            p.upstream_id = Some(txn.into());
        }
        #[cfg(feature = "host-crypto")]
        {
            use sdk::{graph::*, request::SecretName};
            p.upstream_id = Some("txn".into());
            let k = SecretName::new("shared").unwrap();
            let mut g = Graph::default();
            let mode = sdk::services::config("mode");
            if mode.as_deref() == Some("echo") {
                let plain = g
                    .open(
                        &secret(SecretName::new("other").unwrap()),
                        &[7; 12],
                        b"receipt",
                        &responses[0].body,
                    )
                    .unwrap();
                g.encode(vec![data(&plain)], Encoding::Base64).unwrap();
                p.upstream_id = Some(String::from_utf8(g.compute().unwrap()).unwrap());
            } else if mode.as_deref() == Some("rsa-verify-set") {
                if !verify(
                    Rsa::Sha256,
                    SecretName::new("verify").unwrap(),
                    None,
                    &[data(order.wire_id.as_bytes())],
                    &responses[0].body,
                ) {
                    return Step::Fail(Unknown("signature_error".into()));
                }
            } else {
                let key = g.decode(k, Decode::Hex).unwrap();
                g.hmac(
                    Hash::Sha256,
                    key,
                    vec![data(order.wire_id.as_bytes())],
                    Encoding::Hex,
                )
                .unwrap();
                if !equal(&g.compute().unwrap(), &responses[0].body) {
                    return Step::Fail(Unknown("signature_error".into()));
                }
            }
        }
        Step::Done((p, extra(None, None).unwrap()))
    }
}
#[cfg(feature = "create-payment")]
sdk::export_create_payment!(Plugin);
#[cfg(feature = "create-payment")]
impl sdk::create_payment::Guest for Plugin {
    fn run(
        input: sdk::create_payment::Input,
        _: Vec<sdk::types::Response>,
    ) -> sdk::create_payment::Step {
        use sdk::result::*;
        let mut p = payment(&input.order, PaymentStatus::Pending, PaymentBinding::None);
        let url = "https://api.example.com/pay";
        #[cfg(not(feature = "host-crypto"))]
        {
            p.instruction = Some(redirect(url));
        }
        #[cfg(feature = "host-crypto")]
        {
            use sdk::{graph::*, request::SecretName};
            let mut g = Graph::default();
            g.hmac(
                Hash::Sha256,
                secret(SecretName::new("shared").unwrap()),
                vec![data(input.order.wire_id.as_bytes())],
                Encoding::Hex,
            )
            .unwrap();
            let sig = String::from_utf8(g.compute().unwrap()).unwrap();
            let mode = sdk::services::config("mode").unwrap_or_default();
            p.instruction = Some(match mode.as_str() {
                _ if let Some(suffix) = mode.strip_prefix("redirect_suffix:") => {
                    redirect(&format!("{url}?s={sig}{suffix}"))
                }
                _ if let Some(suffix) = mode.strip_prefix("form_suffix:") => {
                    form_post(url, vec![attribute("signature", &format!("{sig}{suffix}"))])
                }
                "form" | "other_field" => form_post(
                    url,
                    vec![attribute(
                        if mode == "form" { "signature" } else { "other" },
                        &sig,
                    )],
                ),
                "field_name" => form_post(url, vec![attribute(&sig, "public")]),
                "form_target" => {
                    form_post(&format!("{url}?s={sig}"), vec![attribute("x", "public")])
                }
                mode if mode.starts_with("echo-") => {
                    let (kind, parts) = mode.split_once(':').unwrap();
                    let value = parts.replace(':', "");
                    if kind == "echo-form" {
                        form_post(url, vec![attribute("anything", &value)])
                    } else {
                        redirect(&format!("{url}?value={value}"))
                    }
                }
                "form_encoded" => {
                    let encoded: String = sig.bytes().map(|b| format!("%{b:02X}")).collect();
                    form_post(url, vec![attribute("signature", &encoded)])
                }
                "path" => redirect(&format!("{url}/{sig}")),
                "host" => redirect(&format!("https://{sig}.example.com/pay")),
                "upstream_id" => {
                    p.upstream_id = Some(sig);
                    redirect(url)
                }
                "encoded" => redirect(&format!(
                    "{url}?s={}",
                    sig.bytes().map(|b| format!("%{b:02X}")).collect::<String>()
                )),
                _ => redirect(&format!("{url}?s={sig}&again={sig}")),
            });
        }
        sdk::create_payment::Step::Done((p, extra(None, None).unwrap()))
    }
}
#[cfg(feature = "close-payment")]
sdk::export_close_payment!(Plugin);
#[cfg(feature = "close-payment")]
impl sdk::close_payment::Guest for Plugin {
    fn run(_: sdk::types::Order, _: Vec<sdk::types::Response>) -> sdk::close_payment::Step {
        sdk::close_payment::Step::Request(sdk::request::http("api", "POST", "/close"))
    }
}
#[cfg(feature = "create-refund")]
sdk::export_create_refund!(Plugin);
#[cfg(feature = "create-refund")]
impl sdk::create_refund::Guest for Plugin {
    fn run(_: sdk::create_refund::Input, _: Vec<sdk::types::Response>) -> sdk::create_refund::Step {
        sdk::create_refund::Step::Request(sdk::request::http("api", "POST", "/refund"))
    }
}
#[cfg(feature = "query-refund")]
sdk::export_query_refund!(Plugin);
#[cfg(feature = "query-refund")]
impl sdk::query_refund::Guest for Plugin {
    fn run(_: sdk::query_refund::Input, _: Vec<sdk::types::Response>) -> sdk::query_refund::Step {
        sdk::query_refund::Step::Request(sdk::request::http("api", "GET", "/refund"))
    }
}
#[cfg(feature = "callback")]
sdk::export_callback!(Plugin);
#[cfg(feature = "callback")]
impl sdk::callback::Guest for Plugin {
    fn route(_: sdk::callback::Inbound) -> Result<sdk::callback::Routing, String> {
        Ok(sdk::result::callback::route(
            vec![],
            Some(sdk::result::callback::ack("ok")),
        ))
    }
    fn verify(_: sdk::callback::Input) -> Result<sdk::callback::Verified, String> {
        Err("invalid_message".into())
    }
}
