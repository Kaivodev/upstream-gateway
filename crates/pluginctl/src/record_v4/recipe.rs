use super::*;
use plugin_host::abi::v4::replay::Replay;
use plugin_package::Manifest;
use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    version: u8,
    #[serde(skip)]
    pub documents: Vec<Vec<u8>>,
    pub role: String,
    pub account: String,
    pub endpoints: BTreeMap<String, String>,
    pub credentials: BTreeMap<String, Source>,
    #[serde(default)]
    pub credential_specs: BTreeMap<String, Value>,
    #[serde(default)]
    pub config: BTreeMap<String, String>,
    #[serde(default)]
    pub public_identities: BTreeMap<String, Identity>,
    #[serde(default)]
    pub buyer_inputs: BTreeMap<String, String>,
    #[serde(default)]
    pub shapes: BTreeMap<String, PathBuf>,
    pub scenarios: Vec<Scenario>,
}
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Source {
    Env { env: String },
    Sim { sim: String },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub expected: String,
    pub config: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub name: String,
    pub clock: Option<String>,
    pub random_seed: Option<String>,
    pub actions: Vec<Action>,
    #[serde(default)]
    pub slots: Vec<Value>,
    pub public_synthetic_state: Option<String>,
}
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Action {
    Control {
        control: Control,
    },
    Run {
        run: String,
        input: Value,
        response_shape: Option<Value>,
        expect: Expect,
    },
    Cashier {
        cashier: Cashier,
    },
    Wait {
        wait_callback: Delivery,
    },
    Route {
        route: bool,
        expect: Expect,
    },
    Verify {
        verify: Value,
        expect: Expect,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Control {
    pub method: String,
    pub path: String,
    pub json: Option<Value>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cashier {
    pub pointer: String,
    pub method: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delivery {
    pub path: String,
    pub shape: Value,
    pub ack: Ack,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ack {
    pub status: u16,
    pub body: String,
    pub content_type: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    pub category: String,
    pub requests: usize,
    pub responses: usize,
    pub code: Option<String>,
    pub diagnostic: Option<String>,
    pub result: Option<Value>,
    pub payment_status: Option<String>,
    pub binding: Option<String>,
}
impl Expect {
    pub fn matches(&self, actual: &Value, input: &Value) -> bool {
        self.category == actual["category"]
            && actual["requests"] == self.requests
            && actual["responses"] == self.responses
            && actual["code"].as_str() == self.code.as_deref()
            && self.diagnostic.as_deref() == actual["diagnostic"].as_str()
            && self.result.as_ref().map_or_else(
                || classified_result(&actual["result"], input),
                |r| r == &actual["result"],
            )
            && self
                .payment_status
                .as_ref()
                .is_none_or(|v| actual["result"]["payment"]["status"] == *v)
            && self.binding.as_ref().is_none_or(|v| {
                actual["result"]["payment"]["binding"] == *v
                    || actual["result"]["refund"]["binding"] == *v
            })
    }
}
// Counts, classifications, statuses and binding are host-validated. An abbreviated
// expectation can also carry through the order's own identifiers and amounts.
// New free-form result fields need an independent exact result declaration.
fn classified_result(result: &Value, input: &Value) -> bool {
    let order = input.get("order").unwrap_or(input);
    let Some(fields) = result.as_object() else {
        return result.is_null();
    };
    fields.iter().all(|(name, v)| match name.as_str() {
        "state" => true, // OrderStates independently checks the exact public bytes.
        "payment" | "refund" => v.as_object().is_some_and(|fields| {
            fields.iter().all(|(name, v)| match name.as_str() {
                "status" | "binding" => true,
                "references" | "facts" | "movements" if v.as_array().is_some_and(Vec::is_empty) => {
                    true
                }
                _ => [order, input, &input["refund"]]
                    .iter()
                    .any(|o| o.get(name) == Some(v)),
            })
        }),
        "subjects" => v.as_array().is_some_and(Vec::is_empty),
        _ => false,
    })
}
pub fn identifier(s: &str) -> bool {
    (1..=100).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}
fn named(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Object(o) => o.values().all(named),
        Value::Array(v) => v.iter().all(named),
        _ => true,
    }
}
// A literal shape is an independent public-data declaration. Even a reviewed
// literal cannot classify a named signature or encrypted resource as public.
fn slot_field(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.ends_with("signature")
        || name.ends_with("ciphertext")
        || name
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| {
                matches!(
                    word,
                    "signature" | "sign" | "hmac" | "mac" | "ciphertext" | "encrypted" | "sealed"
                )
            })
}
fn marked(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        s.strip_prefix("{{slot:")
            .and_then(|s| s.strip_suffix("}}"))
            .is_some_and(|tail| {
                tail.split(':')
                    .next()
                    .is_some_and(|id| id.parse::<usize>().is_ok())
            })
    })
}
fn inspect_inbound(v: &Value, dynamic: bool) -> Result<()> {
    match v {
        Value::Object(o) => {
            for (k, v) in o {
                ensure!(!slot_field(k) || dynamic && marked(v), UnresolvedSlot);
                inspect_inbound(v, dynamic)?;
            }
        }
        Value::Array(a) => {
            for v in a {
                inspect_inbound(v, dynamic)?;
            }
        }
        _ => (),
    }
    Ok(())
}
fn inbound_bytes(bytes: &[u8], dynamic: bool) -> Result<()> {
    if serde_json::from_slice::<Value>(bytes).is_ok_and(|v| v.is_object() || v.is_array()) {
        return inspect_inbound(
            &wire::parse_json(bytes).map_err(|_| UnresolvedSlot)?,
            dynamic,
        );
    }
    if bytes.contains(&b'=') {
        let (fields, _) = plugin_host::form::parse_query(bytes);
        for (k, vs) in fields {
            for v in vs {
                ensure!(
                    !std::str::from_utf8(&k).is_ok_and(slot_field)
                        || dynamic && marked(&json!(std::str::from_utf8(&v)?)),
                    UnresolvedSlot
                );
                if serde_json::from_slice::<Value>(&v).is_ok_and(|v| v.is_object() || v.is_array())
                {
                    inbound_bytes(&v, dynamic)?;
                }
            }
        }
    }
    Ok(())
}
fn check_shape(
    shape: &Value,
    callback: bool,
    m: &Manifest,
    specs: &BTreeMap<String, Value>,
    base: usize,
    negative: bool,
) -> Result<usize> {
    let count = inbound::validate(shape, m, specs, base, negative)?;
    let s = inbound::template(shape);
    let dynamic = count > 0;
    let keys: &[&str] = if callback {
        &["method", "path_suffix", "raw_query", "headers", "body"]
    } else {
        &["status", "headers", "body"]
    };
    ensure!(
        s.as_object()
            .is_some_and(|o| o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)))
    );
    ensure!(
        s["headers"]
            .as_object()
            .is_some_and(|h| h.values().all(|v| v
                .as_array()
                .is_some_and(|a| !a.is_empty() && a.iter().all(Value::is_string))))
    );
    ensure!(
        s["headers"]
            .as_object()
            .unwrap()
            .keys()
            .all(|k| plugin_host::package::token(k) && !k.bytes().any(|b| b.is_ascii_uppercase()))
    );
    for (name, values) in s["headers"].as_object().unwrap() {
        ensure!(
            !slot_field(name) || dynamic && values.as_array().unwrap().iter().all(marked),
            UnresolvedSlot
        );
    }
    inbound_bytes(
        &BASE64_STANDARD.decode(s["body"].as_str().context("shape")?)?,
        dynamic,
    )?;
    if callback {
        Replay::check_recording_input("route_callback", s)?;
        inbound_bytes(
            &BASE64_STANDARD.decode(s["raw_query"].as_str().context("query")?)?,
            dynamic,
        )?;
    } else {
        ensure!(
            s["status"]
                .as_u64()
                .is_some_and(|s| (200..=599).contains(&s))
        );
    }
    Ok(count)
}
pub fn resolve<'a>(s: &'a Value, schemas: &'a BTreeMap<String, Value>) -> Result<&'a Value> {
    if let Some(key) = s.as_str() {
        schemas.get(key).context("shape")
    } else {
        Ok(s)
    }
}
pub fn load(
    bytes: &[u8],
    mut shape_file: impl FnMut(&Path) -> Result<Vec<u8>>,
    m: &Manifest,
    role: &str,
) -> Result<(Recipe, BTreeMap<String, Value>)> {
    let v = plugin_package::json::object(bytes)?;
    ensure!(
        named(&v)
            && v["scenarios"]
                .as_array()
                .is_some_and(|a| a.iter().all(|s| s.is_object()
                    && s["actions"]
                        .as_array()
                        .is_some_and(|a| a.iter().all(Value::is_object))))
    );
    for scenario in v["scenarios"].as_array().unwrap() {
        for a in scenario["actions"].as_array().unwrap() {
            for key in [
                "control",
                "expect",
                "cashier",
                "wait_callback",
                "verify",
                "input",
            ] {
                ensure!(a.get(key).is_none_or(Value::is_object));
            }
        }
    }
    for group in ["credentials", "credential_specs", "public_identities"] {
        if let Some(map) = v.get(group) {
            ensure!(
                map.as_object()
                    .is_some_and(|o| o.values().all(Value::is_object))
            );
        }
    }
    let mut r: Recipe = serde_json::from_value(v)?;
    r.documents.push(bytes.to_vec());
    ensure!(
        r.version == 1
            && r.role == role
            && identifier(&r.account)
            && (1..=256).contains(&r.scenarios.len())
    );
    ensure!(
        r.endpoints.keys().eq(m.endpoints.keys())
            && r.endpoints.values().all(|v| v == "sim")
            && r.credentials.keys().eq(m.credentials.keys())
    );
    for source in r.credentials.values() {
        match source {
            Source::Env { env } => ensure!(
                env != "UPSTREAM_SIM_CONTROL_TOKEN"
                    && env
                        .strip_prefix("KAIVO_RECORD_")
                        .is_some_and(|name| (1..=64).contains(&name.len())
                            && name.bytes().all(|b| b.is_ascii_uppercase()
                                || b.is_ascii_digit()
                                || b == b'_'))
            ),
            Source::Sim { sim } => ensure!(identifier(sim)),
        }
    }
    identity::validate(&r, m)?;
    buyer::inputs(&mut r, m)?;
    Replay::check_recording_specs(m, &json!(r.credential_specs))?;
    ensure!(r.shapes.len() <= 64);
    let mut schemas = BTreeMap::new();
    for (name, path) in &r.shapes {
        ensure!(identifier(name));
        let bytes = shape_file(path)?;
        let shape = plugin_package::json::object(&bytes)?;
        ensure!(named(&shape));
        schemas.insert(name.clone(), shape);
        r.documents.push(bytes);
    }
    let required = Replay::recording_cases(m);
    let mut names = BTreeSet::new();
    for (scenario_index, s) in r.scenarios.iter().enumerate() {
        ensure!(s.slots.is_empty(), UnresolvedSlot);
        let (op, case) = s.name.split_once('/').context("scenario")?;
        ensure!(
            names.insert(s.name.clone())
                && required.contains_key(op)
                && (1..=64).contains(&case.len())
                && case
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        );
        ensure!(
            (1..=64).contains(&s.actions.len())
                && s.clock
                    .as_ref()
                    .is_none_or(|t| t.ends_with('Z') && plugin_host::time::parse(t).is_some())
                && s.random_seed
                    .as_ref()
                    .is_none_or(|t| BASE64_STANDARD.decode(t).is_ok_and(|b| b.len() == 32))
        );
        if let Some(state) = &s.public_synthetic_state {
            ensure!(
                r.role == "trade"
                    && m.state.is_some()
                    && BASE64_STANDARD.decode(state)?.len() <= 4096
            );
        }
        let mut last = None;
        for (action_index, a) in s.actions.iter().enumerate() {
            let (operation, e) = match a {
                Action::Control { control: c } => {
                    let route = c.path.strip_prefix("/__test/").context("control")?;
                    let parts: Vec<_> = route.split('/').collect();
                    ensure!(
                        matches!(c.method.as_str(), "GET" | "POST" | "PUT" | "DELETE")
                            && parts.iter().all(|p| identifier(p))
                            && parts.first() != Some(&"credentials")
                    );
                    continue;
                }
                Action::Run {
                    run,
                    input,
                    response_shape,
                    expect,
                } => {
                    ensure!(
                        !run.ends_with("_callback")
                            && required.contains_key(run.as_str())
                            && input.is_object()
                    );
                    ensure!(
                        expect.responses == 0 || response_shape.is_some(),
                        UnresolvedSlot
                    );
                    if let Some(url) = input.get("callback_url") {
                        let path = url
                            .as_str()
                            .and_then(|u| u.strip_prefix("{{callback}}"))
                            .context("callback URL")?;
                        super::http::business_path(path)?;
                        ensure!(
                            path == "/callback"
                                || path.starts_with("/callback/")
                                || path.starts_with("/callback?")
                        );
                    }
                    Replay::check_recording_input(run, input)?;
                    if let Some(v) = response_shape {
                        let shape = resolve(v, &schemas)?;
                        let list = shape
                            .as_array()
                            .map(Vec::as_slice)
                            .unwrap_or(std::slice::from_ref(shape));
                        ensure!((1..=4).contains(&list.len()));
                        let mut base = 0;
                        for (n, spec) in list.iter().enumerate() {
                            base += check_shape(
                                spec,
                                false,
                                m,
                                &r.credential_specs,
                                base,
                                expect.category != "completed",
                            )
                            .map_err(|e| located(e, scenario_index, action_index, Some(n)))?;
                        }
                    }
                    (run.as_str(), expect)
                }
                Action::Route { route, expect } => {
                    ensure!(*route);
                    ("route_callback", expect)
                }
                Action::Verify { verify, expect } => {
                    let mut input = verify.clone();
                    ensure!(input.is_object() && input.get("raw").is_none());
                    if m.callback.as_ref().is_some_and(|c| c.routing == "content") {
                        ensure!(input.get("subject").is_none());
                        input["subject"] = json!({"kind":"order"});
                    }
                    input["raw"] = json!({"method":"POST","path_suffix":"","raw_query":"","headers":{},"body":""});
                    Replay::check_recording_input("verify_callback", &input)?;
                    ("verify_callback", expect)
                }
                Action::Cashier { cashier: c } => {
                    ensure!(
                        c.pointer.starts_with('/') && matches!(c.method.as_str(), "GET" | "POST")
                    );
                    continue;
                }
                Action::Wait { wait_callback: w } => {
                    ensure!(
                        super::http::business_path(&w.path).is_ok()
                            && (200..=299).contains(&w.ack.status)
                    );
                    check_shape(
                        resolve(&w.shape, &schemas)?,
                        true,
                        m,
                        &r.credential_specs,
                        0,
                        case == "signature_error",
                    )
                    .map_err(|e| located(e, scenario_index, action_index, None))?;
                    continue;
                }
            };
            ensure!(
                required.contains_key(operation)
                    && matches!(
                        e.category.as_str(),
                        "not_sent" | "unknown" | "rejected" | "completed"
                    )
                    && e.requests <= 4
                    && e.responses <= e.requests
                    && (e.category != "not_sent" || e.requests == 0)
            );
            if let Some(result) = &e.result {
                ensure!(e.category == "completed");
                Replay::check_recording_result(operation, result)?;
            }
            ensure!(!operation.ends_with("_callback") || e.requests == 0);
            last = Some((operation, e));
        }
        let (last, e) = last.context("missing operation")?;
        ensure!(last == op);
        ensure!(match case {
            "success" => e.category == "completed",
            "rejected" => e.category == "rejected" && e.responses > 0,
            "timeout" => e.category == "unknown" && e.requests > 0,
            "signature_error" if op == "verify_callback" =>
                e.category == "rejected" && e.code.as_deref() == Some("callback_invalid"),
            "signature_error" => e.category != "completed",
            "amount_mismatch" =>
                e.code.as_deref() == Some("amount_mismatch")
                    && e.category
                        == if op == "verify_callback" {
                            "not_sent"
                        } else {
                            "unknown"
                        },
            "malformed" =>
                e.category != "completed"
                    || e.result
                        .as_ref()
                        .is_some_and(|r| r["subjects"].as_array().is_some_and(Vec::is_empty)),
            _ => true,
        });
    }
    for (op, cases) in required {
        for case in cases {
            ensure!(names.contains(&format!("{op}/{case}")));
        }
    }
    Ok((r, schemas))
}

#[test]
fn abbreviated_outcomes_require_public_reference_provenance() {
    let canary = "personal-synthetic-reference";
    let order =
        json!({"order":{"order_id":"public","references":[{"name":"ref","value":"approved"}]}});
    let reference = |value: &str| json!({"payment":{"order_id":"public","references":[{"name":"ref","value":value}]}});
    assert!(classified_result(&reference("approved"), &order));
    assert!(!classified_result(&reference(canary), &order));
}
