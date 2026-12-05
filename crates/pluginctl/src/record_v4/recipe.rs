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
    #[serde(skip)]
    label_literals: BTreeSet<String>,
    /// Public header-selector prefixes. Like label literals, none may reveal protected material.
    #[serde(skip)]
    prefix_literals: BTreeSet<String>,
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

impl Recipe {
    pub(super) fn check_declared_values(
        &self,
        disjoint: &dyn Fn(&[u8]) -> bool,
        diag: &mut Diagnosis,
    ) -> Result<()> {
        *diag = Diagnosis::global("config");
        ensure!(self.config.values().all(|v| disjoint(v.as_bytes())));
        for (i, scenario) in self.scenarios.iter().enumerate() {
            diag.scenario = Some(i);
            ensure!(scenario.config.values().all(|v| disjoint(v.as_bytes())));
        }
        *diag = Diagnosis::global("scan");
        ensure!(self.label_literals.iter().all(|v| disjoint(v.as_bytes())));
        ensure!(self.prefix_literals.iter().all(|v| disjoint(v.as_bytes())));
        Ok(())
    }

    pub(super) fn needs_credential_reply(&self) -> bool {
        !self.public_identities.is_empty()
            || self
                .credentials
                .values()
                .any(|s| !matches!(s, Source::Env { .. }))
    }

    pub(super) fn scenario_config(
        &self,
        scenario: &Scenario,
        manifest: &Manifest,
    ) -> Result<BTreeMap<String, String>> {
        let mut config = self.config.clone();
        config.extend(scenario.config.clone());
        // Offline validation uses the declared literals. Capture reaches this
        // map only after verifying each literal against the credential reply.
        for identity in self.public_identities.values() {
            if let Some(key) = &identity.config {
                ensure!(
                    config
                        .insert(key.clone(), identity.expected.clone())
                        .is_none()
                );
            }
        }
        manifest.check_config(&config, true)?;
        Ok(config)
    }
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Source {
    Env { env: String },
    Sim { sim: String },
    SimSet { sim_set: BTreeMap<String, String> },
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
    #[serde(default)]
    pub config: BTreeMap<String, String>,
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
    pub fn mismatch(&self, actual: &Value, input: &Value) -> Option<&'static str> {
        if self.category != actual["category"] {
            return Some("category");
        }
        if actual["requests"] != self.requests || actual["responses"] != self.responses {
            return Some("count");
        }
        if actual["code"].as_str() != self.code.as_deref() {
            return Some("code");
        }
        if self.diagnostic.as_deref() != actual["diagnostic"].as_str() {
            return Some("diagnostic");
        }
        let matches = self.result.as_ref().map_or_else(
            || classified_result(&actual["result"], input),
            |r| r == &actual["result"],
        ) && self
            .payment_status
            .as_ref()
            .is_none_or(|v| actual["result"]["payment"]["status"] == *v)
            && self.binding.as_ref().is_none_or(|v| {
                actual["result"]["payment"]["binding"] == *v
                    || actual["result"]["refund"]["binding"] == *v
            });
        (!matches).then_some("result")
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
fn algorithm_suffix(name: &str) -> bool {
    name.rsplit_once(['_', '-'])
        .is_some_and(|(_, suffix)| matches!(suffix, "type" | "method" | "alg" | "algorithm"))
}
pub(super) fn algorithm_label(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    slot_field(&name) && algorithm_suffix(&name)
}

fn check_field(
    name: &str,
    value: Option<&str>,
    dynamic: bool,
    labels: &mut BTreeSet<String>,
) -> Result<()> {
    let name = name.to_ascii_lowercase();
    if !slot_field(&name) {
        return Ok(());
    }
    let text = value.ok_or(UnresolvedSlot)?;
    if algorithm_suffix(&name) {
        ensure!(
            text.len() <= 32
                && !text.trim_ascii().is_empty()
                && text.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
                && !text.contains("{{slot:")
                && !text.contains("{{identity:")
                && text.split(['-', '_', '.', ' ']).all(|part| {
                    part.bytes()
                        .filter(|b| b.is_ascii_alphanumeric() || b"+/=".contains(b))
                        .count()
                        < 16
                }),
            UnresolvedSlot
        );
        labels.insert(text.to_owned());
    } else {
        ensure!(dynamic && marked(text), UnresolvedSlot);
    }
    Ok(())
}

fn marked(s: &str) -> bool {
    s.strip_prefix("{{slot:")
        .and_then(|s| s.strip_suffix("}}"))
        .is_some_and(|tail| {
            tail.split(':')
                .next()
                .is_some_and(|id| id.parse::<usize>().is_ok())
        })
}
fn inspect_inbound(v: &Value, dynamic: bool, labels: &mut BTreeSet<String>) -> Result<()> {
    match v {
        Value::Object(o) => {
            for (k, v) in o {
                check_field(k, v.as_str(), dynamic, labels)?;
                inspect_inbound(v, dynamic, labels)?;
            }
        }
        Value::Array(a) => {
            for v in a {
                inspect_inbound(v, dynamic, labels)?;
            }
        }
        _ => (),
    }
    Ok(())
}
fn inbound_bytes(bytes: &[u8], dynamic: bool, labels: &mut BTreeSet<String>) -> Result<()> {
    if serde_json::from_slice::<Value>(bytes).is_ok_and(|v| v.is_object() || v.is_array()) {
        return inspect_inbound(
            &wire::parse_json(bytes).map_err(|_| UnresolvedSlot)?,
            dynamic,
            labels,
        );
    }
    if bytes.contains(&b'=') {
        let (fields, _) = plugin_host::form::parse_query(bytes);
        for (k, vs) in fields {
            for v in vs {
                if let Ok(name) = std::str::from_utf8(&k) {
                    check_field(name, std::str::from_utf8(&v).ok(), dynamic, labels)?;
                }
                if serde_json::from_slice::<Value>(&v).is_ok_and(|v| v.is_object() || v.is_array())
                {
                    inbound_bytes(&v, dynamic, labels)?;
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
    labels: &mut BTreeSet<String>,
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
        for v in values.as_array().unwrap() {
            // validate() verified every header marker against its slot and exact declared prefix.
            let text = v.as_str().map(|s| s.find("{{slot:").map_or(s, |i| &s[i..]));
            check_field(name, text, dynamic, labels)?;
        }
    }
    inbound_bytes(
        &BASE64_STANDARD.decode(s["body"].as_str().context("shape")?)?,
        dynamic,
        labels,
    )?;
    if callback {
        Replay::check_recording_input("route_callback", s)?;
        inbound_bytes(
            &BASE64_STANDARD.decode(s["raw_query"].as_str().context("query")?)?,
            dynamic,
            labels,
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
    diag: &mut Diagnosis,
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
    let prefixes = header_prefixes(&v);
    let mut r: Recipe = serde_json::from_value(v)?;
    r.prefix_literals = prefixes;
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
    for (name, source) in &mut r.credentials {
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
            Source::SimSet { sim_set } => {
                ensure!(
                    m.credentials[name] == "rsa-public-set" && (1..=4).contains(&sim_set.len())
                );
                // Resolve once so offline checks and capture use the same unique selectors.
                for (selector, field) in std::mem::take(sim_set) {
                    ensure!(identifier(&field));
                    let id = if let Some(reference) = selector.strip_prefix("{{identity:") {
                        let field = reference.strip_suffix("}}").context("identity selector")?;
                        r.public_identities
                            .get(field)
                            .context("undeclared identity")?
                            .expected
                            .clone()
                    } else {
                        selector
                    };
                    ensure!(
                        (1..=128).contains(&id.len())
                            && id.bytes().all(|b| b.is_ascii_graphic())
                            && sim_set.insert(id, field).is_none()
                    );
                }
                if let Some(spec) = r.credential_specs.get(name) {
                    credentials::check_set_ids(spec, sim_set.keys())?;
                }
            }
        }
    }
    diag.check = "identity";
    identity::validate(&r, m)?;
    diag.check = "config";
    buyer::inputs(&mut r, m)?;
    Replay::check_recording_specs(m, &json!(r.credential_specs))?;
    ensure!(r.shapes.len() <= 64);
    let mut schemas = BTreeMap::new();
    for (name, path) in &r.shapes {
        ensure!(identifier(name));
        let bytes = shape_file(path)?;
        let shape = plugin_package::json::object(&bytes)?;
        ensure!(named(&shape));
        // Shape files carry slot selectors too; their prefixes are recipe literals as well.
        r.prefix_literals.extend(header_prefixes(&shape));
        schemas.insert(name.clone(), shape);
        r.documents.push(bytes);
    }
    let required = Replay::recording_cases(m);
    let mut names = BTreeSet::new();
    for (scenario_index, s) in r.scenarios.iter().enumerate() {
        *diag = Diagnosis {
            scenario: Some(scenario_index),
            ..Diagnosis::global("config")
        };
        r.scenario_config(s, m)?;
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
            *diag = Diagnosis::at(scenario_index, action_index, "config");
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
                        diag.check = "shape";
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
                                &mut r.label_literals,
                            )
                            .map_err(|e| {
                                located(
                                    e,
                                    scenario_index,
                                    action_index,
                                    ShapeSite::Response {
                                        index: n,
                                        array: shape.is_array(),
                                    },
                                )
                            })?;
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
                    diag.check = "shape";
                    check_shape(
                        resolve(&w.shape, &schemas)?,
                        true,
                        m,
                        &r.credential_specs,
                        0,
                        case == "signature_error",
                        &mut r.label_literals,
                    )
                    .map_err(|e| located(e, scenario_index, action_index, ShapeSite::Callback))?;
                    continue;
                }
            };
            diag.check = "config";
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
    *diag = Diagnosis::global("config");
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

/// Every `prefix` of a header selector anywhere in the recipe document.
fn header_prefixes(v: &Value) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut stack = vec![v];
    while let Some(v) = stack.pop() {
        match v {
            Value::Object(o) => {
                if o.get("header").is_some_and(Value::is_string)
                    && let Some(prefix) = o.get("prefix").and_then(Value::as_str)
                {
                    out.insert(prefix.to_owned());
                }
                stack.extend(o.values());
            }
            Value::Array(a) => stack.extend(a),
            _ => (),
        }
    }
    out
}
