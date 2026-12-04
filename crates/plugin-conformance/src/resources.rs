use crate::{
    is_fault,
    probes::{Case, Observation, Run, control},
    report::{Peak, Report, ResourcePeaks, Status},
};
use anyhow::{Context, Result, bail, ensure};
use base64::prelude::*;
use plugin_host::abi::v4::Limits;
use plugin_package::{Attribute, Manifest};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Serialize)]
pub(crate) struct Probe {
    fixture: String,
    variant: String,
    outcome: String,
    category: String,
    diagnostic: Option<String>,
    response_bytes: Option<usize>,
    #[serde(flatten)]
    partial: Option<PartialMeasurement>,
    // One row per metered step in execution order.
    steps: Vec<Step>,
}
#[derive(Clone, Copy, Serialize)]
struct PartialMeasurement {
    diverged_at_request: usize,
    unmeasured_steps: usize,
}

#[derive(Serialize)]
struct Step {
    fuel: u64,
    memory_bytes: usize,
}

pub fn within_budget(fuel: u64, memory: usize, class: u64) -> bool {
    fuel <= class / 2 && memory <= Limits::MEMORY_BYTES
}
pub fn maximum(a: &Attribute) -> Result<String> {
    let n = usize::from(a.max.unwrap_or_default());
    Ok(match a.r#type.as_str() {
        "ip" => "fd00:abcd:1234:5678:9abc:def0:1234:5678".into(),
        "token" => "x".repeat(n),
        "digits" => "9".repeat(n),
        "text" => "🌐".repeat(n),
        "enum" => a
            .values
            .as_ref()
            .and_then(|v| v.iter().max_by_key(|v| v.len()))
            .context("empty enum")?
            .clone(),
        "https_url" => {
            let base = "https://x";
            ensure!(n >= base.len(), "no valid HTTPS URL at declared maximum");
            if n == base.len() {
                base.into()
            } else {
                format!("{base}/{}", "x".repeat(n - base.len() - 1))
            }
        }
        _ => bail!("unsupported attribute type"),
    })
}
pub fn outcome(a: &Value) -> &str {
    match (a["code"].as_str(), a["diagnostic"].as_str()) {
        (
            Some("upstream_unknown" | "plugin_error"),
            Some(
                "invalid_response" | "invalid_message" | "response_json" | "parse_error"
                | "malformed" | "invalid_format",
            ),
        ) => "early_parse_refusal",
        (
            Some("upstream_unknown" | "plugin_error"),
            Some("signature_error" | "invalid_signature"),
        ) => "authentication_refusal",
        (Some(code), _) => code,
        _ => a["category"].as_str().unwrap_or("invalid_outcome"),
    }
}
fn observe(
    report: &mut Report,
    case: &Case,
    variant: &str,
    o: &Observation,
    class: u64,
    response_bytes: Option<usize>,
    partial: Option<PartialMeasurement>,
) {
    let status = outcome(&o.actual);
    let mut budget_ok = true;
    for (i, &(fuel, memory)) in o.steps.iter().enumerate() {
        let peak = |value| Peak {
            fixture: case.path.clone(),
            variant: variant.into(),
            step: (i + 1) as u32,
            value,
        };
        let peaks = report.resource_peaks.get_or_insert_with(|| ResourcePeaks {
            fuel_per_step: peak(fuel),
            memory_bytes: peak(memory as u64),
        });
        if fuel > peaks.fuel_per_step.value {
            peaks.fuel_per_step = peak(fuel);
        }
        if memory as u64 > peaks.memory_bytes.value {
            peaks.memory_bytes = peak(memory as u64);
        }
        if !within_budget(fuel, memory, class) {
            budget_ok = false;
            report.issue("resources",case.name(),Status::Failed,format!("{variant} step {} consumed {fuel} fuel and {memory} memory bytes (class {class})",i+1));
        }
    }
    if matches!(o.actual["category"].as_str(), Some("unknown" | "not_sent"))
        && matches!(
            status,
            "fuel_exhausted" | "memory_limit" | "invalid_memory" | "sandbox_trap"
        )
    {
        report.issue(
            "resources",
            case.name(),
            Status::Failed,
            format!("{variant}: {status}"),
        );
    }
    let partial = partial.filter(|_| budget_ok && o.steps.iter().any(|step| step.0 > 0));
    if let Some(p) = partial {
        report.review(
            format!("/resource_probes/{}", report.resource_probes.len()),
            format!(
                "PARTIAL {} {variant} diverged_at_request={} unmeasured_steps={}",
                case.path, p.diverged_at_request, p.unmeasured_steps
            ),
        );
    }
    report.resource_probes.push(Probe {
        fixture: case.path.clone(),
        variant: variant.into(),
        outcome: status.into(),
        category: o.actual["category"].as_str().unwrap().into(),
        diagnostic: o.actual["diagnostic"].as_str().map(str::to_owned),
        response_bytes,
        partial,
        steps: o
            .steps
            .iter()
            .map(|&(fuel, memory_bytes)| Step { fuel, memory_bytes })
            .collect(),
    });
}
// A template mismatch stops in Recorder::open, before dispatch. A recorded
// connect failure has the same code, but has no baseline response at that index.
fn refused_request(base: &Observation, probe: &Observation) -> Option<usize> {
    let k = usize::try_from(probe.actual["responses"].as_u64()?).ok()?;
    let category = if k == 0 { "not_sent" } else { "unknown" };
    if probe.matched
        || probe.actual["code"] != "transport_connect"
        || probe.actual["category"] != category
        || !probe.actual["diagnostic"].is_null()
        || probe.actual["requests"] != k
        || base.actual["requests"].as_u64()? <= k as u64
    {
        return None;
    }
    base.lengths.get(k)?.as_ref()?;
    let prefix = probe.descriptors.get(..k)?;
    (probe.steps.len().checked_sub(1) == Some(k)
        && probe.descriptors.len() == probe.steps.len()
        && prefix.iter().all(Option::is_some)
        && base.descriptors.get(..k) == Some(prefix))
    .then_some(k)
}

// Consume exactly one percent/form spelling while retaining the original wire
// offsets for the token boundary check. Hex case does not affect an escape.
fn encoded_end<'a>(mut field: &'a [u8], value: &[u8], form: bool) -> Option<&'a [u8]> {
    for &expected in value {
        let (&first, rest) = field.split_first()?;
        if first == b'%' {
            let (&[hi, lo], tail) = rest.split_first_chunk::<2>()?;
            let digit = |b: u8| char::from(b).to_digit(16);
            if digit(hi)? * 16 + digit(lo)? != u32::from(expected) {
                return None;
            }
            field = tail;
        } else {
            let decoded = if form && first == b'+' { b' ' } else { first };
            if decoded != expected {
                return None;
            }
            field = rest;
        }
    }
    Some(field)
}

// JSON permits short escapes and UTF-16 escapes, including surrogate pairs.
fn json_end<'a>(mut field: &'a [u8], value: &str) -> Option<&'a [u8]> {
    for ch in value.chars() {
        if field.starts_with(br"\") {
            let len = if field.starts_with(br"\u") {
                6 * ch.len_utf16()
            } else {
                2
            };
            let (escape, rest) = field.split_at_checked(len)?;
            // Two quotes and up to two six-byte Unicode escapes.
            let mut quoted = [b'"'; 14];
            quoted[1..=len].copy_from_slice(escape);
            if serde_json::from_slice::<char>(&quoted[..len + 2]).ok()? != ch {
                return None;
            }
            field = rest;
        } else {
            if ch < ' ' || ch == '"' {
                return None;
            }
            field = field.strip_prefix(ch.encode_utf8(&mut [0; 4]).as_bytes())?;
        }
    }
    Some(field)
}

fn carries_token(field: &[u8], value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let boundary = |tail: &[u8]| tail.first().is_none_or(|b| !b.is_ascii_alphanumeric());
    let has_escape = field.contains(&b'\\');
    let bytes = value.as_bytes();
    (0..field.len()).any(|i| {
        if i > 0 && field[i - 1].is_ascii_alphanumeric() {
            return false;
        }
        let tail = &field[i..];
        tail.strip_prefix(bytes).is_some_and(boundary)
            || encoded_end(tail, bytes, false).is_some_and(boundary)
            || encoded_end(tail, bytes, true).is_some_and(boundary)
            || has_escape && json_end(tail, value).is_some_and(boundary)
    })
}

fn request_carries(request: &Value, changed_values: &[&str]) -> Result<bool> {
    let body = BASE64_STANDARD.decode(
        request["body"]
            .as_str()
            .context("missing recorded request body")?,
    )?;
    let headers = request["headers"]
        .as_object()
        .context("missing recorded headers")?;
    let mut fields = headers
        .values()
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(Value::as_str)
        .chain(request["url"].as_str())
        .map(str::as_bytes)
        .chain([body.as_slice()]);
    Ok(fields.any(|field| {
        changed_values
            .iter()
            .any(|value| carries_token(field, value))
    }))
}

fn partial_measurement(
    case: &Case,
    base: &Observation,
    probe: &Observation,
    changes: &[(String, String)],
) -> Result<Option<PartialMeasurement>> {
    if probe.matched || changes.is_empty() {
        return Ok(None);
    }
    let attrs = case.sample["input"]["attributes"]
        .as_array()
        .context("missing create attributes")?;
    let mut missing = Vec::new();
    let mut changed_values = Vec::new();
    for (name, new) in changes {
        match attrs.iter().find(|a| a["name"] == *name) {
            Some(attr) => {
                let old = attr["value"]
                    .as_str()
                    .context("invalid baseline attribute value")?;
                if old != new {
                    changed_values.push(old);
                }
            }
            None => missing.push(name.as_str()),
        }
    }
    let k = refused_request(base, probe);
    if let Some(k) = k
        && request_carries(&case.sample["exchanges"][k]["request"], &changed_values)?
    {
        let unmeasured_steps = base
            .steps
            .len()
            .checked_sub(probe.steps.len())
            .filter(|&n| n > 0)
            .context("missing baseline steps after refused request")?;
        return Ok(Some(PartialMeasurement {
            diverged_at_request: k,
            unmeasured_steps,
        }));
    }
    ensure!(
        missing.is_empty(),
        "probe diverged; record create fixtures with {} present (any value)",
        missing.join(", ")
    );
    if let Some(k) = k {
        bail!("recorded request {k} does not carry a changed attribute's baseline value");
    }
    Ok(None)
}

fn padded(sample: &Value, index: usize, materialized: usize, size: usize) -> Result<Value> {
    let mut sample = sample.clone();
    let response = &mut sample["exchanges"][index]["response"];
    let mut body =
        BASE64_STANDARD.decode(response["body"].as_str().context("missing response body")?)?;
    ensure!(
        size >= materialized,
        "recorded response already exceeds boundary"
    );
    body.resize(body.len() + size - materialized, b' ');
    response["body"] = BASE64_STANDARD.encode(body).into();
    if let Some(headers) = response["headers"].as_object_mut() {
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("content-length") {
                *v = json!([size.to_string()]);
            }
        }
    }
    Ok(sample)
}
fn attributes(sample: &Value, values: &[(String, String)]) -> Result<Value> {
    let mut sample = sample.clone();
    let attrs = sample["input"]["attributes"]
        .as_array_mut()
        .context("missing create attributes")?;
    for (name, value) in values {
        attrs.retain(|a| a["name"] != *name);
        attrs.push(json!({"name":name,"value":value}));
    }
    Ok(sample)
}

pub(crate) fn check(
    report: &mut Report,
    m: &Manifest,
    cases: &[Case],
    run: &mut Run,
) -> Result<()> {
    report.checks.insert("resources", Status::Passed);
    let class = Limits::CLASSES
        .iter()
        .find(|c| c.0 == m.resource_class)
        .unwrap()
        .1;
    let limit = m
        .max_response_bytes
        .map_or(Limits::BODY_BYTES, |n| n as usize);
    for case in cases {
        let base = match control(case, run) {
            Ok(o) => o,
            Err(e) if !is_fault(&e) => {
                report.issue("resources", case.name(), Status::Failed, e.to_string());
                continue;
            }
            Err(e) => return Err(e),
        };
        observe(report, case, "baseline", &base, class, None, None);
        if case.actual["category"] == "completed"
            && case.actual["responses"].as_u64().map(|n| n + 1) != Some(base.steps.len() as u64)
        {
            report.issue(
                "resources",
                case.name(),
                Status::Failed,
                "missing measured baseline step",
            );
        }
        let mut variant = |name: &str,
                           sample: Result<Value>,
                           boundary: Option<(usize, usize)>,
                           changes: &[(String, String)]|
         -> Result<()> {
            let check = (|| {
                let observed = run(&sample?)?;
                let partial = partial_measurement(case, &base, &observed, changes);
                observe(
                    report,
                    case,
                    name,
                    &observed,
                    class,
                    boundary.and_then(|(i, _)| observed.lengths.get(i).copied().flatten()),
                    partial.as_ref().ok().copied().flatten(),
                );
                let partial = partial?;
                if let Some((index, size)) = boundary {
                    ensure!(
                        observed.lengths.get(index) == Some(&Some(size)),
                        "materialized body missed the boundary"
                    );
                    // Strict transport matched each dispatched request. Compare the signing
                    // prefix as well, since an intentional early exit can leave later exchanges.
                    ensure!(
                        observed
                            .descriptors
                            .get(..=index)
                            .is_some_and(|prefix| prefix.iter().all(Option::is_some)
                                && Some(prefix) == base.descriptors.get(..=index)),
                        "signing trace diverged before the boundary response"
                    );
                    if size > limit {
                        ensure!(
                            observed.actual["code"] == "response_limit"
                                && observed.actual["requests"] == index + 1
                                && observed.actual["responses"] == index,
                            "host did not contain the over-limit response at the exercised exchange"
                        );
                        return Ok(());
                    }
                    ensure!(
                        observed.actual["responses"]
                            .as_u64()
                            .is_some_and(|n| n > index as u64),
                        "boundary response did not reach a guest step"
                    );
                    if !observed.matched
                        && observed.actual["responses"] == index + 1
                        && index + 1 < base.lengths.len()
                        && (observed.actual["category"] == "rejected"
                            || matches!(
                                observed.actual["code"].as_str(),
                                Some("upstream_unknown" | "plugin_error")
                            ))
                        && observed.descriptors.iter().all(Option::is_some)
                    {
                        return Ok(());
                    }
                }
                ensure!(
                    observed.matched || partial.is_some(),
                    "probe diverged from recorded transcript or descriptors"
                );
                ensure!(
                    observed.steps.iter().any(|s| s.0 > 0),
                    "input refused before guest execution"
                );
                ensure!(
                    !matches!(
                        outcome(&observed.actual),
                        "input_limit" | "attribute_invalid" | "attribute_unavailable"
                    ),
                    "input refused before boundary step"
                );
                Ok(())
            })();
            if let Err(e) = check {
                if is_fault(&e) {
                    return Err(e);
                }
                report.issue(
                    "resources",
                    case.name(),
                    Status::Failed,
                    format!("{name}: {e}"),
                );
            }
            Ok(())
        };
        for (i, length) in base.lengths.iter().enumerate() {
            if let Some(n) = length {
                for (label, size) in [("response_max", limit), ("response_over", limit + 1)] {
                    variant(
                        &format!("{label}/{i}"),
                        padded(&case.sample, i, *n, size),
                        Some((i, size)),
                        &[],
                    )?;
                }
            }
        }
        if !m.attributes.is_empty()
            && case.operation().starts_with("create_")
            && case.actual["category"] == "completed"
        {
            let values = m
                .attributes
                .iter()
                .map(|(k, a)| Ok((k.clone(), maximum(a)?)))
                .collect::<Result<Vec<_>>>();
            match values {
                Ok(values) => {
                    for pair in &values {
                        let change = std::slice::from_ref(pair);
                        variant(
                            &format!("attribute/{}", pair.0),
                            attributes(&case.sample, change),
                            None,
                            change,
                        )?;
                    }
                    variant(
                        "attributes_all",
                        attributes(&case.sample, &values),
                        None,
                        &values,
                    )?;
                }
                Err(e) => report.issue("resources", case.name(), Status::Failed, e.to_string()),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> Manifest {
        serde_json::from_value(json!({
            "code":"resource_probe","version":"1.0.0","type":"payment","abi_version":4,"abi_rc":1,
            "operations":["create_payment"],"requires":[],"resource_class":"standard","config":{},
            "attributes":{"buyer.device":{"type":"text","max":8,"required":false}},"currencies":{"USD":2},
            "payment_methods":[],"instructions":[],"endpoints":{},"secret_placements":[],"credentials":{},"critical":[],
            "build":{"builder":"test","source_commit":"uncommitted","source_tree_sha256":"0".repeat(64),
                "rust":"1.99.1","wasm_tools":"test","sdk":"test","target":"wasm32-unknown-unknown"}
        })).unwrap()
    }

    fn create() -> Case {
        Case {
            path: "create_payment.json".into(),
            sample: json!({"operation":"create_payment","name":"create_payment/success","input":{"attributes":[{"name":"buyer.device","value":"pc"}]},
                "exchanges":[{"request":{"url":"https://test.invalid/?device=pc","headers":{},"body":""},"response":{"body":""}},{"request":{"url":"https://test.invalid/?device=pc","headers":{},"body":""},"response":{"body":""}}]}),
            actual: json!({"category":"completed","requests":2,"responses":2}),
        }
    }

    fn measurement(
        case: &Case,
        m: &Manifest,
        category: &str,
        code: &str,
        k: usize,
        descriptors: &[Option<usize>],
        matched: bool,
    ) -> Value {
        let mut report = Report::new();
        let mut run = |sample: &Value| {
            let mut observation = Observation {
                actual: case.actual.clone(),
                matched: true,
                steps: vec![(10, 1024); 3],
                descriptors: vec![Some(1), Some(2), Some(2)],
                lengths: vec![Some(0); 2],
            };
            if sample["input"]["attributes"] != case.sample["input"]["attributes"] {
                observation.actual =
                    json!({"category": category, "code": code, "requests": k, "responses": k});
                observation.matched = matched;
                observation.steps.truncate(descriptors.len());
                observation.descriptors = descriptors.to_vec();
            } else {
                for (i, exchange) in sample["exchanges"].as_array().unwrap().iter().enumerate() {
                    let body = exchange["response"]["body"].as_str().unwrap();
                    let size = BASE64_STANDARD.decode(body)?.len();
                    observation.lengths[i] = Some(size);
                    if size > Limits::BODY_BYTES {
                        observation.actual = json!({"category":"unknown", "code":"response_limit",
                                "requests":i + 1, "responses":i});
                    }
                }
            }
            Ok(observation)
        };
        check(&mut report, m, std::slice::from_ref(case), &mut run).unwrap();
        serde_json::to_value(report).unwrap()
    }

    fn second_request(case: &Case) -> Value {
        measurement(
            case,
            &manifest(),
            "unknown",
            "transport_connect",
            1,
            &[Some(1), None],
            false,
        )
    }

    #[test]
    fn refused_request_must_carry_a_whole_baseline_value() {
        let mut case = create();
        case.sample["exchanges"][1]["request"] = json!({"url":"https://test.invalid/rpc1",
            "headers":{"pc":["rpc","pc1"]}, "body":BASE64_STANDARD.encode("device=rpc1")});
        let report = second_request(&case);
        assert_eq!(report["checks"]["resources"], "failed");
        assert!(
            report["resource_probes"]
                .as_array()
                .unwrap()
                .iter()
                .all(|p| p.get("diverged_at_request").is_none())
        );
    }

    #[test]
    fn absent_attribute_requires_a_recorded_create_input() {
        let mut case = create();
        case.sample["input"]["attributes"] = json!([]);
        let report = second_request(&case);
        assert_eq!(report["checks"]["resources"], "failed");
        assert!(report["findings"].as_array().unwrap().iter().any(|f| {
            let message = f["message"].as_str().unwrap();
            message.contains("buyer.device")
                && message.contains("record create fixtures")
                && message.contains("any value")
        }));
    }

    #[test]
    fn combined_probe_cannot_use_an_unchanged_attribute() {
        let mut case = create();
        case.sample["input"]["attributes"] = json!([{"name":"receipt.note","value":"pc"}]);
        let mut m = manifest();
        m.attributes.insert(
            "receipt.note".into(),
            serde_json::from_value(json!({"type":"enum","values":["pc"],"required":false}))
                .unwrap(),
        );
        let report = measurement(
            &case,
            &m,
            "unknown",
            "transport_connect",
            1,
            &[Some(1), None],
            false,
        );
        let combined = report["resource_probes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["variant"] == "attributes_all")
            .unwrap();
        assert!(combined.get("diverged_at_request").is_none());
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["message"].as_str().unwrap().contains("attributes_all"))
        );
    }

    #[test]
    fn recorded_fields_accept_encoded_attribute_tokens() {
        let mut case = create();
        for (value, request) in [
            (
                "A /z",
                json!({"url":"https://test.invalid/A%20%2fz","body":"","headers":{}}),
            ),
            (
                "A /z",
                json!({"url":"/","body":"","headers":{"Example":["other","device=A+%2Fz"]}}),
            ),
            (
                "A /z",
                json!({"url":"/","body":BASE64_STANDARD.encode(b"device=A+%2fz"),"headers":{}}),
            ),
            (
                "one\"two",
                json!({"url":"/","body":BASE64_STANDARD.encode(br#"{"device":"one\"two"}"#),"headers":{}}),
            ),
            (
                "A/🌐",
                json!({"url":"/","body":BASE64_STANDARD.encode(br#"device=\u0041\/\uD83C\uDF10"#),"headers":{}}),
            ),
        ] {
            case.sample["input"]["attributes"][0]["value"] = value.into();
            case.sample["exchanges"][1]["request"] = request;
            let report = second_request(&case);
            assert_eq!(
                report["checks"]["resources"], "passed",
                "{}",
                report["findings"]
            );
            for row in report["resource_probes"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|p| p["variant"].as_str().unwrap().starts_with("attribute"))
            {
                assert_eq!(row["diverged_at_request"], 1);
                assert_eq!(row["unmeasured_steps"], 1);
            }
        }
    }

    #[test]
    fn attribute_measurement_ends_only_at_a_strict_open_refusal() {
        let case = create();
        let m = manifest();
        let measurement = |category, code, k, prefix: &[Option<usize>], matched| {
            measurement(&case, &m, category, code, k, prefix, matched)
        };
        for (category, k, prefix) in [
            ("not_sent", 0, vec![None]),
            ("unknown", 1, vec![Some(1), None]),
        ] {
            let r = measurement(category, "transport_connect", k, &prefix, false);
            assert_eq!(r["checks"]["resources"], "passed", "{}", r["findings"]);
            for row in r["resource_probes"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|p| p["variant"].as_str().unwrap().starts_with("attribute"))
            {
                assert_eq!(row["diverged_at_request"], k);
                assert_eq!(row["unmeasured_steps"], 2 - k);
                assert_eq!(row["steps"].as_array().unwrap().len(), k + 1);
            }
        }
        for (category, code, k, prefix) in [
            ("unknown", "transport_connect", 1, vec![None, None]),
            ("unknown", "transport_connect", 1, vec![Some(0), None]),
            ("not_sent", "secret_leak", 0, vec![None]),
            ("not_sent", "input_limit", 0, vec![]),
            ("unknown", "transport_error", 1, vec![None]),
            ("completed", "transport_connect", 0, vec![None]),
            (
                "unknown",
                "transport_connect",
                2,
                vec![Some(1), Some(2), None],
            ),
        ] {
            let r = measurement(category, code, k, &prefix, false);
            assert_eq!(r["checks"]["resources"], "failed", "{category}/{code}");
            assert!(
                r["resource_probes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|p| p.get("diverged_at_request").is_none())
            );
        }
        let r = measurement(
            "completed",
            "completed",
            2,
            &[Some(1), Some(2), Some(2)],
            true,
        );
        assert_eq!(r["checks"]["resources"], "passed");
        assert!(
            r["resource_probes"]
                .as_array()
                .unwrap()
                .iter()
                .all(|p| p.get("diverged_at_request").is_none())
        );
    }
}
