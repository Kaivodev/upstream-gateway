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
    // One row per metered step in execution order.
    steps: Vec<Step>,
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
) {
    let status = outcome(&o.actual);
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
    report.resource_probes.push(Probe {
        fixture: case.path.clone(),
        variant: variant.into(),
        outcome: status.into(),
        category: o.actual["category"].as_str().unwrap().into(),
        diagnostic: o.actual["diagnostic"].as_str().map(str::to_owned),
        response_bytes,
        steps: o
            .steps
            .iter()
            .map(|&(fuel, memory_bytes)| Step { fuel, memory_bytes })
            .collect(),
    });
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
        observe(report, case, "baseline", &base, class, None);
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
                           boundary: Option<(usize, usize)>|
         -> Result<()> {
            let check = (|| {
                let observed = run(&sample?)?;
                observe(
                    report,
                    case,
                    name,
                    &observed,
                    class,
                    boundary.and_then(|(i, _)| observed.lengths.get(i).copied().flatten()),
                );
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
                    observed.matched,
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
                        variant(
                            &format!("attribute/{}", pair.0),
                            attributes(&case.sample, std::slice::from_ref(pair)),
                            None,
                        )?;
                    }
                    variant("attributes_all", attributes(&case.sample, &values), None)?;
                }
                Err(e) => report.issue("resources", case.name(), Status::Failed, e.to_string()),
            }
        }
    }
    Ok(())
}
