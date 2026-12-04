//! Route evidence comes from the request templates and signature descriptors
//! matched by strict replay. Expanded wire bytes never enter this report.
use crate::{
    declarations::{Route, Scope, Selector, Usage},
    probes::Case,
    report::{Report, Status},
};
use anyhow::{Context, Result, ensure};
use base64::prelude::*;
use percent_encoding::percent_decode_str;
use plugin_package::{Identifier, Identifiers, Manifest, json::object};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub fn query_exports(ops: &[String]) -> bool {
    ops.iter().any(|o| o == "query_payment")
        && ops
            .iter()
            .all(|o| matches!(o.as_str(), "query_payment" | "query_refund"))
}
fn decode(s: &str) -> Option<String> {
    percent_decode_str(&s.replace('+', " "))
        .decode_utf8()
        .ok()
        .map(|s| s.into_owned())
}
fn selected(selector: &Selector, request: &Value, body: &[u8]) -> Option<String> {
    let scalar = |v: &Value| match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(_) | Value::Bool(_) => Some(v.to_string()),
        _ => None,
    };
    match selector {
        Selector::Json { pointer } => scalar(object(body).ok()?.pointer(pointer)?),
        Selector::Header { name, occurrence } => {
            let headers = request["headers"].as_object()?;
            Some(
                headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))?
                    .1
                    .get(*occurrence as usize)?
                    .as_str()?
                    .into(),
            )
        }
        Selector::Delimited { delimiter, index } => Some(
            std::str::from_utf8(body)
                .ok()?
                .split(delimiter)
                .nth(*index as usize)?
                .into(),
        ),
        Selector::Query {
            name,
            occurrence,
            pointer,
        }
        | Selector::Form {
            name,
            occurrence,
            pointer,
        } => {
            let fields = if matches!(selector, Selector::Form { .. }) {
                let content = request["headers"]
                    .as_object()?
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))?
                    .1
                    .get(0)?
                    .as_str()?;
                if !content
                    .split(';')
                    .next()?
                    .trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
                {
                    return None;
                }
                std::str::from_utf8(body).ok()?
            } else {
                request["url"].as_str()?.split_once('?')?.1
            };
            let val = fields
                .split('&')
                .filter_map(|f| {
                    let (k, v) = f.split_once('=').unwrap_or((f, ""));
                    (decode(k)?.as_str() == name).then_some(v)
                })
                .nth(*occurrence as usize)?;
            let value = decode(val)?;
            match pointer {
                Some(p) => scalar(object(value.as_bytes()).ok()?.pointer(p)?),
                None => Some(value),
            }
        }
    }
}

fn descriptor_uses(node: &Value, prior: &[BTreeSet<String>], names: &mut BTreeSet<String>) {
    match node {
        Value::Object(m) => {
            if let Some(s) = m.get("secret").and_then(Value::as_str) {
                names.insert(s.into());
            }
            if let Some(i) = m
                .get("value")
                .and_then(Value::as_u64)
                .and_then(|n| n.checked_sub(1))
                .and_then(|n| prior.get(n as usize))
            {
                names.extend(i.iter().cloned());
            }
            for v in m.values() {
                descriptor_uses(v, prior, names);
            }
        }
        Value::Array(a) => {
            for v in a {
                descriptor_uses(v, prior, names);
            }
        }
        _ => (),
    }
}
type Credentials = BTreeSet<(String, &'static str)>;
fn used(f: &Value, request: &Value, body: &[u8]) -> Result<Credentials> {
    let mut descriptors = vec![];
    for d in f["signatures"].as_array().into_iter().flatten() {
        let mut names = BTreeSet::new();
        descriptor_uses(d, &descriptors, &mut names);
        descriptors.push(names);
    }
    let mut fields = vec![
        request["url"].as_str().context("request URL")?.as_bytes(),
        body,
    ];
    for (k, v) in request["headers"].as_object().context("request headers")? {
        fields.push(k.as_bytes());
        fields.extend(
            v.as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::as_bytes)),
        );
    }
    let mut uses = Credentials::new();
    for field in fields {
        let text = String::from_utf8_lossy(field);
        let decoded = percent_decode_str(&text).decode_utf8_lossy();
        for tail in decoded.split("{{secret:").skip(1) {
            let (name, _) = tail
                .split_once("}}")
                .context("incomplete credential marker")?;
            uses.insert((name.into(), "placement"));
        }
        for tail in text.split("TEST_SIGNATURE_REGENERATED_AT_REPLAY_").skip(1) {
            let number = tail.bytes().take_while(u8::is_ascii_digit).count();
            let index = tail[..number]
                .parse::<usize>()?
                .checked_sub(1)
                .context("invalid descriptor index")?;
            let names = descriptors
                .get(index)
                .context("missing signing descriptor")?;
            ensure!(!names.is_empty(), "unclassified signing credential");
            uses.extend(names.iter().map(|n| (n.clone(), "signing")));
        }
    }
    Ok(uses)
}
fn endpoint<'a>(endpoints: &'a Value, fixture: &Value, url: &'a str) -> Result<(&'a str, &'a str)> {
    let mut matches = endpoints
        .as_object()
        .context("missing endpoints")?
        .iter()
        .filter_map(|(name, e)| {
            let base = e["fixed"]
                .as_str()
                .or_else(|| fixture["config"].get(e["config"].as_str()?)?.as_str())?;
            let path = url
                .split('?')
                .next()?
                .strip_prefix(base.trim_end_matches('/'))?;
            path.starts_with('/').then_some((name.as_str(), path))
        });
    let matched = matches
        .next()
        .context("request does not match an endpoint")?;
    ensure!(matches.next().is_none(), "ambiguous request endpoint");
    Ok(matched)
}
// Mirror ABI v4 identifiers::wire for fixture inputs. The host keeps that mapper private.
fn wire_id(id: &Value, rule: Option<&Identifier>, config: &Value) -> Option<String> {
    let id = id.as_str()?;
    let token = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
    let mapping = rule.map_or("identity", |r| r.mapping.as_str());
    let mapped = if mapping == "identity" {
        if !(1..=100).contains(&id.len()) || !id.bytes().all(token) {
            return None;
        }
        id.to_owned()
    } else {
        if id.len() != 36
            || !id.bytes().enumerate().all(|(i, b)| match i {
                8 | 13 | 18 | 23 => b == b'-',
                _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
            })
        {
            return None;
        }
        let hex = id.replace('-', "");
        let mut n = u128::from_str_radix(&hex, 16).ok()?;
        match mapping {
            "strip_hyphens" => hex,
            "hex_upper" => hex.to_ascii_uppercase(),
            "decimal" => format!("{n:039}"),
            "base36" => {
                let mut digits = [b'0'; 25];
                for digit in digits.iter_mut().rev() {
                    *digit = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"[(n % 36) as usize];
                    n /= 36;
                }
                String::from_utf8(digits.to_vec()).ok()?
            }
            _ => return None,
        }
    };
    let Some(rule) = rule else {
        return Some(mapped);
    };
    let prefix = match &rule.prefix {
        None => "",
        Some(key) => config.get(key)?.as_str()?,
    };
    let wire = format!("{prefix}{mapped}");
    (wire.len() <= usize::from(rule.max_length)
        && wire.bytes().all(|b| match rule.charset.as_str() {
            "digits" => b.is_ascii_digit(),
            "alnum" => b.is_ascii_alphanumeric(),
            "alnum_upper" => b.is_ascii_uppercase() || b.is_ascii_digit(),
            "token" => token(b),
            "visible" => b.is_ascii_graphic(),
            _ => false,
        }))
    .then_some(wire)
}

struct WireIds {
    order: Option<String>,
    refund: Option<String>,
}

impl WireIds {
    fn from_fixture(identifiers: Option<&Identifiers>, fixture: &Value) -> Self {
        let input = &fixture["input"];
        let config = &fixture["config"];
        Self {
            order: wire_id(
                &input.get("order").unwrap_or(input)["order_id"],
                identifiers.and_then(|i| i.order.as_ref()),
                config,
            ),
            refund: wire_id(
                &input["refund_id"],
                identifiers.and_then(|i| i.refund.as_ref()),
                config,
            ),
        }
    }

    fn matches(&self, template: &str, path: &str) -> bool {
        template
            .split('/')
            .map(|segment| match segment {
                "{order_wire_id}" => self.order.as_deref(),
                "{refund_wire_id}" => self.refund.as_deref(),
                literal => Some(literal),
            })
            .eq(path.split('/').map(Some))
    }
}

pub fn classify(
    endpoints: &Value,
    fixture: &Value,
    request: &Value,
    routes: &[Route],
) -> Result<()> {
    classify_with_identifiers(endpoints, None, fixture, request, routes)
}

pub(crate) fn classify_with_identifiers(
    endpoints: &Value,
    identifiers: Option<&Identifiers>,
    fixture: &Value,
    request: &Value,
    routes: &[Route],
) -> Result<()> {
    let body = BASE64_STANDARD.decode(request["body"].as_str().context("request body")?)?;
    let (endpoint, path) = endpoint(
        endpoints,
        fixture,
        request["url"].as_str().context("request URL")?,
    )?;
    let uses = used(fixture, request, &body)?;
    match_routes(
        endpoint,
        path,
        request,
        &body,
        &uses,
        routes,
        &WireIds::from_fixture(identifiers, fixture),
    )
    .map(|_| ())
}

fn match_routes<'a>(
    endpoint: &str,
    path: &str,
    request: &Value,
    body: &[u8],
    uses: &Credentials,
    routes: &'a [Route],
    ids: &WireIds,
) -> Result<Vec<&'a Route>> {
    let candidates = routes.iter().filter(|r| {
        r.endpoint == endpoint && r.method == request["method"] && ids.matches(&r.path, path)
    });
    let multiplexed = candidates.clone().any(|r| r.action.is_some());
    let rows = candidates
        .filter(|r| match &r.action {
            Some(a) => selected(&a.selector, request, body).as_deref() == Some(&a.value),
            None => !multiplexed,
        })
        .collect::<Vec<_>>();
    ensure!(!rows.is_empty(), "request has no matching declared route");
    let mut declared = Credentials::new();
    for row in &rows {
        ensure!(
            row.authority == Scope::ReadOnly,
            "route is money-moving or unclassified"
        );
        if let Some(credential) = &row.credential {
            declared.insert((
                credential.clone(),
                match row.usage {
                    Usage::Placement => "placement",
                    Usage::Signing => "signing",
                    Usage::None => unreachable!(),
                },
            ));
        }
    }
    ensure!(
        *uses == declared,
        "observed credential use differs from declared route"
    );
    Ok(rows)
}

pub(crate) fn declared_access(
    m: &Manifest,
    decl: Option<&crate::declarations::Declarations>,
) -> Option<Value> {
    if m.r#type != "verification" {
        return None;
    }
    let authority = m
        .credentials
        .keys()
        .map(|name| {
            decl.and_then(|d| {
                d.credential_authority
                    .iter()
                    .find(|a| &a.credential == name)
            })
            .map(|a| json!(a))
            .unwrap_or_else(
                || json!({"credential":name,"scope":"unknown","evidence":null,"exception":null}),
            )
        })
        .collect::<Vec<_>>();
    Some(json!({"calls":[],"credential_authority":authority}))
}

pub(crate) fn check(report: &mut Report, m: &Manifest, cases: &[Case]) -> Result<()> {
    if m.r#type != "verification" {
        report
            .checks
            .insert("verification_only", Status::NotApplicable);
        return Ok(());
    }
    report.checks.insert("verification_only", Status::Passed);
    if !query_exports(&m.operations) {
        report.issue(
            "verification_only",
            "exports",
            Status::Failed,
            "requires query_payment and permits only optional query_refund",
        );
    }
    let endpoints = serde_json::to_value(&m.endpoints)?;
    let mut calls = vec![];
    let mut errors = vec![];
    let decl = report.declarations.as_ref();
    let routes = decl.map_or(&[][..], |d| d.routes.as_slice());
    for case in cases {
        let ids = WireIds::from_fixture(m.identifiers.as_ref(), &case.sample);
        if case.sample["unplaced_signatures"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
        {
            errors.push((
                case.name(),
                "unplaced signing evidence cannot be attributed to a request".into(),
            ));
        }
        for (index, x) in case.sample["exchanges"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            let req = &x["request"];
            let body = BASE64_STANDARD.decode(req["body"].as_str().unwrap_or_default())?;
            let target = endpoint(
                &endpoints,
                &case.sample,
                req["url"].as_str().unwrap_or_default(),
            )
            .ok();
            let usage = used(&case.sample, req, &body);
            let checked = (|| {
                let (name, path) = target.context("request does not identify a unique endpoint")?;
                match_routes(
                    name,
                    path,
                    req,
                    &body,
                    usage.as_ref().map_err(|e| anyhow::anyhow!("{e}"))?,
                    routes,
                    &ids,
                )
            })();
            let actions: Vec<_> = checked
                .as_ref()
                .into_iter()
                .flatten()
                .filter_map(|r| r.action.as_ref())
                .collect();
            let credentials = usage.as_ref().ok().map(|names| {
                names
                    .iter()
                    .map(|(c, u)| json!({"credential":c,"use":u}))
                    .collect::<Vec<_>>()
            });
            calls.push(json!({
                "fixture":case.path,"exchange":index,"method":req["method"],"endpoint":target.map(|t|t.0),"path":target.map(|t|t.1),
                "dispatched":x["error"]!="connect","credential_use":credentials,"matched_actions":actions,"classified":checked.is_ok()
            }));
            if let Err(e) = checked {
                errors.push((case.name(), format!("exchange {index}: {e}")));
            }
        }
    }
    report
        .verification_access
        .as_mut()
        .expect("verification structure checked")["calls"] = Value::Array(calls);
    for (name, e) in errors {
        report.issue("verification_only", name, Status::Failed, e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Read the recorded WeChat role at run time: the host workspace does not build against
    // plugins/, only its tests read a checkout.
    fn wechat(path: &str) -> String {
        let role =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/wechat-v3/verify");
        std::fs::read_to_string(role.join(path)).unwrap()
    }

    #[test]
    fn query_routes_bind_the_exercised_mapped_order_and_refund() {
        let mut source: Value = serde_json::from_str(&wechat("manifest.json")).unwrap();
        source["build"] = json!({"builder":"test","sdk":"test","rust":"1.99.1","wasm_tools":"test",
            "target":"wasm32-unknown-unknown","source_commit":"uncommitted","source_tree_sha256":"0".repeat(64)});
        let manifest: Manifest = serde_json::from_value(source).unwrap();
        for (fixture, template) in [
            (
                "fixtures/query_payment_success.json",
                "/v3/pay/transactions/out-trade-no/{order_wire_id}",
            ),
            (
                "fixtures/query_refund_success.json",
                "/v3/refund/domestic/refunds/{refund_wire_id}",
            ),
        ] {
            let sample: Value = serde_json::from_str(&wechat(fixture)).unwrap();
            let mut case = Case {
                path: sample["name"].as_str().unwrap().into(),
                actual: sample["expected"].clone(),
                sample,
            };
            let declaration = json!({"schema":"kaivo.plugin.declarations.v1","routes":[{
                "endpoint":"api","method":"GET","path":template,"use":"signing",
                "authority":"read_only","credential":"query_private_key"}]});
            let mut report = Report::new();
            report.declarations = Some(
                crate::declarations::parse(&serde_json::to_vec(&declaration).unwrap()).unwrap(),
            );
            report.verification_access = declared_access(&manifest, report.declarations.as_ref());
            for matching_subject in [true, false] {
                if !matching_subject {
                    let key = if case.operation() == "query_payment" {
                        "order_id"
                    } else {
                        "refund_id"
                    };
                    case.sample["input"][key] = "00000000-0000-0000-0000-000000000024".into();
                }
                check(&mut report, &manifest, std::slice::from_ref(&case)).unwrap();
                let calls = &report.verification_access.as_ref().unwrap()["calls"];
                assert_eq!(calls[0]["classified"], matching_subject, "{template}");
            }
        }
    }

    #[test]
    fn uuid_wire_mappings_use_the_configured_prefix_width_and_charset() {
        let id = json!("00000000-0000-0000-0000-0000000000ab");
        for (mapping, mapped) in [
            ("strip_hyphens", "000000000000000000000000000000ab"),
            ("hex_upper", "000000000000000000000000000000AB"),
            ("base36", "000000000000000000000004R"),
            ("decimal", "000000000000000000000000000000000000171"),
        ] {
            let mut rule: Identifier = serde_json::from_value(json!({
                "mapping":mapping, "prefix":"merchant_prefix", "charset":"alnum", "max_length":64
            }))
            .unwrap();
            let config = json!({"merchant_prefix":"P"});
            assert_eq!(
                wire_id(&id, Some(&rule), &config),
                Some(format!("P{mapped}"))
            );
            assert!(wire_id(&id, Some(&rule), &json!({})).is_none());
            assert!(
                wire_id(
                    &json!("00000000-0000-0000-0000-0000000000AB"),
                    Some(&rule),
                    &config
                )
                .is_none()
            );
            rule.charset = "digits".into();
            assert!(wire_id(&id, Some(&rule), &config).is_none());
            rule.charset = "alnum".into();
            rule.max_length = 2;
            assert!(wire_id(&id, Some(&rule), &config).is_none());
        }
    }
}
