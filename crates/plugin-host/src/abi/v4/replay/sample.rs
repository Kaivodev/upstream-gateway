use super::*;
use codec::Codec;
use serde::Deserialize;
use zeroize::Zeroizing;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Sample {
    pub name: String,
    source: String,
    pub operation: String,
    pub time: String,
    pub random_seed: String,
    pub config: Config,
    #[serde(default)]
    pub credentials: keys::Specs,
    #[serde(default)]
    pub slots: Vec<slots::Slot>,
    #[serde(skip)]
    pub signatures: Vec<signature::Descriptor>,
    #[serde(default)]
    unplaced_signatures: Vec<usize>,
    pub input: Value,
    pub exchanges: Vec<Exchange>,
    pub expected: Expected,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Exchange {
    #[serde(deserialize_with = "recorded_request")]
    pub request: crate::types::HttpRequest,
    pub response: Option<Value>,
    pub error: Option<String>,
}
fn recorded_request<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<crate::types::HttpRequest, D::Error> {
    crate::types::HttpRequest::read(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
}

#[derive(Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Expected {
    pub category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
    pub requests: usize,
    pub responses: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
}

fn visit(v: &Value, check: &impl Fn(&str) -> bool) -> bool {
    match v {
        Value::Null => false,
        Value::Object(o) => o.iter().all(|(k, v)| check(k) && visit(v, check)),
        Value::Array(a) => a.iter().all(|v| visit(v, check)),
        Value::String(s) => check(s),
        _ => true,
    }
}
pub(super) fn operations(m: &Manifest) -> BTreeMap<&str, &'static [&'static str]> {
    let mut ops = BTreeMap::new();
    for op in &m.operations {
        let scenarios: &[&str] = match op.as_str() {
            "callback" => {
                if m.callback.as_ref().is_some_and(|c| c.routing == "content") {
                    ops.insert("route_callback", &["success", "malformed"][..]);
                }
                // Some notices name an order and no amount.
                ops.insert("verify_callback", &["success", "signature_error"][..]);
                continue;
            }
            "create_payment"
                if m.offline_operations
                    .as_ref()
                    .is_some_and(|v| v.contains(op)) =>
            {
                &["success"]
            }
            // Some upstreams answer these without an amount.
            "create_payment" | "create_refund" => {
                &["success", "rejected", "timeout", "signature_error"]
            }
            "close_payment" => &["success", "rejected", "timeout"],
            _ => &[
                "success",
                "rejected",
                "timeout",
                "signature_error",
                "amount_mismatch",
            ],
        };
        ops.insert(op.as_str(), scenarios);
    }
    ops
}

impl Sample {
    pub fn parse(raw: &[u8], m: &Manifest) -> Result<Self> {
        let mut v = plugin_package::json::object(raw)?;
        ensure!(raw == canonical(&v), "noncanonical sample");
        ensure!(
            v["expected"].is_object()
                && v["exchanges"]
                    .as_array()
                    .is_some_and(|a| a.iter().all(Value::is_object))
                && v.get("credentials").is_none_or(|c| c
                    .as_object()
                    .is_some_and(|o| o.values().all(Value::is_object))),
            "expected named members"
        );
        ensure!(
            visit(&v, &|s| !has_reflection_marker(s.as_bytes())
                && !BASE64_STANDARD
                    .decode(s)
                    .is_ok_and(|b| has_reflection_marker(&b))),
            "null member or reserved replay marker"
        );
        let entries = v
            .as_object_mut()
            .unwrap()
            .remove("signatures")
            .context("missing signatures")?;
        let mut f: Self = serde_json::from_value(v.clone())
            .map_err(|_| anyhow::anyhow!("invalid sample members"))?;
        for (index, entry) in entries
            .as_array()
            .context("expected signatures array")?
            .iter()
            .enumerate()
        {
            ensure!(visit(entry, &|_| true), "null signature member");
            f.signatures
                .push(signature::Descriptor::read(entry, m, index)?);
        }
        ensure!(
            operations(m).contains_key(f.operation.as_str()),
            "undeclared operation"
        );
        ensure!(!f.source.is_empty(), "empty sample source");
        types::UtcTime::read(&json!(f.time))?;
        ensure!(
            BASE64_STANDARD.decode(&f.random_seed)?.len() == 32,
            "invalid seed"
        );
        m.check_config(&f.config, true)?;
        keys::validate(m, &f.credentials)?;
        let mut used = vec![false; f.slots.len()];
        let mut sizes = Vec::new();
        let mut total = 0;
        let mut remaining_input = SLOT_BYTES;
        let mut fixed = Vec::new();
        let mut preview = Vec::new();
        for slot in &f.slots {
            let size = slot.validate(m, &f.credentials, &sizes, &mut used, &mut remaining_input)?;
            total += size;
            ensure!(total <= SLOT_BYTES, "slot output limit");
            sizes.push(size);
            let known = slot.fixed(&fixed);
            preview.push(if known {
                slot.compute(&keys::Keys::default(), &preview)?
            } else {
                Zeroizing::new(Vec::new())
            });
            fixed.push(known);
        }
        codec::input(&f.operation, &f.input)?;
        for x in &f.exchanges {
            if let Some(r) = &x.response {
                types::Response::read(r)?;
            }
        }
        // Remove only the permitted occurrences before checking the rest of the document.
        expand(&f.operation, &mut v, |i, mode, text| {
            *used.get_mut(i).context("unknown slot")? = true;
            if fixed[i] {
                return Ok(Placement::Known(&preview[i]));
            }
            ensure!(
                !f.slots[i].raw() || mode == "query" || !text && mode != "json",
                "binary generated slot in text"
            );
            // Reserve the longest query spelling before fresh entropy exists.
            Ok(Placement::Reserved(
                sizes[i] * if mode == "query" { 3 } else { 1 },
            ))
        })?;
        ensure!(used.iter().all(|n| *n), "unused slot");
        ensure!(
            visit(&v, &|s| !contains_marker(s.as_bytes())
                && !BASE64_STANDARD
                    .decode(s)
                    .is_ok_and(|b| contains_marker(&b))),
            "null member or misplaced slot marker"
        );
        for x in &f.exchanges {
            match (&x.response, x.error.as_deref()) {
                (Some(_), None) => (),
                (None, Some("connect" | "no_response" | "transport")) => (),
                _ => bail!("invalid recorded exchange"),
            }
        }
        let (op, scenario) = f.name.split_once('/').context("invalid sample name")?;
        ensure!(
            op == f.operation
                && (1..=64).contains(&scenario.len())
                && scenario
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "invalid sample name"
        );
        let e = &mut f.expected;
        let completed = e.category == "completed";
        ensure!(
            matches!(
                e.category.as_str(),
                "completed" | "rejected" | "unknown" | "not_sent"
            ) && completed == e.result.is_some()
                && e.responses <= e.requests
                && e.requests <= 4
                && (e.category != "not_sent" || e.requests == 0)
                && (!op.ends_with("_callback") || e.requests == 0 && f.exchanges.is_empty()),
            "inconsistent expected outcome"
        );
        if let Some(r) = &mut e.result {
            *r = codec::result(op, r)?;
        }
        ensure!(
            match scenario {
                "success" => completed,
                "rejected" => e.category == "rejected" && e.responses > 0,
                "timeout" => e.category == "unknown" && e.requests > 0,
                "signature_error" if op == "verify_callback" =>
                    e.category == "rejected" && e.code.as_deref() == Some("callback_invalid"),
                "signature_error" => !completed,
                "amount_mismatch" =>
                    e.code.as_deref() == Some("amount_mismatch")
                        && e.category
                            == if op == "verify_callback" {
                                "not_sent"
                            } else {
                                "unknown"
                            },
                "malformed" =>
                    !completed
                        || e.result
                            .as_ref()
                            .and_then(|r| r["subjects"].as_array())
                            .is_some_and(Vec::is_empty),
                _ => true,
            },
            "inconsistent scenario expectation"
        );
        spelling::validate_recording(
            &f.exchanges,
            f.signatures.len(),
            &f.unplaced_signatures,
            if offline_create(m, op, e.requests) && f.exchanges.is_empty() {
                e.result
                    .as_ref()
                    .and_then(|r| r.pointer("/payment/instruction"))
                    .map(types::Instruction::read)
                    .transpose()?
            } else {
                None
            },
        )?;
        Ok(f)
    }
    pub fn materialize(&self, slots: &[Zeroizing<Vec<u8>>]) -> Result<(Input, Vec<Exchange>)> {
        let mut v = json!({"input":self.input,"exchanges":self.exchanges.iter().map(|e|json!({"response":e.response})).collect::<Vec<_>>()});
        expand(&self.operation, &mut v, |i, _, _| {
            Ok(Placement::Known(slots.get(i).context("unknown slot")?))
        })?;
        let mut exchanges = self.exchanges.clone();
        for (e, v) in exchanges.iter_mut().zip(v["exchanges"].as_array().unwrap()) {
            if e.response.is_some() {
                e.response = Some(v["response"].clone());
            }
        }
        Ok((codec::input(&self.operation, &v["input"])?, exchanges))
    }
}
fn place(slot: &[u8], mode: &str, out: &mut Vec<u8>) -> Result<()> {
    match mode {
        "query" => out.extend(super::super::scan::encoded(slot, false, false)),
        "json" => {
            let escaped = serde_json::to_vec(std::str::from_utf8(slot)?)?;
            out.extend_from_slice(&escaped[1..escaped.len() - 1]);
        }
        _ => out.extend_from_slice(slot),
    }
    Ok(())
}
enum Placement<'a> {
    Known(&'a [u8]),
    Reserved(usize),
}

impl Placement<'_> {
    fn size(&self, mode: &str) -> Result<usize> {
        let value = match self {
            Self::Reserved(size) => return Ok(*size),
            Self::Known(value) => *value,
        };
        Ok(match mode {
            "query" => {
                value.len()
                    + 2 * value
                        .iter()
                        .filter(|b| !b.is_ascii_alphanumeric() && !b"-._~".contains(b))
                        .count()
            }
            "json" => {
                // Measure serde_json's UTF-8 string escapes without allocating the escaped string.
                std::str::from_utf8(value)?;
                value
                    .iter()
                    .map(|b| match b {
                        b'"' | b'\\' | 8 | 9 | 10 | 12 | 13 => 2,
                        0..=31 => 6,
                        _ => 1,
                    })
                    .sum()
            }
            _ => value.len(),
        })
    }
}

fn expand<'a>(
    op: &str,
    v: &mut Value,
    mut resolve: impl FnMut(usize, &str, bool) -> Result<Placement<'a>>,
) -> Result<()> {
    // Size every permitted location before writing any expansion into the document.
    let mut remaining = SLOT_BYTES;
    for render in [false, true] {
        locations(op, v, |bytes, text| {
            substitute(
                bytes,
                |i, mode| resolve(i, mode, text),
                render,
                &mut remaining,
            )
        })?;
    }
    Ok(())
}

fn substitute<'a>(
    bytes: &[u8],
    mut resolve: impl FnMut(usize, &str) -> Result<Placement<'a>>,
    render: bool,
    remaining: &mut usize,
) -> Result<Option<Vec<u8>>> {
    let mut rest = bytes;
    let mut out = Vec::new();
    loop {
        let start = memchr::memmem::find(rest, b"{{slot:").unwrap_or(rest.len());
        if render {
            out.extend_from_slice(&rest[..start]);
        } else {
            *remaining = remaining
                .checked_sub(start)
                .context("slot expansion limit")?;
        }
        rest = &rest[start..];
        if let Some(tail) = rest.strip_prefix(b"{{slot:") {
            let end = memchr::memmem::find(tail, b"}}").context("unclosed slot marker")?;
            let marker = std::str::from_utf8(&tail[..end])?;
            let (index, mode) = marker.split_once(':').unwrap_or((marker, ""));
            let i = index.parse::<usize>()?;
            ensure!(
                index == i.to_string() && (marker == index || matches!(mode, "query" | "json")),
                "invalid slot marker"
            );
            match (resolve(i, mode)?, render) {
                (Placement::Known(value), true) => place(value, mode, &mut out)?,
                (Placement::Reserved(_), true) => out.push(b'.'),
                (placement, false) => {
                    *remaining = remaining
                        .checked_sub(placement.size(mode)?)
                        .context("slot expansion limit")?;
                }
            }
            rest = &tail[end + 2..];
        }
        if rest.is_empty() {
            break;
        }
    }
    ensure!(!contains_marker(&out), "leftover slot marker");
    Ok(render.then_some(out))
}
fn locations(
    op: &str,
    v: &mut Value,
    mut replace: impl FnMut(&[u8], bool) -> Result<Option<Vec<u8>>>,
) -> Result<()> {
    fn message(
        v: &mut Value,
        inbound: bool,
        replace: &mut impl FnMut(&[u8], bool) -> Result<Option<Vec<u8>>>,
    ) -> Result<()> {
        let fields: &[&str] = if inbound {
            &["raw_query", "body"]
        } else {
            &["body"]
        };
        for &k in fields {
            if let Some(value) = replace(&Vec::<u8>::read(&v[k])?, false)? {
                v[k] = value.write();
            }
        }
        let mut headers = types::Headers::read(&v["headers"])?;
        for (_, vs) in &mut headers {
            for s in vs {
                if let Some(value) = replace(s.as_bytes(), true)? {
                    *s = String::from_utf8(value)?;
                }
            }
        }
        v["headers"] = headers.write();
        Ok(())
    }
    match op {
        "route_callback" => message(&mut v["input"], true, &mut replace)?,
        "verify_callback" => message(&mut v["input"]["raw"], true, &mut replace)?,
        _ => (),
    }
    for x in v["exchanges"].as_array_mut().context("invalid exchanges")? {
        if let Some(r) = x.get_mut("response").filter(|r| !r.is_null()) {
            message(r, false, &mut replace)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod placement {
    use super::*;

    // A query placement writes three bytes for every byte outside the unreserved set.
    #[test]
    fn query_placements_count_each_escaped_byte_three_times() {
        let size = |v: &[u8]| Placement::Known(v).size("query").unwrap();
        assert_eq!(size(b"aZ0-._~"), 7);
        assert_eq!(size(b" /+%"), 12);
        assert_eq!(size(&[0, 255]), 6);
    }
}
