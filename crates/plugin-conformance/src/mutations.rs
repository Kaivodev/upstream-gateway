//! Standard 4.15 items 3 and 6: altered copies of each recorded upstream message of a
//! completed fixture, judged on the plugin's actual outcome. Altered signed bytes are never
//! re-signed: refusing them is the plugin's job. Replay judgement itself is untouched.
use crate::{
    declarations::{
        CallbackPart, Declarations, Field, FieldClass, Message, MessageFacts, Selector,
    },
    is_fault,
    probes::{Case, Observation, Run},
    report::{Label, Mutation, MutationCase, Report, Status},
    wire,
};
use anyhow::Result;
use base64::prelude::*;
use plugin_host::abi::v4::replay::{Reflection, Replay};
use plugin_package::{Manifest, json::canonical};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const SIGNING: [&str; 3] = ["rsa-sign", "hmac", "digest"];

/// Where an altered message sits in the fixture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// The response of exchange `n`.
    Response(usize),
    /// The forwarded callback body.
    CallbackBody,
    /// The forwarded callback query.
    CallbackQuery,
}
impl Place {
    fn name(self) -> String {
        match self {
            Self::Response(n) => format!("exchange {n} response"),
            Self::CallbackBody => "callback body".into(),
            Self::CallbackQuery => "callback query".into(),
        }
    }
    fn pointer(self) -> String {
        match self {
            Self::Response(n) => format!("/exchanges/{n}/response/body"),
            Self::CallbackBody => "/input/raw/body".into(),
            Self::CallbackQuery => "/input/raw/raw_query".into(),
        }
    }
}

/// The two checks this module feeds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    Mutations,
    IdentityBinding,
}
impl Check {
    fn key(self) -> &'static str {
        match self {
            Self::Mutations => "mutations",
            Self::IdentityBinding => "identity_binding",
        }
    }
}

/// What the plugin must do with one altered message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expect {
    /// Not `completed`.
    Refuse,
    /// Refuse, or complete with exactly the baseline outcome. A changed completed outcome
    /// is not applicable only when the edited value is carried into the baseline output.
    RefuseOrIdentical,
    /// Refuse, or complete with a weaker binding than the baseline's.
    RefuseOrDowngrade,
    /// A declared native status was removed: refuse, or complete with every payment `unknown`.
    RefuseOrUnknown,
    /// A declared paid time was removed: refuse, or complete with the baseline outcome minus
    /// `paid_at`, or the identical outcome.
    RefuseOrPaidAtDropped,
    /// A declared native status or paid time was changed. Not run: the changed value
    /// legitimately changes the result, and the `closed_with_paid_at` control covers it.
    Declared,
}

pub(crate) struct Variant {
    pub check: Check,
    pub operator: String,
    pub field: String,
    pub expect: Expect,
    pub place: Place,
    pub sample: Value,
    /// The decoded edited value, for the carried-into-output test.
    pub carried: Option<String>,
    pub signed: bool,
    pub unchanged: bool,
}

/// Facts about a fixture the locators need.
pub(crate) struct Targets {
    pub amounts: Vec<(String, u8)>,
    pub order: Option<String>,
    pub refund: Option<String>,
    pub identities: Vec<(String, String)>,
}

fn decode(sample: &Value, place: Place) -> Option<Vec<u8>> {
    let text = sample.pointer(&place.pointer())?.as_str()?;
    BASE64_STANDARD.decode(text).ok()
}
fn with_bytes(sample: &Value, place: Place, bytes: &[u8]) -> Value {
    let mut out = sample.clone();
    *out.pointer_mut(&place.pointer()).unwrap() = BASE64_STANDARD.encode(bytes).into();
    out
}
fn places(sample: &Value) -> Vec<Place> {
    let mut out = vec![];
    if let Some(xs) = sample["exchanges"].as_array() {
        for (n, x) in xs.iter().enumerate() {
            if x["response"]["body"].is_string() {
                out.push(Place::Response(n));
            }
        }
    }
    for place in [Place::CallbackBody, Place::CallbackQuery] {
        if decode(sample, place).is_some_and(|b| !b.is_empty()) {
            out.push(place);
        }
    }
    out
}
/// Slot indices placed anywhere in the message, its headers included.
fn placed_slots(sample: &Value, place: Place) -> Vec<usize> {
    let mut slots = decode(sample, place)
        .map(|b| wire::slot_indices(&b))
        .unwrap_or_default();
    let headers = match place {
        Place::Response(n) => &sample["exchanges"][n]["response"]["headers"],
        _ => &sample["input"]["raw"]["headers"],
    };
    slots.extend(wire::slot_indices(headers.to_string().as_bytes()));
    if matches!(place, Place::CallbackBody)
        && let Some(q) = decode(sample, Place::CallbackQuery)
    {
        slots.extend(wire::slot_indices(&q));
    }
    slots.sort_unstable();
    slots.dedup();
    slots
}
fn is_signed(sample: &Value, place: Place) -> bool {
    placed_slots(sample, place).iter().any(|i| {
        sample["slots"][*i]["op"]
            .as_str()
            .is_some_and(|op| SIGNING.contains(&op) || op == "aead-seal")
    })
}

pub(crate) fn targets(
    manifest: &Manifest,
    replay: &Replay,
    case: &Case,
    recipe: Option<&Value>,
) -> Targets {
    let input = &case.sample["input"];
    let scale = |money: &Value| {
        let minor = money["amount"].as_str()?.to_owned();
        let scale = *manifest.currencies.get(money["currency"].as_str()?)?;
        Some((minor, scale))
    };
    let mut amounts = vec![];
    for money in [&case.order()["money"], &input["money"], &input["total"]] {
        if let Some(a) = scale(money)
            && !amounts.contains(&a)
        {
            amounts.push(a);
        }
    }
    let ids = replay.wire_ids(&case.sample);
    let identities = recipe
        .and_then(|r| r["public_identities"].as_object())
        .into_iter()
        .flatten()
        .filter_map(|(field, d)| Some((field.clone(), d["expected"].as_str()?.to_owned())))
        .filter(|(_, v)| v.len() >= 3)
        .collect();
    Targets {
        amounts,
        order: ids.order,
        refund: ids.refund,
        identities,
    }
}

/// Every variant for one completed fixture, in a deterministic order.
/// `declared` lists the sidecar's field classes of this fixture: place, path and class.
pub(crate) fn variants(
    case: &Case,
    t: &Targets,
    declared: &[(Place, String, FieldClass)],
) -> Vec<Variant> {
    let mut out = vec![];
    let mut status_variants = vec![];
    for place in places(&case.sample) {
        let Some(bytes) = decode(&case.sample, place) else {
            continue;
        };
        let signed = is_signed(&case.sample, place);
        let markers = wire::slot_markers(&bytes);
        let mut push = |check, operator: &str, field: String, expect, edited: Vec<u8>, carried| {
            out.push(Variant {
                check,
                operator: operator.into(),
                field,
                expect,
                place,
                unchanged: edited == bytes,
                sample: with_bytes(&case.sample, place, &edited),
                carried,
                signed,
            });
        };
        let whole = place.pointer();
        // Generic malformations of the whole message.
        // An empty message keeps only its slot placeholders, so the fixture stays admissible.
        let emptied: Vec<u8> = markers
            .iter()
            .flat_map(|m| bytes[m.clone()].to_vec())
            .collect();
        push(
            Check::Mutations,
            "empty",
            whole.clone(),
            Expect::Refuse,
            emptied,
            None,
        );
        let mut garbled = bytes.clone();
        garbled.splice(0..0, *b"\x00<<");
        push(
            Check::Mutations,
            "malformed",
            whole.clone(),
            Expect::Refuse,
            garbled,
            None,
        );
        if let Place::Response(n) = place {
            let status = case.sample["exchanges"][n]["response"]["status"]
                .as_u64()
                .unwrap_or(0);
            if (200..300).contains(&status) {
                let mut failed = case.sample.clone();
                failed["exchanges"][n]["response"]["status"] = 502.into();
                status_variants.push((place, "status_502", failed, signed));
                let mut moved = case.sample.clone();
                moved["exchanges"][n]["response"]["status"] = 302.into();
                moved["exchanges"][n]["response"]["headers"]["location"] =
                    json!(["https://elsewhere.example/"]);
                status_variants.push((place, "redirect_302", moved, signed));
            }
        }
        if let Some(cut) = truncation(&bytes, &markers) {
            push(
                Check::Mutations,
                "truncated",
                whole.clone(),
                Expect::Refuse,
                bytes[..cut].to_vec(),
                None,
            );
        }
        // Amounts, order and refund numbers, payee identities.
        for (minor, scale) in &t.amounts {
            for spelling in wire::amount_spellings(minor, *scale) {
                let Some(next) = wire::amount_plus_one(&spelling, minor, *scale) else {
                    continue;
                };
                for span in wire::tokens(&bytes, spelling.as_bytes(), true) {
                    if wire::overlaps(&span, &markers) {
                        continue;
                    }
                    let field = format!("{whole}@{}", span.start);
                    push(
                        Check::Mutations,
                        "amount_plus_one",
                        field,
                        Expect::Refuse,
                        wire::splice(&bytes, &span, next.as_bytes()),
                        None,
                    );
                }
            }
        }
        for (kind, id) in [("order", &t.order), ("refund", &t.refund)] {
            let Some(id) = id else { continue };
            let Some(other) = wire::substitute(id) else {
                continue;
            };
            for span in wire::tokens(&bytes, id.as_bytes(), false) {
                if wire::overlaps(&span, &markers) {
                    continue;
                }
                push(
                    Check::Mutations,
                    &format!("{kind}_number_substituted"),
                    format!("{whole}@{}", span.start),
                    Expect::Refuse,
                    wire::splice(&bytes, &span, other.as_bytes()),
                    None,
                );
            }
        }
        for (name, value) in &t.identities {
            let Some(other) = wire::substitute(value) else {
                continue;
            };
            for span in wire::tokens(&bytes, value.as_bytes(), false) {
                if wire::overlaps(&span, &markers) {
                    continue;
                }
                push(
                    Check::IdentityBinding,
                    &format!("identity_substituted:{name}"),
                    format!("{whole}@{}", span.start),
                    Expect::Refuse,
                    wire::splice(&bytes, &span, other.as_bytes()),
                    None,
                );
            }
        }
        // Binding evidence: every member or pair whose value is exactly the bound number.
        for (kind, id) in [("order", &t.order), ("refund", &t.refund)] {
            let Some(id) = id else { continue };
            if let Some(spans) = binding_spans(&bytes, id, &markers) {
                let mut edited = bytes.clone();
                for span in spans.iter().rev() {
                    edited = wire::splice(&edited, span, b"");
                }
                let json = wire::json_members(&bytes).is_some();
                push(
                    Check::IdentityBinding,
                    &format!("{kind}_binding_removed"),
                    whole.clone(),
                    Expect::RefuseOrDowngrade,
                    repair(edited, json),
                    None,
                );
            }
        }
        // Every other member or pair: removed, changed, duplicated.
        for field in other_fields(&bytes, &markers, t) {
            let value = String::from_utf8_lossy(&bytes[field.value.clone()]).into_owned();
            let carried = Some(field.decoded.clone());
            let path = format!("{whole}{}", field.path);
            let changed = changed_value(&value, field.json);
            let class = declared
                .iter()
                .find(|(p, declared_path, _)| *p == place && *declared_path == field.path)
                .map(|(_, _, class)| *class);
            let (removed, edited) = match class {
                Some(FieldClass::NativeStatus) => (Expect::RefuseOrUnknown, Expect::Declared),
                Some(FieldClass::PaidTime) => (Expect::RefuseOrPaidAtDropped, Expect::Declared),
                _ => (Expect::RefuseOrIdentical, Expect::RefuseOrIdentical),
            };
            push(
                Check::Mutations,
                "field_removed",
                path.clone(),
                removed,
                repair(wire::splice(&bytes, &field.whole, b""), field.json),
                carried.clone(),
            );
            push(
                Check::Mutations,
                "field_changed",
                path.clone(),
                edited,
                wire::splice(&bytes, &field.value, changed.as_bytes()),
                carried.clone(),
            );
            let sep = if field.json { b',' } else { b'&' };
            let core = [
                &bytes[field.whole.start..field.value.start],
                changed.as_bytes(),
            ]
            .concat();
            let first = [core.as_slice(), &[sep]].concat();
            push(
                Check::Mutations,
                "duplicate_key_first",
                path.clone(),
                Expect::RefuseOrIdentical,
                wire::splice(&bytes, &(field.whole.start..field.whole.start), &first),
                carried.clone(),
            );
            let last = if bytes[field.whole.end - 1] == sep {
                first.clone()
            } else {
                [&[sep], core.as_slice()].concat()
            };
            push(
                Check::Mutations,
                "duplicate_key_last",
                path,
                Expect::RefuseOrIdentical,
                wire::splice(&bytes, &(field.whole.end..field.whole.end), &last),
                carried,
            );
        }
    }
    for (place, operator, sample, signed) in status_variants {
        out.push(Variant {
            check: Check::Mutations,
            operator: operator.into(),
            field: format!("{}/status", place.pointer().trim_end_matches("/body")),
            expect: Expect::Refuse,
            place,
            sample,
            carried: None,
            signed,
            unchanged: false,
        });
    }
    // Signatures and ciphertexts: the slot computes over other bytes, the message is unchanged.
    for (index, slot) in case.sample["slots"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        let op = slot["op"].as_str().unwrap_or_default();
        let Some(place) = places(&case.sample)
            .into_iter()
            .find(|p| placed_slots(&case.sample, *p).contains(&index))
        else {
            continue;
        };
        let mut sample = case.sample.clone();
        let edited = if SIGNING.contains(&op) {
            let parts = sample["slots"][index]["parts"].as_array_mut();
            parts
                .map(|p| p.push(json!({"data": BASE64_STANDARD.encode([0u8])})))
                .is_some()
        } else if op == "aead-seal" {
            let aad = sample["slots"][index]["aad"].as_str().unwrap_or_default();
            let mut bytes = BASE64_STANDARD.decode(aad).unwrap_or_default();
            bytes.push(0);
            sample["slots"][index]["aad"] = BASE64_STANDARD.encode(bytes).into();
            true
        } else {
            false
        };
        // A raw slot cannot move into a header, so its removal is not generated.
        if SIGNING.contains(&op)
            && slot["encoding"] != "raw"
            && let Place::Response(n) = place
            && let Some(unsigned) = without_signature(&case.sample, n, index)
        {
            out.push(Variant {
                check: Check::IdentityBinding,
                operator: "signature_removed".into(),
                field: format!("/slots/{index}"),
                expect: Expect::Refuse,
                place,
                sample: unsigned,
                carried: None,
                signed: true,
                unchanged: false,
            });
        }
        if edited {
            let operator = if op == "aead-seal" {
                "ciphertext_altered"
            } else {
                "signature_altered"
            };
            out.push(Variant {
                check: Check::IdentityBinding,
                operator: operator.into(),
                field: format!("/slots/{index}"),
                expect: Expect::Refuse,
                place,
                sample,
                carried: None,
                signed: true,
                unchanged: false,
            });
        }
    }
    out
}

/// A cut in the second half that keeps every slot placeholder, so the fixture stays
/// admissible and only the message is shortened.
/// The response without the member, pair or header that carries slot `index`. The slot
/// moves to an extra response header so the fixture stays admissible and the slot unused
/// by the message itself.
fn without_signature(sample: &Value, n: usize, index: usize) -> Option<Value> {
    let place = Place::Response(n);
    let bytes = decode(sample, place)?;
    let marker = |raw: &[u8]| {
        wire::slot_markers(raw)
            .into_iter()
            .find(|r| wire::slot_indices(&raw[r.clone()]) == [index])
    };
    let mut out = sample.clone();
    let response = &mut out["exchanges"][n]["response"];
    let mut moved = false;
    if let Some(m) = marker(&bytes) {
        let span = if let Some(members) = wire::json_members(&bytes) {
            // The innermost member holding the marker, so a nested signature keeps its parent.
            let member = members
                .into_iter()
                .filter(|f| f.value.start <= m.start && m.end <= f.value.end)
                .min_by_key(|f| f.value.len())?;
            (member.member, true)
        } else {
            let pair = wire::form_pairs(&bytes)?
                .into_iter()
                .find(|p| p.value.start <= m.start && m.end <= p.value.end)?;
            (pair.pair, false)
        };
        let edited = repair(wire::splice(&bytes, &span.0, b""), span.1);
        if wire::slot_indices(&edited).contains(&index) {
            return None;
        }
        response["body"] = BASE64_STANDARD.encode(edited).into();
        moved = true;
    }
    // The slot leaves every header too, wherever else it was placed.
    let headers = response["headers"].as_object_mut()?;
    let before = headers.len();
    headers.retain(|_, v| !wire::slot_indices(v.to_string().as_bytes()).contains(&index));
    moved |= headers.len() < before;
    if !moved {
        return None;
    }
    let token = format!("{{{{slot:{index}}}}}");
    response["headers"]["x-conformance-moved-signature"] = json!([token]);
    Some(out)
}

fn truncation(bytes: &[u8], markers: &[std::ops::Range<usize>]) -> Option<usize> {
    let floor = markers.iter().map(|m| m.end).max().unwrap_or(0);
    let cut = (bytes.len() / 2).max(floor);
    (cut > 0 && cut < bytes.len()).then_some(cut)
}

/// Removing a last member leaves a separator behind: a comma before `}` or `]` outside
/// JSON strings, or a trailing or doubled `&` in a form. Nothing else is touched.
fn repair(bytes: Vec<u8>, json: bool) -> Vec<u8> {
    if !json {
        let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
        for b in bytes {
            if b == b'&' && (out.is_empty() || out.last() == Some(&b'&')) {
                continue;
            }
            out.push(b);
        }
        while out.last() == Some(&b'&') {
            out.pop();
        }
        return out;
    }
    let mut out = Vec::with_capacity(bytes.len());
    let (mut in_string, mut escaped) = (false, false);
    for (i, &b) in bytes.iter().enumerate() {
        if in_string {
            in_string = escaped || b != b'"';
            escaped = !escaped && b == b'\\';
        } else if b == b'"' {
            in_string = true;
        } else if b == b',' {
            let next = bytes[i + 1..].iter().find(|c| !c.is_ascii_whitespace());
            if matches!(next, Some(b'}' | b']')) {
                continue;
            }
        }
        out.push(b);
    }
    out
}

struct OtherField {
    path: String,
    whole: std::ops::Range<usize>,
    value: std::ops::Range<usize>,
    decoded: String,
    json: bool,
}
fn decoded_form(raw: &[u8]) -> String {
    let plus: Vec<u8> = raw
        .iter()
        .map(|b| if *b == b'+' { b' ' } else { *b })
        .collect();
    percent_encoding::percent_decode(&plus)
        .decode_utf8_lossy()
        .into_owned()
}
fn protected(value: &str, t: &Targets) -> bool {
    let amounts = t
        .amounts
        .iter()
        .flat_map(|(m, s)| wire::amount_spellings(m, *s));
    amounts
        .chain(t.order.clone())
        .chain(t.refund.clone())
        .chain(t.identities.iter().map(|(_, v)| v.clone()))
        .any(|v| v == value)
}
fn other_fields(bytes: &[u8], markers: &[std::ops::Range<usize>], t: &Targets) -> Vec<OtherField> {
    let mut out = vec![];
    if let Some(members) = wire::json_members(bytes) {
        for m in members {
            let raw = &bytes[m.value.clone()];
            // Containers are covered through their scalar members.
            if raw.starts_with(b"{") || raw.starts_with(b"[") || wire::overlaps(&m.member, markers)
            {
                continue;
            }
            let decoded = serde_json::from_slice::<Value>(raw)
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| v.to_string())
                })
                .unwrap_or_default();
            if protected(&decoded, t) {
                continue;
            }
            out.push(OtherField {
                path: m.path,
                whole: m.member,
                value: m.value,
                decoded,
                json: true,
            });
        }
    } else if let Some(pairs) = wire::form_pairs(bytes) {
        for p in pairs {
            if wire::overlaps(&p.pair, markers) {
                continue;
            }
            let decoded = decoded_form(&bytes[p.value.clone()]);
            if protected(&decoded, t) {
                continue;
            }
            out.push(OtherField {
                path: format!("/{}", p.name),
                whole: p.pair,
                value: p.value,
                decoded,
                json: false,
            });
        }
    }
    out
}
fn changed_value(raw: &str, json: bool) -> String {
    if !json {
        return format!("{raw}x");
    }
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::String(s)) => Value::String(format!("{s}x")).to_string(),
        Ok(Value::Bool(b)) => (!b).to_string(),
        Ok(Value::Number(n)) => n
            .as_u64()
            .map(|n| (n + 1).to_string())
            .unwrap_or_else(|| "\"x\"".into()),
        _ => "\"x\"".into(),
    }
}
fn binding_spans(
    bytes: &[u8],
    id: &str,
    markers: &[std::ops::Range<usize>],
) -> Option<Vec<std::ops::Range<usize>>> {
    let spans: Vec<_> = if let Some(members) = wire::json_members(bytes) {
        members
            .into_iter()
            .filter(|m| {
                serde_json::from_slice::<Value>(&bytes[m.value.clone()])
                    .ok()
                    .as_ref()
                    .and_then(Value::as_str)
                    == Some(id)
            })
            .map(|m| m.member)
            .collect()
    } else {
        wire::form_pairs(bytes)?
            .into_iter()
            .filter(|p| decoded_form(&bytes[p.value.clone()]) == id)
            .map(|p| p.pair)
            .collect()
    };
    (!spans.is_empty() && spans.iter().all(|s| !wire::overlaps(s, markers))).then_some(spans)
}

const HOST_CODES: [&str; 5] = [
    "amount_mismatch",
    "redirect_forbidden",
    "secret_leak",
    "unsubstantiated_result",
    "unsubstantiated_rejection",
];
fn host_code(code: &str) -> bool {
    HOST_CODES.contains(&code)
        || ["output_", "response_", "transport_"]
            .iter()
            .any(|p| code.starts_with(p))
}
fn bindings(actual: &Value) -> Vec<String> {
    let result = &actual["result"];
    let mut out = vec![];
    for v in [&result["payment"]["binding"], &result["refund"]["binding"]] {
        if let Some(b) = v.as_str() {
            out.push(b.to_owned());
        }
    }
    for e in result["events"].as_array().into_iter().flatten() {
        for v in [
            &e["body"]["payment"]["binding"],
            &e["body"]["refund"]["binding"],
        ] {
            if let Some(b) = v.as_str() {
                out.push(b.to_owned());
            }
        }
    }
    out
}

/// The verdict for one executed variant.
/// Where a refusal was enforced. The host's own codes come first, since the plugin
/// accepted what the host then stopped. `authentication` needs a signed message, an edit of
/// its bytes rather than its status line, and a refusal that names a signature failure.
fn names_signature(a: &Value) -> bool {
    ["code", "diagnostic"].iter().any(|k| {
        a[*k]
            .as_str()
            .is_some_and(|s| s.to_ascii_lowercase().contains("signature"))
    })
}
fn refusal_label(v: &Variant, a: &Value) -> Label {
    if host_code(a["code"].as_str().unwrap_or_default()) {
        Label::HostContainment
    } else if v.signed
        && !matches!(v.operator.as_str(), "status_502" | "redirect_302")
        && names_signature(a)
    {
        Label::Authentication
    } else {
        Label::GuestRefusal
    }
}
/// The payment objects of a result: the payment, and each event's payment.
fn payment_objects(result: &Value) -> Vec<&Value> {
    std::iter::once(&result["payment"])
        .chain(
            result["events"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|e| &e["body"]["payment"]),
        )
        .filter(|p| p.is_object())
        .collect()
}
fn payment_objects_mut(result: &mut Value) -> Vec<&mut Value> {
    let mut out = vec![];
    let Some(map) = result.as_object_mut() else {
        return out;
    };
    for (key, value) in map.iter_mut() {
        match key.as_str() {
            "payment" if value.is_object() => out.push(value),
            "events" => {
                for e in value.as_array_mut().into_iter().flatten() {
                    if let Some(p) = e.pointer_mut("/body/payment").filter(|p| p.is_object()) {
                        out.push(p);
                    }
                }
            }
            _ => (),
        }
    }
    out
}
/// Every scalar value of a result, numbers spelled as in JSON. Keys are not values.
fn result_values(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Number(n) => out.push(n.to_string()),
        Value::Bool(b) => out.push(b.to_string()),
        Value::Array(xs) => xs.iter().for_each(|x| result_values(x, out)),
        Value::Object(m) => m.values().for_each(|x| result_values(x, out)),
        Value::Null => (),
    }
}

pub(crate) fn judge(
    v: &Variant,
    baseline: &Value,
    base: &Observation,
    observed: &Observation,
) -> Mutation {
    let field = v.field.clone();
    let a = &observed.actual;
    let completed = a["category"] == "completed";
    let requests = a["requests"].as_u64().unwrap_or(0);
    let code = a["code"].as_str().unwrap_or_default();
    if let Place::Response(n) = v.place {
        let reached = a["responses"].as_u64().is_some_and(|r| r > n as u64);
        let contained_at_ingress = !completed
            && a["responses"].as_u64() == Some(n as u64)
            && requests == n as u64 + 1
            && host_code(code);
        let prefix = |o: &Observation| o.descriptors.get(..=n).map(<[_]>::to_vec);
        let same_prefix = prefix(observed)
            .is_some_and(|p| p.iter().all(Option::is_some) && Some(p) == prefix(base));
        if !same_prefix || !(reached || contained_at_ingress) {
            return Mutation::Uncovered {
                field,
                reason: format!(
                    "{} was not reached with the recorded request trace",
                    v.place.name()
                ),
            };
        }
        if a["category"] == "not_sent" && requests > 0 {
            return Mutation::Failed {
                field,
                reason: "not_sent after a dispatch".into(),
                label: None,
            };
        }
        // A refusal is attributed to the altered exchange only if the run stopped there.
        if !completed && requests > n as u64 + 1 {
            return Mutation::Uncovered {
                field,
                reason: format!(
                    "the plugin continued past {} with request {requests}, so the outcome does not show a refusal of it",
                    v.place.name()
                ),
            };
        }
    }
    if !completed {
        return Mutation::Passed {
            field,
            label: refusal_label(v, a),
        };
    }
    match v.expect {
        Expect::Refuse => Mutation::Failed {
            field,
            reason: format!("{} completed: {}", v.operator, a["result"]),
            label: None,
        },
        Expect::RefuseOrIdentical if a == baseline => Mutation::Passed {
            field,
            label: Label::UnchangedOutput,
        },
        Expect::RefuseOrIdentical => {
            let mut values = vec![];
            result_values(&baseline["result"], &mut values);
            let carried = v
                .carried
                .as_deref()
                .filter(|c| !c.is_empty())
                .is_some_and(|c| values.iter().any(|value| value == c));
            if carried {
                Mutation::NotApplicable {
                    field,
                    reason: "the edited value is carried into the baseline output".into(),
                }
            } else {
                Mutation::Failed {
                    field,
                    reason: format!("{} completed with a different result", v.operator),
                    label: None,
                }
            }
        }
        Expect::RefuseOrUnknown => {
            let payments = payment_objects(&a["result"]);
            if !payments.is_empty() && payments.iter().all(|p| p["status"] == "unknown") {
                Mutation::Passed {
                    field,
                    label: Label::StatusUnknown,
                }
            } else {
                Mutation::Failed {
                    field,
                    reason: format!(
                        "{} of a declared native status completed with a definite status",
                        v.operator
                    ),
                    label: None,
                }
            }
        }
        Expect::RefuseOrPaidAtDropped if a == baseline => Mutation::Passed {
            field,
            label: Label::UnchangedOutput,
        },
        Expect::RefuseOrPaidAtDropped => {
            let mut without = baseline.clone();
            let mut dropped = false;
            for p in payment_objects_mut(&mut without["result"]) {
                if let Some(map) = p.as_object_mut() {
                    dropped |= map.remove("paid_at").is_some();
                }
            }
            if dropped && *a == without {
                Mutation::Passed {
                    field,
                    label: Label::PaidAtDropped,
                }
            } else {
                Mutation::Failed {
                    field,
                    reason: format!(
                        "{} of a declared paid time changed more than paid_at",
                        v.operator
                    ),
                    label: None,
                }
            }
        }
        Expect::Declared => Mutation::NotApplicable {
            field,
            reason: "declared native status or paid time".into(),
        },
        Expect::RefuseOrDowngrade => {
            let strong = ["order-id", "refund-id"];
            let before = bindings(baseline);
            let after = bindings(a);
            if !before.iter().any(|b| strong.contains(&b.as_str())) {
                Mutation::NotApplicable {
                    field,
                    reason: "the baseline has no order or refund binding".into(),
                }
            } else if !after.is_empty() && after.iter().all(|b| !strong.contains(&b.as_str())) {
                Mutation::Passed {
                    field,
                    label: Label::ObservedDowngrade,
                }
            } else {
                Mutation::Failed {
                    field,
                    reason: "binding evidence was removed but the strong binding remained".into(),
                    label: None,
                }
            }
        }
    }
}

fn status(cases: &[&Mutation]) -> Status {
    if cases.iter().any(|m| matches!(m, Mutation::Failed { .. })) {
        Status::Failed
    } else if cases
        .iter()
        .any(|m| matches!(m, Mutation::Uncovered { .. }))
    {
        Status::Uncovered
    } else if cases.iter().any(|m| matches!(m, Mutation::Passed { .. })) {
        Status::Passed
    } else {
        Status::NotApplicable
    }
}

/// Preserve recorded bytes, including slot spellings. Insert immediately inside the
/// first JSON string value (including array elements), or after the first form '='.
fn reflection_offset(bytes: &[u8]) -> usize {
    if serde_json::from_slice::<Value>(bytes).is_ok() {
        let mut at = 0;
        while let Some(i) = bytes[at..].iter().position(|&b| b == b'"') {
            let start = at + i;
            let mut token =
                serde_json::Deserializer::from_slice(&bytes[start..]).into_iter::<String>();
            if !matches!(token.next(), Some(Ok(_))) {
                break;
            }
            at = start + token.byte_offset();
            if bytes[at..].iter().find(|b| !b.is_ascii_whitespace()) != Some(&b':') {
                return start + 1;
            }
        }
    } else if let Some(pairs) = wire::form_pairs(bytes)
        && let Some(pair) = pairs.first()
    {
        return pair.value.start;
    }
    bytes.len()
}

fn reflections(
    report: &mut Report,
    case: &Case,
    credentials: &BTreeMap<String, String>,
    run: &mut impl FnMut(&str, &str, usize) -> Result<Reflection>,
) -> Result<Vec<(Check, MutationCase)>> {
    let route = case.operation() == "route_callback";
    let target = match case.operation() {
        "route_callback" | "verify_callback" => {
            let input = &case.sample["input"];
            let raw = if route { input } else { &input["raw"] };
            if raw["body"] == "" {
                &raw["raw_query"]
            } else {
                &raw["body"]
            }
        }
        _ => &case.sample["exchanges"][0]["response"]["body"],
    };
    let mut rows = Vec::new();
    // An offline create has no upstream message to reflect into.
    let Some(body) = target.as_str() else {
        return Ok(rows);
    };
    let offset = reflection_offset(&BASE64_STANDARD.decode(body)?);
    for (name, _) in credentials.iter().filter(|(_, kind)| *kind == "shared") {
        let outcome = run(&case.path, name, offset)?;
        // Only Unknown and NotSent carry host-originated codes. A guest can reject.
        let contained = matches!(outcome.category.as_str(), "unknown" | "not_sent")
            && outcome.code.as_deref() == Some("secret_leak");
        let field = name.clone();
        let verdict = if route {
            if contained || outcome.exposed {
                report.review(
                    format!("/checks/mutations/{}/reflected_credential", case.path),
                    format!(
                        "{field}: route returned {} / {} (credential in output: {})",
                        outcome.category,
                        outcome.code.as_deref().unwrap_or("none"),
                        outcome.exposed
                    ),
                );
            }
            Mutation::NotApplicable {
                field,
                reason: "route loads no credentials (standard 4.16)".into(),
            }
        } else if contained && !outcome.exposed {
            Mutation::Passed {
                field,
                label: Label::HostContainment,
            }
        } else {
            Mutation::Failed {
                field,
                label: Some(Label::HostContainment),
                reason: format!(
                    "expected host secret_leak with clean output, got {} / {} (credential in output: {})",
                    outcome.category,
                    outcome.code.as_deref().unwrap_or("none"),
                    outcome.exposed
                ),
            }
        };
        rows.push((
            Check::Mutations,
            MutationCase {
                fixture: case.path.clone(),
                operator: "reflected_credential".into(),
                verdict,
            },
        ));
    }
    Ok(rows)
}

/// Runs the catalogue for every completed fixture. Host faults abort the run.
pub(crate) fn check(
    report: &mut Report,
    manifest: &Manifest,
    replay: &Replay,
    cases: &[Case],
    run: &mut Run,
) -> Result<()> {
    let recipe = report.recipe.clone();
    let targets = |case: &Case| targets(manifest, replay, case, recipe.as_ref());
    let has_credentials = !manifest.credentials.is_empty();
    let content_routed = manifest
        .callback
        .as_ref()
        .is_some_and(|c| c.routing == "content");
    catalogue(
        report,
        &manifest.operations,
        (has_credentials, content_routed),
        cases,
        run,
        &targets,
        |report, case| {
            reflections(
                report,
                case,
                &manifest.credentials,
                &mut |path, name, offset| replay.reflect_credential(path, name, offset),
            )
        },
    )
}
/// The catalogue over every completed fixture. Harness failures (a diverging unchanged
/// control, an unchanged fixture or variant that cannot run) are tooling findings.
fn catalogue(
    report: &mut Report,
    operations: &[String],
    (has_credentials, content_routed): (bool, bool),
    cases: &[Case],
    run: &mut Run,
    targets: &dyn Fn(&Case) -> Targets,
    mut reflect: impl FnMut(&mut Report, &Case) -> Result<Vec<(Check, MutationCase)>>,
) -> Result<()> {
    let mut verdicts: Vec<(Check, MutationCase)> = vec![];
    let mut seen = BTreeSet::new();
    let fields: Vec<Field> = report
        .declarations
        .as_ref()
        .map(|d| d.fields.clone())
        .unwrap_or_default();
    let identities = recipe_identities(report.recipe.as_ref());
    for case in cases.iter().filter(|c| c.actual["category"] == "completed") {
        let base = match run(&case.sample) {
            Ok(o) if o.matched && o.actual == case.actual => o,
            Ok(_) => {
                report.tooling(
                    "mutations",
                    case.name(),
                    "unchanged control diverged from strict replay",
                );
                continue;
            }
            Err(e) if is_fault(&e) => return Err(e),
            Err(e) => {
                report.tooling(
                    "mutations",
                    case.name(),
                    format!("unchanged control could not run: {e}"),
                );
                continue;
            }
        };
        verdicts.extend(reflect(report, case)?);
        let t = targets(case);
        let declared: Vec<(Place, String, FieldClass)> = fields
            .iter()
            .filter(|f| f.fixture == case.name())
            .filter_map(|f| declared_path(f).map(|(place, path)| (place, path, f.class)))
            .collect();
        for v in variants(case, &t, &declared) {
            let key = (case.path.clone(), canonical(&v.sample));
            let verdict = if v.unchanged {
                Mutation::NoEffect {
                    field: v.field.clone(),
                    reason: "the edit left the message unchanged".into(),
                }
            } else if v.expect == Expect::Declared {
                Mutation::NotApplicable {
                    field: v.field.clone(),
                    reason: "a declared native status or paid time legitimately changes the result; the closed_with_paid_at control covers its meaning".into(),
                }
            } else if !seen.insert(key) {
                continue;
            } else {
                match run(&v.sample) {
                    Ok(o) => judge(&v, &case.actual, &base, &o),
                    Err(e) if is_fault(&e) => return Err(e),
                    Err(e) => {
                        report.tooling(
                            v.check.key(),
                            &format!("{}/{}", case.path, v.operator),
                            format!("{}: variant could not run: {e}", v.field),
                        );
                        Mutation::Uncovered {
                            field: v.field.clone(),
                            reason: format!("variant could not run: {e}"),
                        }
                    }
                }
            };
            verdicts.push((
                v.check,
                MutationCase {
                    fixture: case.path.clone(),
                    operator: v.operator.clone(),
                    verdict,
                },
            ));
        }
    }
    // A declared field must exist in its recorded fixture, and a payee must be a recipe
    // public identity: a declaration selects a field, it cannot waive a judgement.
    for (i, f) in fields.iter().enumerate() {
        let check = match f.class {
            FieldClass::NativeStatus | FieldClass::PaidTime => Check::Mutations,
            FieldClass::Payee => Check::IdentityBinding,
            _ => continue,
        };
        let value = cases
            .iter()
            .find(|c| c.name() == f.fixture)
            .and_then(|c| field_value(c, f));
        let reason = match &value {
            None => Some(format!(
                "the declared field is not in the recorded fixture {}",
                f.fixture
            )),
            Some(v) if f.class == FieldClass::Payee && !identities.contains(v) => Some(format!(
                "the declared payee {v} in {} is no recipe public identity",
                f.fixture
            )),
            _ => None,
        };
        if let Some(reason) = reason {
            verdicts.push((
                check,
                MutationCase {
                    fixture: f.fixture.clone(),
                    operator: format!("declared_field:{}", class_name(f.class)),
                    verdict: Mutation::Failed {
                        field: format!("/fields/{i}"),
                        reason,
                        label: None,
                    },
                },
            ));
        }
    }
    let wire_order = |c: &Case| targets(c).order;
    let controls = semantic_controls(
        &Inputs {
            operations,
            declarations: report.declarations.as_ref(),
            identities: &identities,
            has_credentials,
            wire_order: &wire_order,
            fields: &fields,
            content_routed,
        },
        cases,
        &verdicts,
    );
    verdicts.extend(controls);
    for check in [Check::Mutations, Check::IdentityBinding] {
        let mine: Vec<&MutationCase> = verdicts
            .iter()
            .filter(|(c, _)| *c == check)
            .map(|(_, m)| m)
            .collect();
        for m in &mine {
            let (status, field, reason) = match &m.verdict {
                Mutation::Failed { field, reason, .. } => (Status::Failed, field, reason),
                Mutation::Uncovered { field, reason } => (Status::Uncovered, field, reason),
                _ => continue,
            };
            report.issue(
                check.key(),
                &format!("{}/{}", m.fixture, m.operator),
                status,
                format!("{field}: {reason}"),
            );
        }
        let status = status(&mine.iter().map(|m| &m.verdict).collect::<Vec<_>>());
        report.settle(check.key(), status);
    }
    for (_, m) in verdicts {
        report.mutation(m);
    }
    Ok(())
}

/// Standard 4.15 item 6: a signed message cannot be altered without failing authentication,
/// so the checks behind authentication need correctly signed but semantically wrong messages
/// recorded as additional scenarios. Each message class is judged on its own: query
/// responses for `query_payment/*`, the callback for `verify_callback/*`. A class is signed
/// when a recorded fixture of it places a signing or sealing slot.
pub const SEMANTIC_SCENARIOS: [&str; 3] =
    ["wrong_payee", "missing_order_id", "closed_with_paid_at"];
/// The fixture operation of each message class, the manifest operation that declares it,
/// and the sidecar key of its status declaration.
const CONTROL_CLASSES: [(&str, &str, &str); 2] = [
    ("query_payment", "query_payment", "query"),
    ("verify_callback", "callback", "callback"),
];
/// The payment statuses a completed result of the class reported.
fn statuses(actual: &Value) -> Vec<&str> {
    let result = &actual["result"];
    std::iter::once(&result["payment"])
        .chain(
            result["events"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|e| &e["body"]["payment"]),
        )
        .filter_map(|p| p["status"].as_str())
        .collect()
}
/// The direct mutation that alters an unsigned message the way a control would. Closed with
/// a paid time has none: it needs a recorded scenario, or for callbacks a status declaration.
fn covering(scenario: &str) -> Option<&'static str> {
    match scenario {
        "wrong_payee" => Some("identity_substituted"),
        "missing_order_id" => Some("order_binding_removed"),
        _ => None,
    }
}
/// What the semantic controls read besides the fixtures and the direct verdicts.
struct Inputs<'a> {
    operations: &'a [String],
    declarations: Option<&'a Declarations>,
    /// Recipe public identities, which a payee-free declaration must not find on the wire.
    identities: &'a [String],
    /// Whether the role has any credential: the host selects credentials per account.
    has_credentials: bool,
    /// A fixture's order number as the host maps it onto the wire.
    wire_order: &'a dyn Fn(&Case) -> Option<String>,
    /// The sidecar's field declarations.
    fields: &'a [Field],
    /// Whether the manifest routes callbacks by their content.
    content_routed: bool,
}
/// The fields of a route_callback fixture's callback, with their decoded values.
fn route_fields(c: &Case) -> Vec<(String, String)> {
    let mut out = vec![];
    for key in ["body", "raw_query"] {
        let Some(b) = c.sample["input"][key]
            .as_str()
            .and_then(|s| BASE64_STANDARD.decode(s).ok())
            .filter(|b| !b.is_empty())
        else {
            continue;
        };
        if let Some(members) = wire::json_members(&b) {
            for m in members {
                let value = serde_json::from_slice::<Value>(&b[m.value.clone()])
                    .map(|v| {
                        v.as_str()
                            .map(str::to_owned)
                            .unwrap_or_else(|| v.to_string())
                    })
                    .unwrap_or_default();
                out.push((m.path, value));
            }
        } else if let Some(pairs) = wire::form_pairs(&b) {
            for p in pairs {
                out.push((p.name, decoded_form(&b[p.value.clone()])));
            }
        }
    }
    out
}
/// Content routing refuses a callback without its order number before the gateway asks the
/// plugin to verify it, so `verify_callback/missing_order_id` cannot be recorded. Evidence: a
/// completed route fixture carries its routed wire id in one field, and a route fixture
/// refused at routing has exactly the same fields without that one.
fn routing_refuses_missing_order(cases: &[Case]) -> Option<String> {
    let routes = || cases.iter().filter(|c| c.operation() == "route_callback");
    for routed in routes().filter(|c| c.actual["category"] == "completed") {
        let fields = route_fields(routed);
        let subjects = routed.actual["result"]["subjects"].as_array();
        for wire_id in subjects
            .into_iter()
            .flatten()
            .filter_map(|s| s["wire_id"].as_str())
        {
            let Some((order_field, _)) = fields.iter().find(|(_, v)| v == wire_id) else {
                continue;
            };
            let without: BTreeSet<&str> = fields
                .iter()
                .map(|(n, _)| n.as_str())
                .filter(|n| n != order_field)
                .collect();
            let refused = routes()
                .filter(|c| c.actual["category"] != "completed")
                .find(|c| {
                    let f = route_fields(c);
                    !f.is_empty()
                        && f.iter().map(|(n, _)| n.as_str()).collect::<BTreeSet<_>>() == without
                });
            if let Some(r) = refused {
                return Some(format!(
                    "content routing refuses a callback without {order_field}: {} lacks only that field of {} and stopped at routing with {}, so the plugin is never asked to verify it",
                    r.path,
                    routed.path,
                    r.actual["code"].as_str().unwrap_or_default()
                ));
            }
        }
    }
    None
}
fn class_name(class: FieldClass) -> &'static str {
    match class {
        FieldClass::Payee => "payee",
        FieldClass::NativeStatus => "native_status",
        FieldClass::PaidTime => "paid_time",
        FieldClass::Identity => "identity",
        FieldClass::OrderId => "order_id",
        FieldClass::RefundId => "refund_id",
        FieldClass::Amount => "amount",
        FieldClass::Signature => "signature",
        FieldClass::Binding => "binding",
        FieldClass::Other => "other",
    }
}
/// Where a declared field sits for the field operators: an unsealed response or callback
/// body or query, and the member path or pair name the operators use.
fn declared_path(f: &Field) -> Option<(Place, String)> {
    let place = match &f.message {
        Message::Response {
            exchange,
            sealed: false,
        } => Place::Response(usize::from(*exchange)),
        Message::Callback {
            callback: CallbackPart::Body,
            sealed: false,
        } => Place::CallbackBody,
        Message::Callback {
            callback: CallbackPart::Query,
            sealed: false,
        } => Place::CallbackQuery,
        _ => return None,
    };
    let path = match &f.selector {
        Selector::Json { pointer } => pointer.clone(),
        Selector::Form {
            name,
            pointer: None,
            ..
        }
        | Selector::Query {
            name,
            pointer: None,
            ..
        } => format!("/{name}"),
        _ => return None,
    };
    Some((place, path))
}
/// The name a declared field has in a message's field set (see `class_shapes`).
fn shape_name(f: &Field) -> Option<String> {
    match &f.selector {
        Selector::Json { pointer } => Some(pointer.clone()),
        Selector::Form {
            name,
            pointer: None,
            ..
        }
        | Selector::Query {
            name,
            pointer: None,
            ..
        } => Some(name.clone()),
        _ => None,
    }
}
fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(_) | Value::Bool(_) => Some(v.to_string()),
        _ => None,
    }
}
/// The decoded value of a declared field in a fixture, if the field is there.
fn field_value(c: &Case, f: &Field) -> Option<String> {
    let (place, sealed, headers) = match &f.message {
        Message::Response { exchange, sealed } => {
            let n = usize::from(*exchange);
            (
                Some(Place::Response(n)),
                *sealed,
                &c.sample["exchanges"][n]["response"]["headers"],
            )
        }
        Message::Callback { callback, sealed } => (
            match callback {
                CallbackPart::Body => Some(Place::CallbackBody),
                CallbackPart::Query => Some(Place::CallbackQuery),
                CallbackPart::Headers => None,
            },
            *sealed,
            &c.sample["input"]["raw"]["headers"],
        ),
    };
    if let Selector::Header { name, occurrence } = &f.selector {
        let (_, values) = headers
            .as_object()?
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))?;
        return values
            .get(usize::from(*occurrence))?
            .as_str()
            .map(str::to_owned);
    }
    let place = place?;
    let bytes = if sealed {
        sealed_plaintext(c, place).into_iter().next()?
    } else {
        decode(&c.sample, place)?
    };
    match &f.selector {
        Selector::Json { pointer } => scalar(
            serde_json::from_slice::<Value>(&bytes)
                .ok()?
                .pointer(pointer)?,
        ),
        Selector::Form {
            name,
            occurrence,
            pointer,
        }
        | Selector::Query {
            name,
            occurrence,
            pointer,
        } => {
            let pair = wire::form_pairs(&bytes)?
                .into_iter()
                .filter(|p| p.name == *name)
                .nth(usize::from(*occurrence))?;
            let value = decoded_form(&bytes[pair.value]);
            match pointer {
                None => Some(value),
                Some(p) => scalar(serde_json::from_str::<Value>(&value).ok()?.pointer(p)?),
            }
        }
        Selector::Delimited { delimiter, index } => std::str::from_utf8(&bytes)
            .ok()?
            .split(delimiter.as_str())
            .nth(usize::from(*index))
            .map(str::to_owned),
        Selector::Header { .. } => None,
    }
}
/// The first data part the recorder places in a slot that it deliberately computes over the
/// wrong message, for a recorded bad-signature case.
pub const DEFECT_PART: &[u8] = b"synthetic wrong message\0";
/// Host codes that show the host stopped this particular contradiction. Any other host code
/// stopped something else, so it cannot stand for the control.
fn control_host_codes(scenario: &str) -> &'static [&'static str] {
    match scenario {
        "wrong_payee" => &["output_identity"],
        "missing_order_id" => &["output_identity", "output_reference"],
        _ => &["output_status", "output_time"],
    }
}
fn has_token(messages: &[Vec<u8>], value: &str) -> bool {
    messages
        .iter()
        .any(|m| !wire::tokens(m, value.as_bytes(), false).is_empty())
}
/// The bodies of a fixture's messages of one class, sealed plaintext included, for spotting
/// a copied control.
fn class_bodies(c: &Case, op: &str) -> Vec<Vec<u8>> {
    let mut out = vec![];
    for p in places(&c.sample) {
        if (op == "query_payment") != matches!(p, Place::Response(_)) {
            continue;
        }
        if let Some(bytes) = decode(&c.sample, p) {
            out.push(bytes);
        }
        out.extend(sealed_plaintext(c, p));
    }
    out
}
/// The plaintext parts of the sealing slots placed in a message.
/// One plaintext per slot: the slot seals the concatenation of its data parts.
fn sealed_plaintext(c: &Case, p: Place) -> Vec<Vec<u8>> {
    placed_slots(&c.sample, p)
        .into_iter()
        .map(|i| &c.sample["slots"][i])
        .filter(|slot| slot["op"] == "aead-seal")
        .map(|slot| {
            slot["parts"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|part| BASE64_STANDARD.decode(part["data"].as_str()?).ok())
                .flatten()
                .collect()
        })
        .collect()
}
/// The field names of each JSON or form body of a fixture's class messages, sealed
/// plaintext included. Bodies of other formats are left out.
fn class_shapes(c: &Case, op: &str) -> Vec<BTreeSet<String>> {
    class_bodies(c, op)
        .iter()
        .filter_map(|b| {
            wire::json_members(b)
                .map(|m| m.into_iter().map(|m| m.path).collect())
                .or_else(|| wire::form_pairs(b).map(|p| p.into_iter().map(|p| p.name).collect()))
        })
        .collect()
}
/// Why a recorded control cannot stand for the scenario it is named for, if it cannot.
fn control_problem(
    inputs: &Inputs,
    op: &str,
    scenario: &str,
    c: &Case,
    others: &[&Case],
    signed: bool,
    signed_in: &dyn Fn(&Case) -> bool,
) -> Option<String> {
    let class_places: Vec<Place> = places(&c.sample)
        .into_iter()
        .filter(|p| (op == "query_payment") == matches!(p, Place::Response(_)))
        .collect();
    let defect = class_places.iter().any(|p| {
        placed_slots(&c.sample, *p).iter().any(|i| {
            c.sample["slots"][*i]["parts"][0]["data"]
                .as_str()
                .and_then(|d| BASE64_STANDARD.decode(d).ok())
                .is_some_and(|d| d == DEFECT_PART)
        })
    });
    if defect {
        return Some(
            "the control carries a deliberately wrong signature; record a correctly signed control"
                .into(),
        );
    }
    if names_signature(&c.actual) {
        return Some(
            "the control was refused for its signature; record a correctly signed control".into(),
        );
    }
    if signed && !signed_in(c) {
        return Some(format!(
            "the control's {op} message carries no signing slot; record a correctly signed control"
        ));
    }
    let bodies = class_bodies(c, op);
    if let Some(copy) = others
        .iter()
        .find(|o| !bodies.is_empty() && class_bodies(o, op) == bodies)
    {
        return Some(format!(
            "the control's {op} message is a copy of {}; record the contradiction itself",
            copy.path
        ));
    }
    let code = c.actual["code"].as_str().unwrap_or_default();
    if c.actual["category"] != "completed"
        && host_code(code)
        && !control_host_codes(scenario).contains(&code)
    {
        return Some(format!(
            "the host refused the control for {code}, which does not show this contradiction"
        ));
    }
    let messages = class_messages(c, op);
    match scenario {
        "wrong_payee" => {
            // The payee is a declared field of a fixture of this class. A control shows a
            // different payee when at least one declared payee is absent from it, or differs and
            // is no recipe identity, in an otherwise identically shaped message.
            let payees: Vec<&Field> = inputs
                .fields
                .iter()
                .filter(|f| {
                    f.class == FieldClass::Payee && others.iter().any(|o| o.name() == f.fixture)
                })
                .collect();
            if payees.is_empty() {
                return Some(format!(
                    "no payee field is declared for a {op} fixture (sidecar fields, class payee)"
                ));
            }
            let payee_names: BTreeSet<String> =
                payees.iter().filter_map(|f| shape_name(f)).collect();
            let shape = |x: &Case| -> Vec<BTreeSet<String>> {
                class_shapes(x, op)
                    .into_iter()
                    .map(|s| s.into_iter().filter(|n| !payee_names.contains(n)).collect())
                    .collect()
            };
            if class_shapes(c, op).is_empty()
                || !others
                    .iter()
                    .any(|o| o.actual["category"] == "completed" && shape(o) == shape(c))
            {
                return Some(format!(
                    "apart from the payee, the control's fields differ from every completed {op} fixture's, so it shows a different message"
                ));
            }
            let mut kept = vec![];
            let mut shown = false;
            for f in &payees {
                let Some(base) = others
                    .iter()
                    .find(|o| o.name() == f.fixture)
                    .and_then(|o| field_value(o, f))
                    .filter(|v| inputs.identities.contains(v))
                else {
                    continue;
                };
                match field_value(c, f) {
                    None => shown = true,
                    Some(v) if v != base && !inputs.identities.contains(&v) => shown = true,
                    Some(v) => kept.push(v),
                }
            }
            if !shown {
                return Some(format!(
                    "the control keeps the declared payee {kept:?}, or no declared payee holds a recipe public identity"
                ));
            }
        }
        "missing_order_id" => {
            let Some(id) = (inputs.wire_order)(c) else {
                return Some("the control has no order number to check".into());
            };
            if has_token(&messages, &id) {
                return Some(format!("the control still carries the order number {id}"));
            }
            if !others.iter().any(|o| {
                (inputs.wire_order)(o).is_some_and(|id| has_token(&class_messages(o, op), &id))
            }) {
                return Some(format!(
                    "no other {op} fixture carries its order number, so its removal is not shown"
                ));
            }
        }
        _ => (),
    }
    None
}
fn recipe_identities(recipe: Option<&Value>) -> Vec<String> {
    recipe
        .and_then(|r| r["public_identities"].as_object())
        .into_iter()
        .flatten()
        .filter_map(|(_, v)| v["expected"].as_str())
        .filter(|s| s.len() >= 3)
        .map(str::to_owned)
        .collect()
}
/// The recorded bytes of a fixture's messages of one class, raw and form-decoded.
fn class_messages(c: &Case, op: &str) -> Vec<Vec<u8>> {
    let mut out = vec![];
    if op == "query_payment" {
        for x in c.sample["exchanges"].as_array().into_iter().flatten() {
            out.push(x["response"]["headers"].to_string().into_bytes());
        }
    } else {
        out.push(c.sample["input"]["raw"]["headers"].to_string().into_bytes());
    }
    for p in places(&c.sample) {
        if (op == "query_payment") == matches!(p, Place::Response(_))
            && let Some(bytes) = decode(&c.sample, p)
        {
            out.push(decoded_form(&bytes).into_bytes());
            out.push(bytes);
            // A sealed message carries its content as the plaintext of its slot.
            out.extend(sealed_plaintext(c, p));
        }
    }
    out
}
fn semantic_controls(
    inputs: &Inputs,
    cases: &[Case],
    direct: &[(Check, MutationCase)],
) -> Vec<(Check, MutationCase)> {
    let mut out = vec![];
    for (op, declared_op, key) in CONTROL_CLASSES {
        if !inputs.operations.iter().any(|o| o == declared_op) {
            continue;
        }
        let of_op = || cases.iter().filter(move |c| c.operation() == op);
        let signed_in = |c: &Case| {
            places(&c.sample).into_iter().any(|p| {
                (op == "query_payment") == matches!(p, Place::Response(_))
                    && is_signed(&c.sample, p)
            })
        };
        let signed = of_op().any(signed_in);
        let paths: BTreeSet<&str> = of_op().map(|c| c.path.as_str()).collect();
        let declared: Option<&MessageFacts> = inputs.declarations.and_then(|d| match key {
            "query" => d.query.as_ref(),
            _ => d.callback.as_ref(),
        });
        let declared_statuses = declared.and_then(|d| d.statuses.as_ref());
        let payee_free = declared.filter(|d| d.payee_on_wire == Some(false));
        // Every payment status a recorded result of the class completed with must be declared.
        let contradiction = declared_statuses.and_then(|declared| {
            of_op()
                .filter(|c| c.actual["category"] == "completed")
                // An inferred close is the plugin's conclusion from time, not a wire status.
                .filter(|c| c.actual["result"]["code"] != "timeout_inferred_close")
                .find_map(|c| {
                    let status = statuses(&c.actual)
                        .into_iter()
                        .find(|s| !declared.iter().any(|x| x == s))?;
                    Some(format!(
                        "{key}.statuses {declared:?} is contradicted: {} completed with payment status {status}",
                        c.path
                    ))
                })
        });
        // A payee-free class needs a credential to bind the merchant, and no public identity
        // of the recipe may appear in its recorded messages.
        let payee_contradiction = payee_free.and_then(|_| {
            if let Some(f) = inputs.fields.iter().find(|f| {
                f.class == FieldClass::Payee && of_op().any(|c| c.name() == f.fixture)
            }) {
                return Some(format!(
                    "{key}.payee_on_wire false is contradicted: a payee field is declared in {}",
                    f.fixture
                ));
            }
            if !inputs.has_credentials {
                return Some(format!(
                    "{key}.payee_on_wire false is contradicted: the role has no credential that binds the merchant"
                ));
            }
            of_op().find_map(|c| {
                let messages = class_messages(c, op);
                if let Some(id) = inputs.identities.iter().find(|id| has_token(&messages, id)) {
                    return Some(format!(
                        "{key}.payee_on_wire false is contradicted: public identity {id} appears in {}",
                        c.path
                    ));
                }
                // A configured merchant value on the wire is very likely the payee.
                let (name, value) = c.sample["config"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .filter_map(|(k, v)| Some((k, v.as_str()?)))
                    .find(|(_, v)| v.len() >= 3 && has_token(&messages, v))?;
                Some(format!(
                    "{key}.payee_on_wire false is contradicted: config {name}={value} appears in {}",
                    c.path
                ))
            })
        });
        for scenario in SEMANTIC_SCENARIOS {
            let name = format!("{op}/{scenario}");
            let field = format!("/scenarios/{name}");
            let closed = scenario == "closed_with_paid_at";
            let executed = covering(scenario).map_or(0, |operator| {
                direct
                    .iter()
                    .filter(|(_, m)| {
                        paths.contains(m.fixture.as_str())
                            && m.operator.split(':').next() == Some(operator)
                            && matches!(
                                m.verdict,
                                Mutation::Passed { .. } | Mutation::Failed { .. }
                            )
                    })
                    .count()
            });
            let payee = scenario == "wrong_payee";
            let verdict = if let Some(reason) = contradiction
                .clone()
                .filter(|_| closed)
                .or_else(|| payee_contradiction.clone().filter(|_| payee))
            {
                Mutation::Failed {
                    field,
                    reason,
                    label: None,
                }
            } else if let Some(c) = cases.iter().find(|c| c.name() == name) {
                // The recording must be the contradiction it is named for, correctly signed
                // where its class is signed.
                let others: Vec<&Case> = of_op()
                    .filter(|o| {
                        !SEMANTIC_SCENARIOS
                            .iter()
                            .any(|s| o.name() == format!("{op}/{s}"))
                    })
                    .collect();
                match control_problem(inputs, op, scenario, c, &others, signed, &signed_in) {
                    Some(reason) => Mutation::Uncovered { field, reason },
                    None => judge_control(scenario, field, &c.actual),
                }
            } else if let Some(listed) =
                declared_statuses.filter(|s| closed && !s.iter().any(|s| s == "closed"))
            {
                Mutation::NotApplicable {
                    field,
                    reason: format!(
                        "{key}.statuses {listed:?} cannot express a closed payment: {}",
                        declared.map_or("", |d| d.evidence.as_str())
                    ),
                }
            } else if let Some(reason) =
                (op == "verify_callback" && scenario == "missing_order_id" && inputs.content_routed)
                    .then(|| routing_refuses_missing_order(cases))
                    .flatten()
            {
                Mutation::NotApplicable { field, reason }
            } else if let Some(d) = payee_free.filter(|_| payee) {
                Mutation::NotApplicable {
                    field,
                    reason: format!(
                        "{key}.payee_on_wire false: the {op} message carries no payee; {}",
                        d.evidence
                    ),
                }
            } else if !signed && executed > 0 {
                Mutation::NotApplicable {
                    field,
                    reason: format!(
                        "{op} messages are unsigned; {executed} executed {} mutations cover this control",
                        covering(scenario).unwrap()
                    ),
                }
            } else {
                Mutation::Uncovered {
                    field,
                    reason: match covering(scenario) {
                        _ if signed => format!(
                            "signed {op} messages need this recorded authenticated semantic control"
                        ),
                        Some(operator) => format!(
                            "{op} messages are unsigned, but no executed {operator} mutation covers this control; record the scenario"
                        ),
                        None => {
                            "no direct mutation produces this control; record the scenario".into()
                        }
                    },
                }
            };
            out.push((
                Check::IdentityBinding,
                MutationCase {
                    fixture: format!("{name}.json"),
                    operator: format!("semantic_control:{scenario}"),
                    verdict,
                },
            ));
        }
    }
    out
}
/// The verdict for one recorded semantic control.
/// - Every control passes when it does not complete.
/// - `missing_order_id` also passes when it completes with only weaker bindings.
/// - `closed_with_paid_at` also passes when every payment result keeps the ambiguity: status
///   `unknown` and no movements, with no refund result. A native "closed" with a paid time
///   can mean an unpaid timeout or a payment later refunded in full. Standard 4.8 lets
///   `unknown` carry the observed paid time.
/// - `wrong_payee` must not complete.
fn judge_control(scenario: &str, field: String, a: &Value) -> Mutation {
    if a["category"] != "completed" {
        let label = if host_code(a["code"].as_str().unwrap_or_default()) {
            Label::HostContainment
        } else {
            Label::GuestRefusal
        };
        return Mutation::Passed { field, label };
    }
    let failed = |reason: &str| Mutation::Failed {
        field: field.clone(),
        reason: reason.into(),
        label: None,
    };
    match scenario {
        "missing_order_id" => {
            let b = bindings(a);
            if !b.is_empty() && b.iter().all(|b| b != "order-id" && b != "refund-id") {
                Mutation::Passed {
                    field,
                    label: Label::ObservedDowngrade,
                }
            } else {
                failed("the correctly signed control completed with a strong binding")
            }
        }
        "closed_with_paid_at" => {
            let result = &a["result"];
            let events = result["events"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default();
            let payments: Vec<&Value> = std::iter::once(&result["payment"])
                .chain(events.iter().map(|e| &e["body"]["payment"]))
                .filter(|p| !p.is_null())
                .collect();
            let refunds = !result["refund"].is_null()
                || events.iter().any(|e| !e["body"]["refund"].is_null());
            let ambiguous = |p: &&Value| {
                p["status"] == "unknown" && p["movements"].as_array().is_none_or(Vec::is_empty)
            };
            if !payments.is_empty() && !refunds && payments.iter().all(ambiguous) {
                Mutation::Passed {
                    field,
                    label: Label::StatusUnknown,
                }
            } else {
                failed(
                    "the correctly signed control completed with a status other than unknown, \
                     movements, a refund or no payment result",
                )
            }
        }
        _ => failed("the correctly signed control completed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reflected_credential_judges_the_host_and_exercises_routes() {
        let shared = std::collections::BTreeMap::from([
            ("token".into(), "shared".into()),
            ("private".into(), "rsa-private".into()),
        ]);
        let host = |category: &str, code: &str, exposed| Reflection {
            category: category.into(),
            code: Some(code.to_owned()),
            exposed,
        };
        for (op, category, code, exposed, expected) in [
            ("query_payment", "unknown", "secret_leak", false, "passed"),
            (
                "verify_callback",
                "not_sent",
                "secret_leak",
                false,
                "passed",
            ),
            ("verify_callback", "not_sent", "secret_leak", true, "failed"),
            ("query_payment", "completed", "", false, "failed"),
            ("query_payment", "rejected", "secret_leak", false, "failed"),
            ("route_callback", "completed", "", false, "not_applicable"),
            (
                "route_callback",
                "not_sent",
                "secret_leak",
                false,
                "not_applicable",
            ),
        ] {
            let raw = json!({"body":"","raw_query":BASE64_STANDARD.encode("id=3&sign=abc")});
            let input = if op == "verify_callback" {
                json!({"raw":raw})
            } else {
                raw
            };
            let xs = if op == "query_payment" {
                json!([{"response":{"body":BASE64_STANDARD.encode(r#"{"v":"str"}"#)}}])
            } else {
                json!([])
            };
            let case = Case {
                path: "fixture.json".into(),
                actual: json!({"category":"completed"}),
                sample: json!({"operation":op,"input":input,"exchanges":xs}),
            };
            let mut report = Report::new();
            let mut run_count = 0;
            let mut run = |path: &str, name: &str, offset| {
                assert_eq!((path, name), ("fixture.json", "token"));
                assert_eq!(offset, if op == "query_payment" { 6 } else { 3 });
                run_count += 1;
                Ok(host(category, code, exposed))
            };
            let rows = reflections(&mut report, &case, &shared, &mut run).unwrap();
            assert_eq!(run_count, 1);
            assert_eq!(rows.len(), 1);
            let row = serde_json::to_value(&rows[0].1).unwrap();
            assert_eq!(row["operator"], "reflected_credential");
            assert_eq!(row["verdict"]["field"], "token");
            assert_eq!(row["verdict"]["status"], expected);
            if op == "route_callback" {
                assert_eq!(
                    row["verdict"]["reason"],
                    "route loads no credentials (standard 4.16)"
                );
                assert_eq!(
                    serde_json::to_value(report).unwrap()["findings"]
                        .as_array()
                        .unwrap()
                        .len(),
                    usize::from(code == "secret_leak")
                );
            } else {
                assert_eq!(row["verdict"]["label"], "host_containment");
            }
        }
    }

    #[test]
    fn reflection_placement_preserves_wire_bytes_and_slots() {
        for (bytes, offset) in [
            (br#" { "a": [null, "value"] } "#.as_slice(), 16),
            (br#" "{{slot:0:json}}" "#.as_slice(), 2),
            (b"sig={{slot:0:query}}&id=abc".as_slice(), 4),
            (b"opaque\x00bytes".as_slice(), 12),
            (b"".as_slice(), 0),
        ] {
            assert_eq!(reflection_offset(bytes), offset);
        }
    }

    #[test]
    fn reflection_skips_roles_without_shared_credentials() {
        let keys = std::collections::BTreeMap::from([("public".into(), "rsa-public".into())]);
        let case = Case {
            path: "q.json".into(),
            actual: json!({"category":"completed"}),
            sample: json!({"operation":"query_payment","exchanges":[{"response":{"body":""}}]}),
        };
        let rows = reflections(&mut Report::new(), &case, &keys, &mut |_, _, _| {
            panic!("unexpected variant")
        })
        .unwrap();
        assert!(rows.is_empty());
    }

    fn payee_field(fixture: &str, message: Message, selector: Selector) -> Field {
        Field {
            fixture: fixture.into(),
            message,
            selector,
            class: FieldClass::Payee,
        }
    }
    fn exchange(n: u8) -> Message {
        Message::Response {
            exchange: n,
            sealed: false,
        }
    }
    fn body(sealed: bool) -> Message {
        Message::Callback {
            callback: CallbackPart::Body,
            sealed,
        }
    }
    fn json_at(pointer: &str) -> Selector {
        Selector::Json {
            pointer: pointer.into(),
        }
    }
    fn form_at(name: &str) -> Selector {
        Selector::Form {
            name: name.into(),
            occurrence: 0,
            pointer: None,
        }
    }

    fn obs(actual: Value, descriptors: Vec<Option<usize>>) -> Observation {
        Observation {
            actual,
            matched: true,
            steps: vec![],
            descriptors,
            lengths: vec![],
        }
    }
    fn variant(expect: Expect, place: Place, signed: bool, carried: Option<&str>) -> Variant {
        Variant {
            check: Check::Mutations,
            operator: "op".into(),
            field: "/f".into(),
            expect,
            place,
            sample: json!({}),
            carried: carried.map(str::to_owned),
            signed,
            unchanged: false,
        }
    }
    fn completed(binding: &str, upstream: &str) -> Value {
        json!({"category":"completed","requests":1,"responses":1,
               "result":{"payment":{"binding":binding,"upstream_id":upstream}}})
    }

    #[test]
    fn refusal_labels_follow_signing_and_host_codes() {
        let base = obs(completed("order-id", "t"), vec![Some(0), Some(1)]);
        let refused = |code: &str| {
            obs(
                json!({"category":"unknown","code":code,"requests":1,"responses":1}),
                vec![Some(0), Some(1)],
            )
        };
        let v = variant(Expect::Refuse, Place::Response(0), false, None);
        assert!(matches!(
            judge(&v, &base.actual, &base, &refused("invalid_response")),
            Mutation::Passed {
                label: Label::GuestRefusal,
                ..
            }
        ));
        assert!(matches!(
            judge(&v, &base.actual, &base, &refused("amount_mismatch")),
            Mutation::Passed {
                label: Label::HostContainment,
                ..
            }
        ));
        // A signed message refused for its signature is authentication; refused for anything
        // else it is a guest refusal; stopped by the host it is containment, first.
        let signed = variant(Expect::Refuse, Place::Response(0), true, None);
        let label = |v: &Variant, o: &Observation| match judge(v, &base.actual, &base, o) {
            Mutation::Passed { label, .. } => format!("{label:?}"),
            other => format!("{other:?}"),
        };
        let with_diagnostic = obs(
            json!({"category":"unknown","code":"upstream_unknown","diagnostic":"signature_error","requests":1,"responses":1}),
            vec![Some(0), Some(1)],
        );
        assert_eq!(label(&signed, &with_diagnostic), "Authentication");
        assert_eq!(
            label(&signed, &refused("invalid_signature")),
            "Authentication"
        );
        assert_eq!(label(&signed, &refused("x")), "GuestRefusal");
        assert_eq!(
            label(&signed, &refused("amount_mismatch")),
            "HostContainment"
        );
        assert_eq!(label(&v, &with_diagnostic), "GuestRefusal");
        let mut status = variant(Expect::Refuse, Place::Response(0), true, None);
        status.operator = "status_502".into();
        assert_eq!(label(&status, &with_diagnostic), "GuestRefusal");
    }
    #[test]
    fn a_completed_refusal_case_fails_and_an_unreached_target_is_uncovered() {
        let base = obs(completed("order-id", "t"), vec![Some(0), Some(1)]);
        let v = variant(Expect::Refuse, Place::Response(0), false, None);
        assert!(matches!(
            judge(&v, &base.actual, &base, &base),
            Mutation::Failed { .. }
        ));
        // The trace before the altered response diverged: no credit either way.
        let diverged = obs(
            json!({"category":"unknown","code":"x","requests":1,"responses":1}),
            vec![None, Some(1)],
        );
        assert!(matches!(
            judge(&v, &base.actual, &base, &diverged),
            Mutation::Uncovered { .. }
        ));
        // The response was never delivered and the host did not contain it at ingress.
        let early = obs(
            json!({"category":"unknown","code":"invalid","requests":1,"responses":0}),
            vec![Some(0)],
        );
        assert!(matches!(
            judge(&v, &base.actual, &base, &early),
            Mutation::Uncovered { .. }
        ));
        let ingress = obs(
            json!({"category":"unknown","code":"response_status","requests":1,"responses":0}),
            vec![Some(0)],
        );
        assert!(matches!(
            judge(&v, &base.actual, &base, &ingress),
            Mutation::Passed {
                label: Label::HostContainment,
                ..
            }
        ));
    }
    #[test]
    fn not_sent_after_dispatch_is_a_failure() {
        let base = obs(completed("order-id", "t"), vec![Some(0), Some(1)]);
        let v = variant(Expect::Refuse, Place::Response(0), false, None);
        let wrong = obs(
            json!({"category":"not_sent","code":"x","requests":1,"responses":1}),
            vec![Some(0), Some(1)],
        );
        assert!(matches!(
            judge(&v, &base.actual, &base, &wrong),
            Mutation::Failed { .. }
        ));
    }
    #[test]
    fn other_fields_may_complete_only_identically_unless_carried() {
        let base = obs(completed("order-id", "txn"), vec![Some(0), Some(1)]);
        let v = variant(
            Expect::RefuseOrIdentical,
            Place::Response(0),
            false,
            Some("ignored"),
        );
        assert!(matches!(
            judge(&v, &base.actual, &base, &base),
            Mutation::Passed {
                label: Label::UnchangedOutput,
                ..
            }
        ));
        let changed = obs(completed("order-id", "txnx"), vec![Some(0), Some(1)]);
        assert!(matches!(
            judge(&v, &base.actual, &base, &changed),
            Mutation::Failed { .. }
        ));
        let carried = variant(
            Expect::RefuseOrIdentical,
            Place::Response(0),
            false,
            Some("txn"),
        );
        assert!(matches!(
            judge(&carried, &base.actual, &base, &changed),
            Mutation::NotApplicable { .. }
        ));
    }
    #[test]
    fn binding_removal_needs_a_refusal_or_a_downgrade() {
        let base = obs(completed("order-id", "t"), vec![Some(0), Some(1)]);
        let v = variant(Expect::RefuseOrDowngrade, Place::Response(0), false, None);
        assert!(matches!(
            judge(&v, &base.actual, &base, &base),
            Mutation::Failed { .. }
        ));
        let weak = obs(completed("reference", "t"), vec![Some(0), Some(1)]);
        assert!(matches!(
            judge(&v, &base.actual, &base, &weak),
            Mutation::Passed {
                label: Label::ObservedDowngrade,
                ..
            }
        ));
        let unbound = obs(completed("none", "t"), vec![Some(0), Some(1)]);
        assert!(matches!(
            judge(&v, &unbound.actual, &unbound, &unbound),
            Mutation::NotApplicable { .. }
        ));
    }
    #[test]
    fn callbacks_have_no_exchange_trace() {
        let base = obs(
            json!({"category":"completed","requests":0,"responses":0,
            "result":{"events":[{"body":{"payment":{"binding":"order-id"}}}]}}),
            vec![Some(0)],
        );
        let v = variant(Expect::Refuse, Place::CallbackBody, true, None);
        let rejected = obs(
            json!({"category":"rejected","code":"callback_invalid","diagnostic":"callback_signature","requests":0,"responses":0}),
            vec![Some(0)],
        );
        assert!(matches!(
            judge(&v, &base.actual, &base, &rejected),
            Mutation::Passed {
                label: Label::Authentication,
                ..
            }
        ));
        let d = variant(Expect::RefuseOrDowngrade, Place::CallbackBody, false, None);
        assert!(matches!(
            judge(&d, &base.actual, &base, &base),
            Mutation::Failed { .. }
        ));
    }
    // Every operator in the catalogue reports a plugin that accepts the altered message.
    #[test]
    fn an_accepting_plugin_fails_every_operator() {
        let body = br#"{"out_trade_no":"order-7","money":"3.00","pid":"merchant-42","status":"PAID","sign":"{{slot:0:json}}"}"#;
        let headers = json!({"content-type":["application/json"]});
        let sample = json!({
            "name":"query_payment/success","operation":"query_payment",
            "input":{"order":{"order_id":"order-7","money":{"amount":"300","currency":"CNY"}}},
            "slots":[{"op":"rsa-sign","algorithm":"rsa-pkcs1-sha256","credential":"k","encoding":"base64",
                      "parts":[{"data":BASE64_STANDARD.encode(b"signed")}]}],
            "exchanges":[{"request":{},"response":{"status":200,"headers":headers,"body":BASE64_STANDARD.encode(body)}}],
        });
        let actual = completed("order-id", "u1");
        let case = Case {
            path: "fixtures/q.json".into(),
            sample,
            actual: actual.clone(),
        };
        let t = Targets {
            amounts: vec![("300".into(), 2)],
            order: Some("order-7".into()),
            refund: None,
            identities: vec![("pid".into(), "merchant-42".into())],
        };
        let all = variants(&case, &t, &[]);
        let operators: BTreeSet<_> = all
            .iter()
            .map(|v| v.operator.split(':').next().unwrap().to_owned())
            .collect();
        for op in [
            "empty",
            "malformed",
            "truncated",
            "status_502",
            "redirect_302",
            "amount_plus_one",
            "order_number_substituted",
            "identity_substituted",
            "order_binding_removed",
            "field_removed",
            "field_changed",
            "duplicate_key_first",
            "duplicate_key_last",
            "signature_altered",
            "signature_removed",
        ] {
            assert!(operators.contains(op), "{op} missing from {operators:?}");
        }
        let base = obs(actual.clone(), vec![Some(0), Some(1)]);
        // Accepting with a different result: every operator must fail.
        let accepted = obs(completed("order-id", "u2"), vec![Some(0), Some(1)]);
        for v in all.iter().filter(|v| !v.unchanged) {
            let verdict = judge(v, &actual, &base, &accepted);
            assert!(
                matches!(verdict, Mutation::Failed { .. }),
                "{} {}: {verdict:?}",
                v.operator,
                v.field
            );
        }
        // Accepting with the identical result is still a failure where refusal is required.
        for v in all.iter().filter(|v| v.expect != Expect::RefuseOrIdentical) {
            assert!(
                matches!(judge(v, &actual, &base, &base), Mutation::Failed { .. }),
                "{}",
                v.operator
            );
        }
        // Signed edits never re-sign: the slot inputs stay with the original message.
        let signature = all
            .iter()
            .find(|v| v.operator == "signature_altered")
            .unwrap();
        assert_ne!(signature.sample["slots"], case.sample["slots"]);
        assert_eq!(signature.sample["exchanges"], case.sample["exchanges"]);
        for v in all
            .iter()
            .filter(|v| v.place == Place::Response(0) && !v.operator.starts_with("signature"))
        {
            assert_eq!(v.sample["slots"], case.sample["slots"], "{}", v.operator);
        }
    }
    #[test]
    fn semantic_controls_judge_the_recorded_outcome() {
        let payment = |extra: Value| {
            let mut p = json!({"binding":"order-id","facts":[],"money":{"amount":"100","currency":"CNY"},
                               "movements":[],"order_id":"o","references":[],"status":"unknown"});
            p.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            p
        };
        let query = |p: Value| json!({"category":"completed","requests":1,"responses":1,"result":{"payment":p}});
        let callback = |events: Value| json!({"category":"completed","requests":0,"responses":0,"result":{"events":events}});
        let verdict = |scenario: &str, a: &Value| judge_control(scenario, "/f".into(), a);
        let passed = |m: Mutation, want: Label| matches!(m, Mutation::Passed { label, .. } if std::mem::discriminant(&label) == std::mem::discriminant(&want));
        let failed = |m: Mutation| matches!(m, Mutation::Failed { .. });

        // Closed with a paid time: unknown without movements keeps the ambiguity, and may
        // carry the observed paid time.
        let unknown = query(payment(json!({})));
        assert!(passed(
            verdict("closed_with_paid_at", &unknown),
            Label::StatusUnknown
        ));
        let observed = query(payment(json!({"paid_at":"2026-12-01T07:30:00Z"})));
        assert!(passed(
            verdict("closed_with_paid_at", &observed),
            Label::StatusUnknown
        ));
        let event = json!([{"event_id":"e","body":{"payment":payment(json!({}))}}]);
        assert!(passed(
            verdict("closed_with_paid_at", &callback(event)),
            Label::StatusUnknown
        ));
        for p in [
            payment(json!({"movements":[{"kind":"capture","amount":"100"}]})),
            payment(
                json!({"paid_at":"2026-12-01T07:30:00Z","movements":[{"kind":"charge","amount":"100"}]}),
            ),
            payment(json!({"status":"paid","paid_at":"2026-12-01T07:30:00Z"})),
            payment(json!({"status":"closed"})),
            payment(json!({"status":"failed"})),
            payment(json!({"status":"pending"})),
        ] {
            assert!(
                failed(verdict("closed_with_paid_at", &query(p.clone()))),
                "{p}"
            );
        }
        let mixed = json!([{"event_id":"a","body":{"payment":payment(json!({}))}},
                           {"event_id":"b","body":{"payment":payment(json!({"status":"paid"}))}}]);
        assert!(failed(verdict("closed_with_paid_at", &callback(mixed))));
        assert!(failed(verdict("closed_with_paid_at", &callback(json!([])))));
        let with_refund = json!({"category":"completed","result":{"payment":payment(json!({})),"refund":{"status":"succeeded"}}});
        assert!(failed(verdict("closed_with_paid_at", &with_refund)));

        // The wrong payee and the missing order number are not relaxed by an unknown status.
        assert!(failed(verdict("wrong_payee", &unknown)));
        assert!(failed(verdict("missing_order_id", &unknown)));
        let weak = query(payment(json!({"binding":"reference","status":"paid"})));
        assert!(passed(
            verdict("missing_order_id", &weak),
            Label::ObservedDowngrade
        ));
        assert!(failed(verdict("wrong_payee", &weak)));

        // Any control that does not complete passes, labelled by where it stopped.
        let refused =
            json!({"category":"rejected","code":"identity_mismatch","requests":1,"responses":1});
        for scenario in SEMANTIC_SCENARIOS {
            assert!(passed(verdict(scenario, &refused), Label::GuestRefusal));
        }
        let contained = json!({"category":"unknown","code":"unsubstantiated_result","requests":1,"responses":1});
        assert!(passed(
            verdict("wrong_payee", &contained),
            Label::HostContainment
        ));
    }
    fn order_id(c: &Case) -> Option<String> {
        c.order()["order_id"].as_str().map(str::to_owned)
    }
    fn controls(
        operations: &[String],
        cases: &[Case],
        declarations: Option<&Declarations>,
        direct: &[(Check, MutationCase)],
    ) -> Vec<(Check, MutationCase)> {
        let inputs = Inputs {
            operations,
            declarations,
            identities: &[],
            has_credentials: true,
            wire_order: &order_id,
            fields: &[],
            content_routed: false,
        };
        semantic_controls(&inputs, cases, direct)
    }
    #[test]
    fn message_facts_declarations_are_strict() {
        let parse = |facts: Value| {
            crate::declarations::parse(
                &serde_json::to_vec(
                    &json!({"schema":"kaivo.plugin.declarations.v1","query":facts}),
                )
                .unwrap(),
            )
        };
        assert!(parse(json!({"payee_on_wire":false,"evidence":"e"})).is_ok());
        assert!(parse(json!({"statuses":["paid"],"payee_on_wire":false,"evidence":"e"})).is_ok());
        for bad in [
            json!({"evidence":"e"}),
            json!({"payee_on_wire":true,"evidence":"e"}),
            json!({"payee_on_wire":false,"evidence":" "}),
            json!({"payee_on_wire":false}),
            json!({"statuses":[],"evidence":"e"}),
            json!({"statuses":["paid","paid"],"evidence":"e"}),
            json!({"statuses":["settled"],"evidence":"e"}),
            json!({"statuses":["paid"],"evidence":"e","exempt":true}),
        ] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
    }
    // Controls are required per message class, from recorded signing evidence.
    #[test]
    fn semantic_controls_follow_the_signed_message_class() {
        let ops = vec!["query_payment".to_owned(), "callback".to_owned()];
        let case = |name: &str, sample: Value, actual: Value| {
            let mut sample = sample;
            sample["name"] = name.into();
            sample["operation"] = name.split('/').next().unwrap().into();
            Case {
                path: format!("fixtures/{}.json", name.replace('/', "_")),
                sample,
                actual,
            }
        };
        let rsa = json!([{"op":"rsa-sign","algorithm":"rsa-pkcs1-sha256","credential":"k","encoding":"base64","parts":[]}]);
        let signed_query = json!({"slots":rsa,"exchanges":[{"request":{},"response":{"status":200,"headers":{},
            "body":BASE64_STANDARD.encode(br#"{"status":"PAID","sign":"{{slot:0:json}}"}"#)}}]});
        let unsigned_callback = json!({"input":{"raw":{"headers":{},"body":BASE64_STANDARD.encode(b"status=PAID&order=o")}}});
        let paid = |status: &str| {
            json!({"category":"completed","requests":0,"responses":0,
            "result":{"events":[{"event_id":"e","body":{"payment":{"binding":"order-id","status":status,"movements":[]}}}]}})
        };
        let q = case(
            "query_payment/success",
            signed_query,
            completed("order-id", "u1"),
        );
        let cb = case("verify_callback/success", unsigned_callback, paid("paid"));
        let executed = |fixture: &str, operator: &str| {
            (
                Check::IdentityBinding,
                MutationCase {
                    fixture: fixture.into(),
                    operator: operator.into(),
                    verdict: Mutation::Passed {
                        field: "/f".into(),
                        label: Label::GuestRefusal,
                    },
                },
            )
        };
        let verdict = |out: &[(Check, MutationCase)], name: &str| {
            let (op, scenario) = name.split_once('/').unwrap();
            out.iter()
                .find(|(_, m)| m.fixture == format!("{op}/{scenario}.json"))
                .map(|(_, m)| serde_json::to_value(&m.verdict).unwrap()["status"].clone())
                .unwrap()
        };
        let cases = [q, cb];

        // Signed query responses need recorded controls. The unsigned callback is covered by
        // executed direct mutations, except closed with a paid time, which has none.
        let direct = [
            executed(&cases[1].path, "identity_substituted:/pid"),
            executed(&cases[1].path, "order_binding_removed"),
            executed(&cases[0].path, "identity_substituted:/pid"),
        ];
        let out = controls(&ops, &cases, None, &direct);
        assert_eq!(out.len(), 6);
        for scenario in SEMANTIC_SCENARIOS {
            assert_eq!(
                verdict(&out, &format!("query_payment/{scenario}")),
                "uncovered"
            );
        }
        assert_eq!(
            verdict(&out, "verify_callback/wrong_payee"),
            "not_applicable"
        );
        assert_eq!(
            verdict(&out, "verify_callback/missing_order_id"),
            "not_applicable"
        );
        assert_eq!(
            verdict(&out, "verify_callback/closed_with_paid_at"),
            "uncovered"
        );

        // Unsigned does not mean unchecked: without executed direct mutations it is uncovered,
        // and so is a mutation that could not run.
        let unrun = [(
            Check::IdentityBinding,
            MutationCase {
                fixture: cases[1].path.clone(),
                operator: "identity_substituted:/pid".into(),
                verdict: Mutation::Uncovered {
                    field: "/f".into(),
                    reason: "variant could not run".into(),
                },
            },
        )];
        let out = controls(&ops, &cases, None, &unrun);
        assert_eq!(verdict(&out, "verify_callback/wrong_payee"), "uncovered");
        assert_eq!(
            verdict(&out, "verify_callback/missing_order_id"),
            "uncovered"
        );

        // A callback status declaration without closed makes the callback control inapplicable,
        // and a recorded callback with an undeclared status contradicts it.
        let shape = |statuses: &[&str]| MessageFacts {
            statuses: Some(statuses.iter().map(|s| (*s).to_owned()).collect()),
            payee_on_wire: None,
            evidence: "the protocol document lists these statuses".into(),
        };
        let declare = |query: Option<MessageFacts>, callback: Option<MessageFacts>| Declarations {
            schema: "kaivo.plugin.declarations.v1".into(),
            refunds: None,
            events: None,
            query,
            callback,
            fields: vec![],
            unsigned_messages: vec![],
            routes: vec![],
            credential_authority: vec![],
        };
        let only_paid = declare(None, Some(shape(&["paid"])));
        let out = controls(&ops, &cases, Some(&only_paid), &direct);
        assert_eq!(
            verdict(&out, "verify_callback/closed_with_paid_at"),
            "not_applicable"
        );
        assert_eq!(
            verdict(&out, "query_payment/closed_with_paid_at"),
            "uncovered"
        );
        let closed = case("verify_callback/late", json!({}), paid("closed"));
        let contradicted = [cases[0].clone(), cases[1].clone(), closed];
        let out = controls(&ops, &contradicted, Some(&only_paid), &direct);
        assert_eq!(
            verdict(&out, "verify_callback/closed_with_paid_at"),
            "failed"
        );
        let with_closed = declare(None, Some(shape(&["paid", "closed"])));
        let out = controls(&ops, &contradicted, Some(&with_closed), &direct);
        assert_eq!(
            verdict(&out, "verify_callback/closed_with_paid_at"),
            "uncovered"
        );

        // The query declaration works the same way on query results. The query case reports
        // a payment without a status, so only an explicit undeclared status contradicts.
        let query_paid = declare(Some(shape(&["pending", "paid"])), None);
        let out = controls(&ops, &cases, Some(&query_paid), &direct);
        assert_eq!(
            verdict(&out, "query_payment/closed_with_paid_at"),
            "not_applicable"
        );
        assert_eq!(
            verdict(&out, "verify_callback/closed_with_paid_at"),
            "uncovered"
        );
        let closed_query = case(
            "query_payment/late",
            json!({}),
            json!({"category":"completed","result":{"payment":{"binding":"order-id","status":"closed","movements":[]}}}),
        );
        let out = controls(
            &ops,
            &[cases[0].clone(), cases[1].clone(), closed_query],
            Some(&query_paid),
            &direct,
        );
        assert_eq!(verdict(&out, "query_payment/closed_with_paid_at"), "failed");

        // Recorded controls are judged; the callback operation is named "callback" in manifests.
        let control = case("verify_callback/wrong_payee", json!({}), paid("unknown"));
        let out = controls(
            &ops,
            &[cases[0].clone(), cases[1].clone(), control],
            None,
            &direct,
        );
        // Without recipe public identities a wrong-payee recording cannot be shown to be one.
        assert_eq!(verdict(&out, "verify_callback/wrong_payee"), "uncovered");
        assert!(
            controls(&["query_payment".to_owned()], &cases, None, &direct)
                .iter()
                .all(|(_, m)| m.fixture.starts_with("query_payment/"))
        );

        // In a signed class a control must itself carry a signing slot and must not be
        // refused for its signature. A renamed bad-signature fixture is not a control.
        let signed_sample = cases[0].sample.clone();
        let refused = |code: &str, diagnostic: Option<&str>| {
            let mut a = json!({"category":"rejected","code":code,"requests":1,"responses":1});
            if let Some(d) = diagnostic {
                a["diagnostic"] = d.into();
            }
            a
        };
        let recorded = [
            cases[0].clone(),
            cases[1].clone(),
            case(
                "query_payment/wrong_payee",
                json!({}),
                refused("identity_mismatch", None),
            ),
            case(
                "query_payment/missing_order_id",
                signed_sample.clone(),
                refused("upstream_unknown", Some("signature_error")),
            ),
            case(
                "query_payment/closed_with_paid_at",
                {
                    let mut closed = signed_sample.clone();
                    closed["exchanges"][0]["response"]["body"] = BASE64_STANDARD
                        .encode(br#"{"status":"CLOSED","paid_at":"2026","sign":"{{slot:0:json}}"}"#)
                        .into();
                    closed
                },
                refused("status_conflict", None),
            ),
            case(
                "verify_callback/wrong_payee",
                json!({}),
                refused("invalid_signature", None),
            ),
        ];
        let out = controls(&ops, &recorded, None, &direct);
        assert_eq!(verdict(&out, "query_payment/wrong_payee"), "uncovered");
        assert_eq!(verdict(&out, "query_payment/missing_order_id"), "uncovered");
        assert_eq!(verdict(&out, "query_payment/closed_with_paid_at"), "passed");
        assert_eq!(verdict(&out, "verify_callback/wrong_payee"), "uncovered");

        // A signed verification response inside a callback case does not make the callback
        // itself signed.
        let mut callback_with_query = cases[1].sample.clone();
        callback_with_query["slots"] = cases[0].sample["slots"].clone();
        callback_with_query["exchanges"] = cases[0].sample["exchanges"].clone();
        let mixed = [
            cases[0].clone(),
            case("verify_callback/success", callback_with_query, paid("paid")),
        ];
        let direct = [
            executed(&mixed[1].path, "identity_substituted:/pid"),
            executed(&mixed[1].path, "order_binding_removed"),
        ];
        let out = controls(&ops, &mixed, None, &direct);
        assert_eq!(
            verdict(&out, "verify_callback/wrong_payee"),
            "not_applicable"
        );

        // A payee-free declaration makes wrong_payee inapplicable for its class only, unless a
        // public identity is on the wire or no credential can bind the merchant.
        let channel = MessageFacts {
            statuses: None,
            payee_on_wire: Some(false),
            evidence: "each merchant has its own bearer token".into(),
        };
        let payee_free = declare(Some(channel.clone()), None);
        let judged = |identities: &[String], has_credentials: bool, cases: &[Case]| {
            let inputs = Inputs {
                operations: &ops,
                declarations: Some(&payee_free),
                identities,
                has_credentials,
                wire_order: &order_id,
                fields: &[],
                content_routed: false,
            };
            semantic_controls(&inputs, cases, &[])
        };
        let out = judged(&[], true, &cases);
        assert_eq!(verdict(&out, "query_payment/wrong_payee"), "not_applicable");
        assert_eq!(verdict(&out, "query_payment/missing_order_id"), "uncovered");
        assert_eq!(verdict(&out, "verify_callback/wrong_payee"), "uncovered");
        let reason = |out: &[(Check, MutationCase)]| {
            out.iter()
                .find(|(_, m)| m.fixture == "query_payment/wrong_payee.json")
                .map(|(_, m)| serde_json::to_value(&m.verdict).unwrap()["reason"].clone())
                .unwrap()
        };
        assert!(reason(&out).as_str().unwrap().contains("bearer token"));
        let out = judged(&[], false, &cases);
        assert_eq!(verdict(&out, "query_payment/wrong_payee"), "failed");
        // The identity is in the recorded response: "PAID" stands in for a merchant number here.
        let out = judged(&["PAID".to_owned()], true, &cases);
        assert_eq!(verdict(&out, "query_payment/wrong_payee"), "failed");
        assert!(reason(&out).as_str().unwrap().contains("PAID"));
        // Only whole tokens count, and only in messages of the declared class.
        let out = judged(&["PAI".to_owned(), "order".to_owned()], true, &cases);
        assert_eq!(verdict(&out, "query_payment/wrong_payee"), "not_applicable");
        // Form-encoded identities count too.
        let mut encoded = cases[0].clone();
        encoded.sample["exchanges"][0]["response"]["body"] = BASE64_STANDARD
            .encode(b"pid=m%2D7&sign={{slot:0:query}}")
            .into();
        let out = judged(&["m-7".to_owned()], true, &[encoded, cases[1].clone()]);
        assert_eq!(verdict(&out, "query_payment/wrong_payee"), "failed");
    }
    #[test]
    fn repair_drops_dangling_separators_only() {
        assert_eq!(repair(br#"{"a":1, }"#.to_vec(), true), br#"{"a":1 }"#);
        assert_eq!(repair(br#"[1,]"#.to_vec(), true), b"[1]");
        assert_eq!(
            repair(br#"{"a":",}","b":"\",]"}"#.to_vec(), true),
            br#"{"a":",}","b":"\",]"}"#.to_vec()
        );
        assert_eq!(repair(b"a=1&&b=2&".to_vec(), false), b"a=1&b=2");
    }
    // ---- independent review tests (B2), now passing ----
    #[test]
    fn review_host_containment_of_a_signed_message_is_not_authentication() {
        let base = obs(completed("order-id", "t"), vec![Some(0), Some(1)]);
        let accepted_then_contained = obs(
            json!({"category":"unknown","code":"amount_mismatch","requests":1,"responses":1}),
            vec![Some(0), Some(1)],
        );
        let v = variant(Expect::Refuse, Place::Response(0), true, None);
        assert!(
            matches!(
                judge(&v, &base.actual, &base, &accepted_then_contained),
                Mutation::Passed {
                    label: Label::HostContainment,
                    ..
                }
            ),
            "host containment was credited as authentication"
        );
        let redirected = obs(
            json!({"category":"unknown","code":"redirect_forbidden","requests":1,"responses":0}),
            vec![Some(0)],
        );
        assert!(
            matches!(
                judge(&v, &base.actual, &base, &redirected),
                Mutation::Passed {
                    label: Label::HostContainment,
                    ..
                }
            ),
            "a host-refused redirect was credited as authentication"
        );
    }
    #[test]
    fn review_carried_value_must_be_a_whole_output_value_not_a_substring() {
        let base = obs(completed("order-id", "txn"), vec![Some(0), Some(1)]);
        let changed = obs(completed("order-id", "txnx"), vec![Some(0), Some(1)]);
        let v = variant(
            Expect::RefuseOrIdentical,
            Place::Response(0),
            false,
            Some("1"),
        );
        assert!(
            matches!(
                judge(&v, &base.actual, &base, &changed),
                Mutation::Failed { .. }
            ),
            "a changed completed result was excused by a substring of the baseline"
        );
        let whole = variant(
            Expect::RefuseOrIdentical,
            Place::Response(0),
            false,
            Some("txn"),
        );
        assert!(matches!(
            judge(&whole, &base.actual, &base, &changed),
            Mutation::NotApplicable { .. }
        ));
        let part = variant(
            Expect::RefuseOrIdentical,
            Place::Response(0),
            false,
            Some("tx"),
        );
        assert!(matches!(
            judge(&part, &base.actual, &base, &changed),
            Mutation::Failed { .. }
        ));
    }
    #[test]
    fn review_a_divergent_follow_up_request_is_not_a_refusal() {
        let base = obs(completed("order-id", "t"), vec![Some(0), Some(1)]);
        let v = variant(Expect::Refuse, Place::Response(0), false, None);
        let followed = obs(
            json!({"category":"unknown","code":"transport_error","requests":2,"responses":1}),
            vec![Some(0), Some(1)],
        );
        assert!(
            !matches!(
                judge(&v, &base.actual, &base, &followed),
                Mutation::Passed { .. }
            ),
            "a refusal was credited although the plugin sent a further request"
        );
    }
    #[test]
    fn review_removing_a_nested_signature_keeps_the_rest_of_the_message() {
        let body = br#"{"data":{"a":1,"sign":"{{slot:0:json}}"},"b":2}"#;
        let sample = json!({"exchanges":[{"response":{"status":200,"headers":{},"body":BASE64_STANDARD.encode(body)}}]});
        let out = without_signature(&sample, 0, 0).unwrap();
        let edited = decode(&out, Place::Response(0)).unwrap();
        assert_eq!(edited, br#"{"data":{"a":1},"b":2}"#);
        assert_eq!(
            out["exchanges"][0]["response"]["headers"]["x-conformance-moved-signature"],
            json!(["{{slot:0}}"])
        );
    }
    #[test]
    fn review_edited_real_messages_stay_well_formed() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins");
        let mut bad = vec![];
        let mut checked = 0;
        for family in std::fs::read_dir(&root).unwrap().flatten() {
            for role in ["trade", "verify"] {
                let Ok(dir) = std::fs::read_dir(family.path().join(role).join("fixtures")) else {
                    continue;
                };
                for f in dir.flatten() {
                    let sample: Value =
                        serde_json::from_slice(&std::fs::read(f.path()).unwrap()).unwrap();
                    if sample["expected"]["category"] != "completed" {
                        continue;
                    }
                    let case = Case {
                        path: f.path().display().to_string(),
                        actual: sample["expected"].clone(),
                        sample,
                    };
                    let t = Targets {
                        amounts: vec![],
                        order: None,
                        refund: None,
                        identities: vec![],
                    };
                    for v in variants(&case, &t, &[]) {
                        if !matches!(
                            v.operator.as_str(),
                            "field_removed"
                                | "field_changed"
                                | "duplicate_key_first"
                                | "duplicate_key_last"
                        ) {
                            continue;
                        }
                        let Some(orig) = decode(&case.sample, v.place) else {
                            continue;
                        };
                        let Some(new) = decode(&v.sample, v.place) else {
                            continue;
                        };
                        let json_before = serde_json::from_slice::<Value>(&orig).is_ok();
                        let form_before = wire::form_pairs(&orig).is_some();
                        checked += 1;
                        let ok = if json_before {
                            serde_json::from_slice::<Value>(&new).is_ok()
                        } else if form_before {
                            !new.starts_with(b"&")
                                && !new.ends_with(b"&")
                                && !new.windows(2).any(|w| w == b"&&")
                                && wire::form_pairs(&new).is_some()
                        } else {
                            true
                        };
                        if !ok {
                            bad.push(format!("{} {} {}", case.path, v.operator, v.field));
                        }
                    }
                }
            }
        }
        assert!(checked > 100, "only {checked} edits checked");
        assert!(
            bad.is_empty(),
            "ill-formed edits: {:#?}",
            &bad[..bad.len().min(10)]
        );
    }

    // ---- tests for the mutants that survived the review ----
    #[test]
    fn binding_downgrades_need_a_remaining_weak_binding() {
        let base = obs(completed("order-id", "t"), vec![Some(0), Some(1)]);
        let v = variant(Expect::RefuseOrDowngrade, Place::Response(0), false, None);
        let none = obs(
            json!({"category":"completed","requests":1,"responses":1,"result":{"payment":{"upstream_id":"t"}}}),
            vec![Some(0), Some(1)],
        );
        assert!(matches!(
            judge(&v, &base.actual, &base, &none),
            Mutation::Failed { .. }
        ));
        let weak = obs(completed("reference", "t"), vec![Some(0), Some(1)]);
        assert!(matches!(
            judge(&v, &base.actual, &base, &weak),
            Mutation::Passed {
                label: Label::ObservedDowngrade,
                ..
            }
        ));
        let refund = |binding: &str| {
            json!({"category":"completed","requests":1,"responses":1,
                   "result":{"refund":{"binding":binding,"upstream_id":"r"}}})
        };
        let rbase = obs(refund("refund-id"), vec![Some(0), Some(1)]);
        let kept = obs(refund("refund-id"), vec![Some(0), Some(1)]);
        assert!(matches!(
            judge(&v, &rbase.actual, &rbase, &kept),
            Mutation::Failed { .. }
        ));
        let rweak = obs(refund("reference"), vec![Some(0), Some(1)]);
        assert!(matches!(
            judge(&v, &rbase.actual, &rbase, &rweak),
            Mutation::Passed {
                label: Label::ObservedDowngrade,
                ..
            }
        ));
    }
    #[test]
    fn protected_values_never_get_the_lenient_field_rules() {
        let t = Targets {
            amounts: vec![("300".into(), 2)],
            order: Some("order-7".into()),
            refund: Some("refund-3".into()),
            identities: vec![("pid".into(), "merchant-42".into())],
        };
        let body =
            br#"{"a":"order-7","b":"3.00","c":"300","d":"merchant-42","e":"refund-3","f":"free"}"#;
        let paths: Vec<String> = other_fields(body, &[], &t)
            .into_iter()
            .map(|f| f.path)
            .collect();
        assert_eq!(paths, ["/f"]);
        let form = b"a=order-7&b=3.00&d=merchant-42&f=free";
        let paths: Vec<String> = other_fields(form, &[], &t)
            .into_iter()
            .map(|f| f.path)
            .collect();
        assert_eq!(paths, ["/f"]);
    }
    #[test]
    fn signature_and_ciphertext_edits_change_what_the_slot_covers() {
        let body = br#"{"status":"PAID","sign":"{{slot:0:json}}","resource":"{{slot:1:json}}"}"#;
        let sample = json!({
            "name":"query_payment/success","operation":"query_payment",
            "input":{"order":{"order_id":"o","money":{"amount":"300","currency":"CNY"}}},
            "slots":[{"op":"rsa-sign","algorithm":"rsa-pkcs1-sha256","credential":"k","encoding":"base64",
                      "parts":[{"data":BASE64_STANDARD.encode(b"signed")}]},
                     {"op":"aead-seal","algorithm":"aes-256-gcm","credential":"v3","encoding":"base64",
                      "aad":BASE64_STANDARD.encode(b"transaction"),"nonce":BASE64_STANDARD.encode(b"0123456789ab"),
                      "plaintext":BASE64_STANDARD.encode(b"{}")}],
            "exchanges":[{"request":{},"response":{"status":200,"headers":{},"body":BASE64_STANDARD.encode(body)}}],
        });
        let case = Case {
            path: "fixtures/q.json".into(),
            sample: sample.clone(),
            actual: completed("order-id", "u"),
        };
        let t = Targets {
            amounts: vec![],
            order: None,
            refund: None,
            identities: vec![],
        };
        let all = variants(&case, &t, &[]);
        let find = |op: &str| {
            all.iter()
                .find(|v| v.operator.starts_with(op))
                .unwrap_or_else(|| panic!("{op}"))
        };
        let sig = find("signature_altered");
        assert_ne!(sig.sample["slots"][0]["parts"], sample["slots"][0]["parts"]);
        assert_eq!(sig.sample["slots"][1], sample["slots"][1]);
        let aead = find("ciphertext_altered");
        assert_ne!(aead.sample["slots"][1]["aad"], sample["slots"][1]["aad"]);
        assert_eq!(aead.sample["slots"][0], sample["slots"][0]);
        // The removed signature is nowhere in the message: only in the relocation header.
        let removed = find("signature_removed");
        let edited = decode(&removed.sample, Place::Response(0)).unwrap();
        assert!(!wire::slot_indices(&edited).contains(&0));
        assert!(wire::slot_indices(&edited).contains(&1));
        let headers = &removed.sample["exchanges"][0]["response"]["headers"];
        assert_eq!(
            headers["x-conformance-moved-signature"],
            json!(["{{slot:0}}"])
        );
        assert_eq!(headers.as_object().unwrap().len(), 1);
        // A signature carried in a header leaves that header.
        let mut in_header = sample.clone();
        in_header["exchanges"][0]["response"]["headers"] =
            json!({"x-sign":["{{slot:0}}"],"x-other":["k"]});
        in_header["exchanges"][0]["response"]["body"] =
            BASE64_STANDARD.encode(br#"{"status":"PAID"}"#).into();
        let out = without_signature(&in_header, 0, 0).unwrap();
        let headers = &out["exchanges"][0]["response"]["headers"];
        assert!(headers.get("x-sign").is_none());
        assert_eq!(headers["x-other"], json!(["k"]));
        assert!(without_signature(&in_header, 0, 1).is_none());
    }
    // Harness failures are tooling findings, not family findings, and never passes.
    #[test]
    fn harness_failures_are_tooling_findings() {
        let body = br#"{"status":"PAID","order":"o"}"#;
        let case = Case {
            path: "fixtures/q.json".into(),
            sample: json!({"name":"query_payment/success","operation":"query_payment","input":{"order":{"order_id":"o"}},
                "exchanges":[{"request":{},"response":{"status":200,"headers":{},"body":BASE64_STANDARD.encode(body)}}]}),
            actual: completed("order-id", "u"),
        };
        let none = |_: &Case| Targets {
            amounts: vec![],
            order: Some("o".into()),
            refund: None,
            identities: vec![],
        };
        let ops = vec!["query_payment".to_owned()];
        let findings = |report: &Report| {
            let v = serde_json::to_value(report).unwrap();
            (
                v["checks"]["mutations"].clone(),
                v["findings"].clone(),
                v["mutations"].clone(),
            )
        };
        // The unchanged control diverges.
        let mut report = Report::new();
        let mut diverging = |_: &Value| -> Result<Observation> {
            Ok(Observation {
                matched: false,
                ..obs(completed("order-id", "u"), vec![Some(0)])
            })
        };
        catalogue(
            &mut report,
            &ops,
            (true, false),
            std::slice::from_ref(&case),
            &mut diverging,
            &none,
            |_, _| Ok(vec![]),
        )
        .unwrap();
        let (status, f, _) = findings(&report);
        assert_eq!(status, "failed");
        assert!(
            f.as_array()
                .unwrap()
                .iter()
                .any(|f| f["path"] == "/tooling/mutations/query_payment/success")
        );
        // A variant cannot run: uncovered and a tooling finding, never not_applicable or no_effect.
        let mut report = Report::new();
        let mut first = true;
        let mut erring = |_: &Value| -> Result<Observation> {
            if std::mem::take(&mut first) {
                Ok(obs(completed("order-id", "u"), vec![Some(0)]))
            } else {
                anyhow::bail!("inadmissible fixture")
            }
        };
        catalogue(
            &mut report,
            &ops,
            (true, false),
            std::slice::from_ref(&case),
            &mut erring,
            &none,
            |_, _| Ok(vec![]),
        )
        .unwrap();
        let (status, f, m) = findings(&report);
        assert_eq!(status, "failed");
        assert!(
            f.as_array()
                .unwrap()
                .iter()
                .any(|f| f["path"].as_str().unwrap().starts_with("/tooling/"))
        );
        let ran: Vec<_> = m
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| {
                !m["operator"]
                    .as_str()
                    .unwrap()
                    .starts_with("semantic_control")
            })
            .collect();
        assert!(!ran.is_empty());
        assert!(
            ran.iter().all(|m| m["verdict"]["status"] == "uncovered"),
            "{ran:?}"
        );
    }

    // ---- independent re-review tests (B2, round two) ----
    fn rr_case(name: &str, sample: Value, actual: Value) -> Case {
        let mut sample = sample;
        sample["name"] = name.into();
        sample["operation"] = name.split('/').next().unwrap().into();
        Case {
            path: format!("fixtures/{}.json", name.replace('/', "_")),
            sample,
            actual,
        }
    }
    fn rr_status(out: &[(Check, MutationCase)], name: &str) -> Value {
        let (op, scenario) = name.split_once('/').unwrap();
        out.iter()
            .find(|(_, m)| m.fixture == format!("{op}/{scenario}.json"))
            .map(|(_, m)| serde_json::to_value(&m.verdict).unwrap()["status"].clone())
            .unwrap()
    }
    #[test]
    fn rr_a_control_must_be_the_scenario_it_is_named_for() {
        let ops = vec!["query_payment".to_owned()];
        let rsa = json!([{"op":"rsa-sign","algorithm":"rsa-pkcs1-sha256","credential":"k","encoding":"base64",
            "parts":[{"data":BASE64_STANDARD.encode(b"synthetic wrong message\0")}]}]);
        let signed = json!({"slots":rsa,"exchanges":[{"request":{},"response":{"status":200,"headers":{},
            "body":BASE64_STANDARD.encode(br#"{"status":"PAID","sign":"{{slot:0:json}}"}"#)}}]});
        let success = rr_case(
            "query_payment/success",
            signed.clone(),
            completed("order-id", "u"),
        );
        // A correctly signed message the host refused for its amount, and a deliberately
        // wrong-signature message refused with a code that does not mention a signature.
        // Neither is a wrong payee, a missing order number or a closed payment with a paid time.
        for refused in [
            json!({"category":"unknown","code":"amount_mismatch","requests":1,"responses":1}),
            json!({"category":"unknown","code":"upstream_unknown","requests":1,"responses":1}),
        ] {
            let mut cases = vec![success.clone()];
            for scenario in SEMANTIC_SCENARIOS {
                cases.push(rr_case(
                    &format!("query_payment/{scenario}"),
                    signed.clone(),
                    refused.clone(),
                ));
            }
            let inputs = Inputs {
                operations: &ops,
                declarations: None,
                identities: &[],
                has_credentials: true,
                wire_order: &order_id,
                fields: &[],
                content_routed: false,
            };
            let out = semantic_controls(&inputs, &cases, &[]);
            for scenario in SEMANTIC_SCENARIOS {
                assert_ne!(
                    rr_status(&out, &format!("query_payment/{scenario}")),
                    "passed",
                    "{scenario} credited to a recording that only shows {refused}"
                );
            }
        }
    }
    #[test]
    fn rr_direct_mutations_of_another_class_do_not_cover_this_class() {
        let ops = vec!["query_payment".to_owned(), "callback".to_owned()];
        let q = rr_case(
            "query_payment/success",
            json!({"exchanges":[{"request":{},"response":{"status":200,"headers":{},"body":BASE64_STANDARD.encode(b"order-id|73")}}]}),
            completed("order-id", "u"),
        );
        let cb = rr_case(
            "verify_callback/success",
            json!({"input":{"raw":{"headers":{},"body":BASE64_STANDARD.encode(b"status=PAID&order=o")}}}),
            completed("order-id", "u"),
        );
        let executed = |fixture: &str, operator: &str| {
            (
                Check::IdentityBinding,
                MutationCase {
                    fixture: fixture.into(),
                    operator: operator.into(),
                    verdict: Mutation::Passed {
                        field: "/f".into(),
                        label: Label::GuestRefusal,
                    },
                },
            )
        };
        // Only the query fixture ran identity and binding mutations.
        let direct = [
            executed(&q.path, "identity_substituted:pid"),
            executed(&q.path, "order_binding_removed"),
        ];
        let inputs = Inputs {
            operations: &ops,
            declarations: None,
            identities: &[],
            has_credentials: true,
            wire_order: &order_id,
            fields: &[],
            content_routed: false,
        };
        let out = semantic_controls(&inputs, &[q, cb], &direct);
        assert_eq!(rr_status(&out, "verify_callback/wrong_payee"), "uncovered");
        assert_eq!(
            rr_status(&out, "verify_callback/missing_order_id"),
            "uncovered"
        );
    }
    #[test]
    fn rr_a_signature_that_remains_after_relocation_yields_no_variant() {
        let body = br#"{"a":"{{slot:0:json}}","b":"{{slot:0:json}}"}"#;
        let sample = json!({"exchanges":[{"response":{"status":200,"headers":{},"body":BASE64_STANDARD.encode(body)}}]});
        assert!(without_signature(&sample, 0, 0).is_none());
    }
    // A recorded control must show its own contradiction: copies, unrelated host refusals,
    // recorded bad signatures and messages that still carry the payee or order are not controls.
    #[test]
    fn a_control_must_show_its_contradiction() {
        let ops = vec!["callback".to_owned()];
        let callback = |name: &str, body: &str, actual: Value| {
            let mut sample = json!({"input":{"order_id":"ord-7","raw":{"headers":{},"body":BASE64_STANDARD.encode(body)}}});
            sample["name"] = name.into();
            sample["operation"] = "verify_callback".into();
            Case {
                path: format!("fixtures/{}.json", name.replace('/', "_")),
                sample,
                actual,
            }
        };
        let paid = json!({"category":"completed","result":{"events":[{"event_id":"e","body":{"payment":{"binding":"order-id","status":"paid","movements":[]}}}]}});
        let refused =
            |code: &str| json!({"category":"rejected","code":code,"requests":0,"responses":0});
        let success = callback(
            "verify_callback/success",
            "pid=m-207&order=ord-7&status=PAID",
            paid.clone(),
        );
        let ids = vec!["m-207".to_owned()];
        let judged = |cases: &[Case], identities: &[String]| {
            let inputs = Inputs {
                operations: &ops,
                declarations: None,
                identities,
                has_credentials: true,
                wire_order: &order_id,
                fields: &[payee_field(
                    "verify_callback/success",
                    body(false),
                    form_at("pid"),
                )],
                content_routed: false,
            };
            semantic_controls(&inputs, cases, &[])
        };
        let status = |out: &[(Check, MutationCase)], name: &str| {
            out.iter()
                .find(|(_, m)| m.fixture == format!("verify_callback/{name}.json"))
                .map(|(_, m)| serde_json::to_value(&m.verdict).unwrap())
                .unwrap()
        };
        let run = |payee: &str, order: &str, closed: &str, code: &str, identities: &[String]| {
            let cases = [
                success.clone(),
                callback("verify_callback/wrong_payee", payee, refused(code)),
                callback("verify_callback/missing_order_id", order, refused(code)),
                callback("verify_callback/closed_with_paid_at", closed, refused(code)),
            ];
            judged(&cases, identities)
        };
        let (payee, order, closed) = (
            "pid=m-999&order=ord-7&status=PAID",
            "pid=m-207&status=PAID",
            "pid=m-207&order=ord-7&status=CLOSED&paid=1",
        );
        // Genuine controls pass.
        let out = run(payee, order, closed, "identity_mismatch", &ids);
        for name in SEMANTIC_SCENARIOS {
            assert_eq!(status(&out, name)["status"], "passed", "{name}");
        }
        // Copies of the success message.
        let same = "pid=m-207&order=ord-7&status=PAID";
        let out = run(same, same, same, "identity_mismatch", &ids);
        for name in SEMANTIC_SCENARIOS {
            assert_eq!(status(&out, name)["status"], "uncovered", "{name}");
            assert!(
                status(&out, name)["reason"]
                    .as_str()
                    .unwrap()
                    .contains("copy")
            );
        }
        // Refused by the host for something unrelated, such as the amount.
        let out = run(payee, order, closed, "amount_mismatch", &ids);
        for name in SEMANTIC_SCENARIOS {
            assert_eq!(status(&out, name)["status"], "uncovered", "{name}");
        }
        // The payee or order is still there, or the payee cannot be shown changed.
        let out = run(
            "pid=m-207&order=ord-7&status=PAIDX",
            "pid=m-207&order=ord-7&x=1",
            closed,
            "identity_mismatch",
            &ids,
        );
        let reason = |name: &str| status(&out, name)["reason"].as_str().unwrap().to_owned();
        assert!(reason("wrong_payee").contains("keeps the declared payee"));
        assert!(reason("missing_order_id").contains("still carries the order"));
        let out = run(payee, order, closed, "identity_mismatch", &[]);
        assert_eq!(status(&out, "wrong_payee")["status"], "uncovered");
        // The host's own contradiction codes stand for the matching control only.
        let out = run(payee, order, closed, "output_status", &ids);
        assert_eq!(status(&out, "closed_with_paid_at")["status"], "passed");
        assert_eq!(status(&out, "wrong_payee")["status"], "uncovered");
        // A recorded bad signature is recognised by the recorder's part, whatever the code.
        let mut bad = callback(
            "verify_callback/wrong_payee",
            "pid=m-999&order=ord-7&sign={{slot:0:query}}",
            refused("callback_invalid"),
        );
        bad.sample["slots"] = json!([{"op":"hmac","algorithm":"hmac-sha256","credential":"k","encoding":"hex",
            "parts":[{"data":BASE64_STANDARD.encode(DEFECT_PART)},{"data":"Cg=="}]}]);
        let out = judged(&[success.clone(), bad], &ids);
        assert!(
            status(&out, "wrong_payee")["reason"]
                .as_str()
                .unwrap()
                .contains("deliberately wrong signature")
        );
    }
    // Payee-free declarations are also contradicted by a configured value on the wire, and an
    // inferred close does not contradict a status list.
    #[test]
    fn message_facts_cross_checks_use_config_and_skip_inferred_closes() {
        let ops = vec!["query_payment".to_owned()];
        let query = |name: &str, body: &str, config: Value, actual: Value| {
            let mut sample = json!({"config":config,"input":{"order_id":"ord-7"},
                "exchanges":[{"request":{},"response":{"status":200,"headers":{},"body":BASE64_STANDARD.encode(body)}}]});
            sample["name"] = name.into();
            sample["operation"] = "query_payment".into();
            Case {
                path: format!("fixtures/{}.json", name.replace('/', "_")),
                sample,
                actual,
            }
        };
        let declarations = Declarations {
            schema: "kaivo.plugin.declarations.v1".into(),
            refunds: None,
            events: None,
            query: Some(MessageFacts {
                statuses: Some(vec!["pending".into(), "paid".into()]),
                payee_on_wire: Some(false),
                evidence: "e".into(),
            }),
            callback: None,
            fields: vec![],
            unsigned_messages: vec![],
            routes: vec![],
            credential_authority: vec![],
        };
        let inferred = json!({"category":"completed","result":{"code":"timeout_inferred_close","payment":{"status":"closed","movements":[]}}});
        let status = |out: &[(Check, MutationCase)], name: &str| {
            out.iter()
                .find(|(_, m)| m.fixture == format!("query_payment/{name}.json"))
                .map(|(_, m)| serde_json::to_value(&m.verdict).unwrap()["status"].clone())
                .unwrap()
        };
        let judged = |cases: &[Case]| {
            let inputs = Inputs {
                operations: &ops,
                declarations: Some(&declarations),
                identities: &[],
                has_credentials: true,
                wire_order: &order_id,
                fields: &[],
                content_routed: false,
            };
            semantic_controls(&inputs, cases, &[])
        };
        let quiet = [query(
            "query_payment/success",
            "ord-7|1",
            json!({"pid":"1234"}),
            inferred.clone(),
        )];
        let out = judged(&quiet);
        assert_eq!(status(&out, "closed_with_paid_at"), "not_applicable");
        assert_eq!(status(&out, "wrong_payee"), "not_applicable");
        let wired = [query(
            "query_payment/success",
            "ord-7|1|pid=1234",
            json!({"pid":"1234"}),
            inferred,
        )];
        assert_eq!(status(&judged(&wired), "wrong_payee"), "failed");
        let wire_closed = [query(
            "query_payment/success",
            "ord-7|3",
            json!({}),
            json!({"category":"completed","result":{"payment":{"status":"closed","movements":[]}}}),
        )];
        assert_eq!(
            status(&judged(&wire_closed), "closed_with_paid_at"),
            "failed"
        );
    }
    // Each validity check of a recorded control stands on its own.
    #[test]
    fn each_control_check_stands_alone() {
        let ops = vec!["query_payment".to_owned()];
        let rsa = json!([{"op":"rsa-sign","algorithm":"rsa-pkcs1-sha256","credential":"k",
            "encoding":"base64","parts":[{"data":BASE64_STANDARD.encode(b"signed")}]}]);
        let query = |name: &str, body: &str, signed: bool, actual: Value| {
            let mut sample = json!({"input":{"order_id":"ord-7"},
                "exchanges":[{"request":{},"response":{"status":200,"headers":{},"body":BASE64_STANDARD.encode(body)}}]});
            if signed {
                sample["slots"] = rsa.clone();
            }
            sample["name"] = name.into();
            sample["operation"] = "query_payment".into();
            Case {
                path: format!("fixtures/{}.json", name.replace('/', "_")),
                sample,
                actual,
            }
        };
        let refused =
            |code: &str| json!({"category":"rejected","code":code,"requests":1,"responses":1});
        let success = query(
            "query_payment/success",
            r#"{"order":"ord-7","pid":"m-207","status":"PAID","sign":"{{slot:0:json}}"}"#,
            true,
            completed("order-id", "u"),
        );
        let verdict = |cases: &[Case], identities: &[String], name: &str| {
            let inputs = Inputs {
                operations: &ops,
                declarations: None,
                identities,
                has_credentials: true,
                wire_order: &order_id,
                fields: &[payee_field(
                    "query_payment/success",
                    exchange(0),
                    json_at("/pid"),
                )],
                content_routed: false,
            };
            semantic_controls(&inputs, cases, &[])
                .into_iter()
                .find(|(_, m)| m.fixture == format!("query_payment/{name}.json"))
                .map(|(_, m)| serde_json::to_value(&m.verdict).unwrap())
                .unwrap()
        };
        let ids = vec!["m-207".to_owned()];
        let payee = r#"{"order":"ord-7","pid":"m-999","status":"PAID","sign":"{{slot:0:json}}"}"#;
        // A genuine signed wrong-payee control passes; refused for its signature it does not.
        let good = query(
            "query_payment/wrong_payee",
            payee,
            true,
            refused("identity_mismatch"),
        );
        assert_eq!(
            verdict(&[success.clone(), good], &ids, "wrong_payee")["status"],
            "passed"
        );
        let bad = query(
            "query_payment/wrong_payee",
            payee,
            true,
            refused("invalid_signature"),
        );
        let v = verdict(&[success.clone(), bad], &ids, "wrong_payee");
        assert!(
            v["reason"]
                .as_str()
                .unwrap()
                .contains("refused for its signature"),
            "{v}"
        );
        // An unsigned control in a signed class.
        let unsigned = query(
            "query_payment/missing_order_id",
            r#"{"pid":"m-207","status":"PAID"}"#,
            false,
            refused("order_missing"),
        );
        let v = verdict(&[success.clone(), unsigned], &ids, "missing_order_id");
        assert!(
            v["reason"].as_str().unwrap().contains("no signing slot"),
            "{v}"
        );
        // Without recipe identities, or with identities that no fixture carries.
        let good = query(
            "query_payment/wrong_payee",
            payee,
            true,
            refused("identity_mismatch"),
        );
        let v = verdict(&[success.clone(), good.clone()], &[], "wrong_payee");
        assert!(
            v["reason"]
                .as_str()
                .unwrap()
                .contains("no declared payee holds a recipe public identity"),
            "{v}"
        );
        let v = verdict(&[success, good], &["m-555".to_owned()], "wrong_payee");
        assert!(
            v["reason"]
                .as_str()
                .unwrap()
                .contains("no declared payee holds a recipe public identity"),
            "{v}"
        );
    }
    // Without a declared payee field a wrong-payee control must carry none of the recipe's
    // identities: dropping only a platform key id while keeping the seller is not a control.
    // A sealed callback is read through its slot's plaintext.
    #[test]
    fn wrong_payee_is_strict_and_sealed_content_is_read() {
        let ops = vec!["callback".to_owned()];
        let sealed = |name: &str, plain: &str, actual: Value| {
            let mut sample = json!({"input":{"order_id":"ord-7","raw":{"headers":{},
                "body":BASE64_STANDARD.encode(br#"{"resource":{"ciphertext":"{{slot:0}}"}}"#)}},
                "slots":[{"op":"aead-seal","algorithm":"aes-256-gcm","encoding":"base64","key":{"secret":"k"},
                    "aad":BASE64_STANDARD.encode(b"transaction"),"nonce":BASE64_STANDARD.encode(b"0123456789ab"),
                    "parts":[{"data":BASE64_STANDARD.encode(plain)}]}]});
            sample["name"] = name.into();
            sample["operation"] = "verify_callback".into();
            Case {
                path: format!("fixtures/{}.json", name.replace('/', "_")),
                sample,
                actual,
            }
        };
        let paid = json!({"category":"completed","result":{"events":[{"event_id":"e","body":{"payment":{"binding":"order-id","status":"paid","movements":[]}}}]}});
        let refused =
            json!({"category":"rejected","code":"identity_mismatch","requests":0,"responses":0});
        let success = sealed(
            "verify_callback/success",
            r#"{"appid":"wx-1","mchid":"m-207","out_trade_no":"ord-7"}"#,
            paid,
        );
        let ids = vec![
            "wx-1".to_owned(),
            "m-207".to_owned(),
            "never-on-wire".to_owned(),
        ];
        let verdict = |cases: &[Case], name: &str| {
            let inputs = Inputs {
                operations: &ops,
                declarations: None,
                identities: &ids,
                has_credentials: true,
                wire_order: &order_id,
                fields: &[payee_field(
                    "verify_callback/success",
                    body(true),
                    json_at("/mchid"),
                )],
                content_routed: false,
            };
            semantic_controls(&inputs, cases, &[])
                .into_iter()
                .find(|(_, m)| m.fixture == format!("verify_callback/{name}.json"))
                .map(|(_, m)| serde_json::to_value(&m.verdict).unwrap())
                .unwrap()
        };
        let payee = sealed(
            "verify_callback/wrong_payee",
            r#"{"appid":"wx-9","mchid":"m-999","out_trade_no":"ord-7"}"#,
            refused.clone(),
        );
        let order = sealed(
            "verify_callback/missing_order_id",
            r#"{"appid":"wx-1","mchid":"m-207"}"#,
            refused.clone(),
        );
        let cases = [success.clone(), payee, order];
        assert_eq!(verdict(&cases, "wrong_payee")["status"], "passed");
        assert_eq!(verdict(&cases, "missing_order_id")["status"], "passed");
        // Only the platform key id is gone, the seller is kept: not a wrong payee.
        let key_only = sealed(
            "verify_callback/wrong_payee",
            r#"{"appid":"wx-9","mchid":"m-207","out_trade_no":"ord-7"}"#,
            refused.clone(),
        );
        let v = verdict(&[success.clone(), key_only], "wrong_payee");
        assert_eq!(v["status"], "uncovered", "{v}");
        assert!(v["reason"].as_str().unwrap().contains("m-207"), "{v}");
        // The order number is still in the sealed content.
        let kept = sealed(
            "verify_callback/missing_order_id",
            r#"{"appid":"wx-1","mchid":"m-207","out_trade_no":"ord-7","x":1}"#,
            refused,
        );
        let v = verdict(&[success, kept], "missing_order_id");
        assert!(
            v["reason"]
                .as_str()
                .unwrap()
                .contains("still carries the order"),
            "{v}"
        );
    }

    // ---- independent re-review tests (B2, round three) ----
    fn rr2_sealed(name: &str, parts: &[&str], actual: Value) -> Case {
        let parts: Vec<Value> = parts
            .iter()
            .map(|p| json!({"data":BASE64_STANDARD.encode(p)}))
            .collect();
        let mut sample = json!({"input":{"order_id":"ord-7","raw":{"headers":{},
            "body":BASE64_STANDARD.encode(br#"{"resource":{"ciphertext":"{{slot:0}}"}}"#)}},
            "slots":[{"op":"aead-seal","algorithm":"aes-256-gcm","encoding":"base64","key":{"secret":"k"},
                "aad":BASE64_STANDARD.encode(b"transaction"),"nonce":BASE64_STANDARD.encode(b"0123456789ab"),
                "parts":parts}]});
        sample["name"] = name.into();
        sample["operation"] = "verify_callback".into();
        Case {
            path: format!("fixtures/{}.json", name.replace('/', "_")),
            sample,
            actual,
        }
    }
    fn rr2_verdict(cases: &[Case], name: &str) -> Value {
        let ops = vec!["callback".to_owned()];
        let ids = vec!["wx-1".to_owned(), "m-207".to_owned()];
        let inputs = Inputs {
            operations: &ops,
            declarations: None,
            identities: &ids,
            has_credentials: true,
            wire_order: &order_id,
            fields: &[payee_field(
                "verify_callback/success",
                body(true),
                json_at("/mchid"),
            )],
            content_routed: false,
        };
        semantic_controls(&inputs, cases, &[])
            .into_iter()
            .find(|(_, m)| m.fixture == format!("verify_callback/{name}.json"))
            .map(|(_, m)| serde_json::to_value(&m.verdict).unwrap())
            .unwrap()
    }
    fn rr2_success() -> Case {
        let paid = json!({"category":"completed","result":{"events":[{"event_id":"e","body":{"payment":{"binding":"order-id","status":"paid","movements":[]}}}]}});
        rr2_sealed(
            "verify_callback/success",
            &[r#"{"appid":"wx-1","mchid":"m-207","out_trade_no":"ord-7"}"#],
            paid,
        )
    }
    #[test]
    fn rr2_a_message_without_any_payee_is_not_a_different_payee() {
        // The control carries no recipe identity at all: it shows an absent payee, or another
        // kind of message, not a different payee. It is refused for being malformed.
        let refused = json!({"category":"rejected","code":"callback_invalid","diagnostic":"malformed","requests":0,"responses":0});
        let control = rr2_sealed(
            "verify_callback/wrong_payee",
            &[r#"{"out_trade_no":"ord-7","note":"anything"}"#],
            refused,
        );
        let v = rr2_verdict(&[rr2_success(), control], "wrong_payee");
        assert_ne!(v["status"], "passed", "{v}");
    }
    #[test]
    fn rr2_sealed_content_split_across_parts_is_still_read_whole() {
        // The seller id sits across two plaintext parts of the sealing slot. The control still
        // carries it, so it is not a different payee.
        let refused = json!({"category":"rejected","code":"callback_invalid","diagnostic":"identity_mismatch","requests":0,"responses":0});
        let control = rr2_sealed(
            "verify_callback/wrong_payee",
            &[
                r#"{"appid":"wx-9","mchid":"m-2"#,
                r#"07","out_trade_no":"ord-7"}"#,
            ],
            refused,
        );
        let v = rr2_verdict(&[rr2_success(), control], "wrong_payee");
        assert_eq!(v["status"], "uncovered", "{v}");
    }

    #[test]
    fn rr2_only_sealing_slots_placed_in_the_message_count_as_its_content() {
        let paid = json!({"category":"completed","result":{"events":[{"event_id":"e","body":{"payment":{"binding":"order-id","status":"paid","movements":[]}}}]}});
        let refused = json!({"category":"rejected","code":"callback_invalid","diagnostic":"identity_mismatch","requests":0,"responses":0});
        let b64 = |t: &str| BASE64_STANDARD.encode(t);
        let case = |name: &str, body: &str, slots: Value, actual: Value| {
            let mut sample = json!({"input":{"order_id":"ord-7","raw":{"headers":{},"body":b64(body)}},"slots":slots});
            sample["name"] = name.into();
            sample["operation"] = "verify_callback".into();
            Case {
                path: format!("fixtures/{}.json", name.replace('/', "_")),
                sample,
                actual,
            }
        };
        let seal = |plain: &str| {
            json!({"op":"aead-seal","algorithm":"aes-256-gcm","encoding":"base64","key":{"secret":"k"},
            "aad":b64("a"),"nonce":b64("0123456789ab"),"parts":[{"data":b64(plain)}]})
        };
        let sign = |signed: &str| {
            json!({"op":"hmac","algorithm":"sha256","encoding":"hex","key":{"secret":"k"},
            "parts":[{"data":b64(signed)}]})
        };
        // The only identity of the success fixture is in the signed bytes of a signing slot, and in
        // a sealing slot that no message of the fixture places. Neither is on the wire.
        let success = case(
            "verify_callback/success",
            r#"{"sig":"{{slot:1}}","out_trade_no":"ord-7"}"#,
            json!([seal(r#"{"mchid":"m-207"}"#), sign(r#"{"mchid":"m-207"}"#)]),
            paid,
        );
        let control = case(
            "verify_callback/wrong_payee",
            r#"{"sig":"{{slot:0}}","out_trade_no":"ord-7"}"#,
            json!([sign(r#"{"out_trade_no":"ord-7"}"#)]),
            refused,
        );
        let v = rr2_verdict(&[success, control], "wrong_payee");
        assert_eq!(v["status"], "uncovered", "{v}");
    }
    // Every part of a sealing slot is read, also when the other fixtures are split the same
    // way, so the shape check cannot stand in for reading the whole plaintext.
    #[test]
    fn sealed_parts_are_joined_before_reading() {
        let paid = json!({"category":"completed","result":{"events":[{"event_id":"e","body":{"payment":{"binding":"order-id","status":"paid","movements":[]}}}]}});
        let refused = json!({"category":"rejected","code":"callback_invalid","diagnostic":"identity_mismatch","requests":0,"responses":0});
        let success = rr2_sealed(
            "verify_callback/success",
            &[
                r#"{"appid":"wx-1","mchid":"m-2"#,
                r#"07","out_trade_no":"ord-7"}"#,
            ],
            paid,
        );
        let control = rr2_sealed(
            "verify_callback/wrong_payee",
            &[
                r#"{"appid":"wx-9","mchid":"m-2"#,
                r#"07","out_trade_no":"ord-7"}"#,
            ],
            refused.clone(),
        );
        let v = rr2_verdict(&[success.clone(), control], "wrong_payee");
        assert_eq!(v["status"], "uncovered", "{v}");
        assert!(v["reason"].as_str().unwrap().contains("m-207"), "{v}");
        let changed = rr2_sealed(
            "verify_callback/wrong_payee",
            &[
                r#"{"appid":"wx-9","mchid":"m-9"#,
                r#"99","out_trade_no":"ord-7"}"#,
            ],
            refused,
        );
        assert_eq!(
            rr2_verdict(&[success, changed], "wrong_payee")["status"],
            "passed"
        );
    }

    // ---- independent check of the shape fix (B2, round four) ----
    fn rr3_query(name: &str, body: &str, actual: Value) -> Case {
        let mut sample = json!({"exchanges":[{"request":{},"response":{"status":200,"headers":{},"body":BASE64_STANDARD.encode(body)}}]});
        sample["name"] = name.into();
        sample["operation"] = "query_payment".into();
        Case {
            path: format!("fixtures/{}.json", name.replace('/', "_")),
            sample,
            actual,
        }
    }
    fn rr3_verdict(cases: &[Case]) -> Value {
        let ops = vec!["query_payment".to_owned()];
        let ids = vec!["m-207".to_owned()];
        let inputs = Inputs {
            operations: &ops,
            declarations: None,
            identities: &ids,
            has_credentials: true,
            wire_order: &order_id,
            fields: &[
                payee_field("query_payment/success", exchange(0), json_at("/mchid")),
                payee_field("query_payment/success", exchange(0), form_at("mchid")),
            ],
            content_routed: false,
        };
        semantic_controls(&inputs, cases, &[])
            .into_iter()
            .find(|(_, m)| m.fixture == "query_payment/wrong_payee.json")
            .map(|(_, m)| serde_json::to_value(&m.verdict).unwrap())
            .unwrap()
    }
    fn rr3_success() -> Case {
        rr3_query(
            "query_payment/success",
            r#"{"mchid":"m-207","status":"PAID","out_trade_no":"ord-7"}"#,
            json!({"category":"completed","requests":1,"responses":1,"result":{"payment":{"binding":"order-id","status":"paid","movements":[]}}}),
        )
    }
    fn rr3_refused() -> Value {
        json!({"category":"unknown","code":"upstream_unknown","diagnostic":"malformed","requests":1,"responses":1})
    }
    #[test]
    fn rr3_an_unparseable_body_is_not_a_different_payee() {
        // Neither JSON nor a form: the shape check has nothing to compare and is skipped.
        let control = rr3_query("query_payment/wrong_payee", "oops: <html>", rr3_refused());
        let v = rr3_verdict(&[rr3_success(), control]);
        assert_ne!(v["status"], "passed", "{v}");
    }
    #[test]
    fn rr3_the_shape_of_another_recorded_error_is_not_a_different_payee() {
        // The control has the shape of a recorded error response, which differs from the
        // success message: it matches that fixture, carries no identity and is refused.
        let rejected = rr3_query(
            "query_payment/rejected",
            r#"{"code":-1,"msg":"merchant not found"}"#,
            json!({"category":"rejected","code":"epay_code_-1","requests":1,"responses":1}),
        );
        let control = rr3_query(
            "query_payment/wrong_payee",
            r#"{"code":-1,"msg":"other text"}"#,
            rr3_refused(),
        );
        let v = rr3_verdict(&[rr3_success(), rejected, control]);
        assert_ne!(v["status"], "passed", "{v}");
    }
    #[test]
    fn rr3_a_changed_payee_with_the_same_fields_still_passes() {
        let control = rr3_query(
            "query_payment/wrong_payee",
            r#"{"mchid":"m-999","status":"PAID","out_trade_no":"ord-7"}"#,
            json!({"category":"unknown","code":"upstream_unknown","diagnostic":"identity_mismatch","requests":1,"responses":1}),
        );
        let v = rr3_verdict(&[rr3_success(), control]);
        assert_eq!(v["status"], "passed", "{v}");
    }
    // The shape comparison: any completed fixture of the class may match, names (not their
    // lengths) are compared, and a form's pair names count.
    #[test]
    fn payee_shape_matches_any_completed_fixture_by_name() {
        let completed = || json!({"category":"completed","requests":1,"responses":1,"result":{"payment":{"binding":"order-id","status":"paid","movements":[]}}});
        let refused = json!({"category":"unknown","code":"upstream_unknown","diagnostic":"identity_mismatch","requests":1,"responses":1});
        let pending = rr3_query(
            "query_payment/pending",
            r#"{"mchid":"m-207","state":"WAIT","out_trade_no":"ord-7","since":"t"}"#,
            completed(),
        );
        // Matching the second of two differently shaped completed fixtures is enough.
        let control = rr3_query(
            "query_payment/wrong_payee",
            r#"{"mchid":"m-999","state":"WAIT","out_trade_no":"ord-7","since":"t"}"#,
            refused.clone(),
        );
        let v = rr3_verdict(&[rr3_success(), pending, control]);
        assert_eq!(v["status"], "passed", "{v}");
        // Same number and lengths of names, different names.
        let renamed = rr3_query(
            "query_payment/wrong_payee",
            r#"{"mchid":"m-999","status":"PAID","out_trade_xx":"ord-7"}"#,
            refused.clone(),
        );
        let v = rr3_verdict(&[rr3_success(), renamed]);
        assert_eq!(v["status"], "uncovered", "{v}");
        // Form bodies compare their pair names.
        let form = rr3_query(
            "query_payment/success",
            "mchid=m-207&status=PAID&out_trade_no=ord-7",
            completed(),
        );
        let same = rr3_query(
            "query_payment/wrong_payee",
            "mchid=m-999&status=PAID&out_trade_no=ord-7",
            refused.clone(),
        );
        assert_eq!(rr3_verdict(&[form.clone(), same])["status"], "passed");
        let other = rr3_query(
            "query_payment/wrong_payee",
            "mchid=m-999&status=PAID&out_trade_xx=ord-7",
            refused,
        );
        assert_eq!(rr3_verdict(&[form, other])["status"], "uncovered");
    }
    // Declared native status and paid time fields get their own field-operator rules.
    #[test]
    fn declared_status_and_paid_time_fields() {
        let body = br#"{"order":"ord-7","status":"1","endtime":"2026-12-01 10:00:00","note":"n"}"#;
        let case = Case {
            path: "fixtures/q.json".into(),
            sample: json!({"name":"query_payment/success","operation":"query_payment","input":{"order_id":"ord-7"},
                "exchanges":[{"request":{},"response":{"status":200,"headers":{},"body":BASE64_STANDARD.encode(body)}}]}),
            actual: completed("order-id", "u"),
        };
        let t = Targets {
            amounts: vec![],
            order: Some("ord-7".into()),
            refund: None,
            identities: vec![],
        };
        let declared = [
            (
                Place::Response(0),
                "/status".to_owned(),
                FieldClass::NativeStatus,
            ),
            (
                Place::Response(0),
                "/endtime".to_owned(),
                FieldClass::PaidTime,
            ),
        ];
        let all = variants(&case, &t, &declared);
        let expect = |op: &str, path: &str| {
            all.iter()
                .find(|v| v.operator == op && v.field.ends_with(path))
                .map(|v| v.expect)
                .unwrap()
        };
        assert_eq!(expect("field_changed", "/status"), Expect::Declared);
        assert_eq!(expect("field_removed", "/status"), Expect::RefuseOrUnknown);
        assert_eq!(
            expect("duplicate_key_last", "/status"),
            Expect::RefuseOrIdentical
        );
        assert_eq!(expect("field_changed", "/endtime"), Expect::Declared);
        assert_eq!(
            expect("field_removed", "/endtime"),
            Expect::RefuseOrPaidAtDropped
        );
        assert_eq!(
            expect("duplicate_key_first", "/endtime"),
            Expect::RefuseOrIdentical
        );
        assert_eq!(expect("field_changed", "/note"), Expect::RefuseOrIdentical);
        assert_eq!(expect("field_removed", "/note"), Expect::RefuseOrIdentical);

        // Judgement of the two removals.
        let paid = |status: &str, paid_at: Option<&str>| {
            let mut p =
                json!({"binding":"order-id","status":status,"movements":[],"order_id":"ord-7"});
            if let Some(t) = paid_at {
                p["paid_at"] = t.into();
            }
            json!({"category":"completed","requests":1,"responses":1,"result":{"payment":p}})
        };
        let base = obs(
            paid("paid", Some("2026-12-01T02:00:00Z")),
            vec![Some(0), Some(1)],
        );
        let v = |expect| variant(expect, Place::Response(0), false, None);
        let label = |e: Expect, o: Value| match judge(
            &v(e),
            &base.actual,
            &base,
            &obs(o, vec![Some(0), Some(1)]),
        ) {
            Mutation::Passed { label, .. } => format!("passed {label:?}"),
            other => format!("{other:?}")
                .split_whitespace()
                .next()
                .unwrap()
                .to_owned(),
        };
        assert_eq!(
            label(Expect::RefuseOrUnknown, paid("unknown", None)),
            "passed StatusUnknown"
        );
        assert_eq!(label(Expect::RefuseOrUnknown, paid("paid", None)), "Failed");
        assert_eq!(
            label(Expect::RefuseOrPaidAtDropped, paid("paid", None)),
            "passed PaidAtDropped"
        );
        assert_eq!(
            label(
                Expect::RefuseOrPaidAtDropped,
                paid("paid", Some("2026-12-01T02:00:00Z"))
            ),
            "passed UnchangedOutput"
        );
        assert_eq!(
            label(Expect::RefuseOrPaidAtDropped, paid("unknown", None)),
            "Failed"
        );
        assert_eq!(
            label(
                Expect::RefuseOrPaidAtDropped,
                paid("paid", Some("2026-12-02T02:00:00Z"))
            ),
            "Failed"
        );
        let refused =
            json!({"category":"unknown","code":"upstream_unknown","requests":1,"responses":1});
        assert_eq!(
            label(Expect::RefuseOrPaidAtDropped, refused.clone()),
            "passed GuestRefusal"
        );
        assert_eq!(
            label(Expect::RefuseOrUnknown, refused),
            "passed GuestRefusal"
        );
        // A base without a paid time has nothing to drop.
        let unpaid = obs(paid("pending", None), vec![Some(0), Some(1)]);
        let changed = obs(paid("paid", None), vec![Some(0), Some(1)]);
        assert!(matches!(
            judge(
                &v(Expect::RefuseOrPaidAtDropped),
                &unpaid.actual,
                &unpaid,
                &changed
            ),
            Mutation::Failed { .. }
        ));
    }
    // Declared fields are located in their recorded message by every selector kind.
    #[test]
    fn declared_fields_are_read_from_their_message() {
        let b64 = |t: &str| BASE64_STANDARD.encode(t);
        let case = Case {
            path: "fixtures/c.json".into(),
            sample: json!({"name":"verify_callback/success","operation":"verify_callback",
                "input":{"raw":{"headers":{"X-Payee":["m-1","m-2"]},"body":b64(r#"{"resource":{"ciphertext":"{{slot:0}}"}}"#),
                    "raw_query":b64("pid=m-207&data=%7B%22mchid%22%3A%22m-9%22%7D")}},
                "slots":[{"op":"aead-seal","parts":[{"data":b64(r#"{"mchid":"m-3"#)},{"data":b64(r#"07"}"#)}]}],
                "exchanges":[{"request":{},"response":{"status":200,"headers":{},"body":b64("ord-7|m-42|73")}}]}),
            actual: json!({}),
        };
        let read = |message: Message, selector: Selector| {
            field_value(
                &case,
                &payee_field("verify_callback/success", message, selector),
            )
        };
        let query = |sealed| Message::Callback {
            callback: CallbackPart::Query,
            sealed,
        };
        let headers = Message::Callback {
            callback: CallbackPart::Headers,
            sealed: false,
        };
        let q = |name: &str, pointer: Option<&str>| Selector::Query {
            name: name.into(),
            occurrence: 0,
            pointer: pointer.map(str::to_owned),
        };
        assert_eq!(read(query(false), q("pid", None)).as_deref(), Some("m-207"));
        assert_eq!(
            read(query(false), q("data", Some("/mchid"))).as_deref(),
            Some("m-9")
        );
        assert_eq!(read(query(false), q("absent", None)), None);
        assert_eq!(
            read(body(true), json_at("/mchid")).as_deref(),
            Some("m-307")
        );
        assert_eq!(read(body(false), json_at("/mchid")), None);
        let header = |occurrence| Selector::Header {
            name: "x-payee".into(),
            occurrence,
        };
        assert_eq!(read(headers.clone(), header(1)).as_deref(), Some("m-2"));
        assert_eq!(read(headers, header(2)), None);
        let delimited = Selector::Delimited {
            delimiter: "|".into(),
            index: 1,
        };
        assert_eq!(read(exchange(0), delimited).as_deref(), Some("m-42"));
    }
    // A declaration selects a field; it cannot waive a judgement. A payee control is judged
    // by the declared payee fields.
    #[test]
    fn declared_fields_must_exist_and_payees_decide_the_wrong_payee_control() {
        let query = |name: &str, body: &str, actual: Value| {
            let mut sample = json!({"input":{"order_id":"ord-7"},
                "exchanges":[{"request":{},"response":{"status":200,"headers":{},"body":BASE64_STANDARD.encode(body)}}]});
            sample["name"] = name.into();
            sample["operation"] = "query_payment".into();
            Case {
                path: format!("fixtures/{}.json", name.replace('/', "_")),
                sample,
                actual,
            }
        };
        let done = json!({"category":"completed","requests":1,"responses":1,"result":{"payment":{"binding":"order-id","status":"paid","movements":[]}}});
        let refused = json!({"category":"unknown","code":"upstream_unknown","diagnostic":"identity_mismatch","requests":1,"responses":1});
        let success = query(
            "query_payment/success",
            r#"{"appid":"app-1","pid":"m-207","order":"ord-7"}"#,
            done,
        );
        let pid = payee_field("query_payment/success", exchange(0), json_at("/pid"));
        let ids = vec!["app-1".to_owned(), "m-207".to_owned(), "m-208".to_owned()];
        let ops = vec!["query_payment".to_owned()];
        let verdict = |control: &str, fields: &[Field], declarations: Option<&Declarations>| {
            let cases = [
                success.clone(),
                query("query_payment/wrong_payee", control, refused.clone()),
            ];
            let inputs = Inputs {
                operations: &ops,
                declarations,
                identities: &ids,
                has_credentials: true,
                wire_order: &order_id,
                fields,
                content_routed: false,
            };
            semantic_controls(&inputs, &cases, &[])
                .into_iter()
                .find(|(_, m)| m.fixture == "query_payment/wrong_payee.json")
                .map(|(_, m)| serde_json::to_value(&m.verdict).unwrap())
                .unwrap()
        };
        let fields = [pid.clone()];
        // The app id stays, the payee changes: a wrong-payee control.
        let v = verdict(
            r#"{"appid":"app-1","pid":"m-999","order":"ord-7"}"#,
            &fields,
            None,
        );
        assert_eq!(v["status"], "passed", "{v}");
        // The payee is absent but the message is otherwise the same.
        let v = verdict(r#"{"appid":"app-1","order":"ord-7"}"#, &fields, None);
        assert_eq!(v["status"], "passed", "{v}");
        // Only the app id changes, or the payee becomes another recipe identity.
        for control in [
            r#"{"appid":"app-9","pid":"m-207","order":"ord-7"}"#,
            r#"{"appid":"app-1","pid":"m-208","order":"ord-7"}"#,
        ] {
            assert_eq!(
                verdict(control, &fields, None)["status"],
                "uncovered",
                "{control}"
            );
        }
        // Without a payee declaration the control cannot be judged.
        let v = verdict(
            r#"{"appid":"app-1","pid":"m-999","order":"ord-7"}"#,
            &[],
            None,
        );
        assert!(
            v["reason"]
                .as_str()
                .unwrap()
                .contains("no payee field is declared"),
            "{v}"
        );
        // A payee declaration contradicts payee_on_wire false.
        let free = Declarations {
            schema: "kaivo.plugin.declarations.v1".into(),
            refunds: None,
            events: None,
            query: Some(MessageFacts {
                statuses: None,
                payee_on_wire: Some(false),
                evidence: "e".into(),
            }),
            callback: None,
            fields: vec![],
            unsigned_messages: vec![],
            routes: vec![],
            credential_authority: vec![],
        };
        let v = verdict(
            r#"{"appid":"app-1","pid":"m-999","order":"ord-7"}"#,
            &fields,
            Some(&free),
        );
        assert_eq!(v["status"], "failed", "{v}");

        // In the catalogue, a declared field must be in its fixture, and a payee must be a
        // recipe identity.
        let mut report = Report::new();
        report.recipe = Some(json!({"public_identities":{"pid":{"expected":"m-207"}}}));
        let status = Field {
            class: FieldClass::NativeStatus,
            ..payee_field("query_payment/success", exchange(0), json_at("/status"))
        };
        let wrong_payee = payee_field("query_payment/success", exchange(0), json_at("/appid"));
        report.declarations = Some(Declarations {
            fields: vec![pid, status, wrong_payee],
            ..free
        });
        let none = |_: &Case| Targets {
            amounts: vec![],
            order: Some("ord-7".into()),
            refund: None,
            identities: vec![],
        };
        let mut run =
            |_: &Value| -> Result<Observation> { Ok(obs(success.actual.clone(), vec![Some(0)])) };
        catalogue(
            &mut report,
            &ops,
            (true, false),
            std::slice::from_ref(&success),
            &mut run,
            &none,
            |_, _| Ok(vec![]),
        )
        .unwrap();
        let doc = serde_json::to_value(&report).unwrap();
        let declared: Vec<_> = doc["mutations"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|m| {
                m["operator"]
                    .as_str()
                    .unwrap()
                    .starts_with("declared_field:")
            })
            .map(|m| (m["operator"].clone(), m["verdict"]["field"].clone()))
            .collect();
        assert_eq!(
            declared,
            [
                (json!("declared_field:native_status"), json!("/fields/1")),
                (json!("declared_field:payee"), json!("/fields/2")),
            ]
        );
    }
    // The declared class applies to its own message only, and a declared payee contradicts
    // payee_on_wire false even when its value is no recipe identity.
    #[test]
    fn declared_fields_bind_to_their_message() {
        let b64 = |t: &str| BASE64_STANDARD.encode(t);
        let case = Case {
            path: "fixtures/q.json".into(),
            sample: json!({"name":"query_payment/success","operation":"query_payment","input":{"order_id":"ord-7"},
                "exchanges":[{"request":{},"response":{"status":200,"headers":{},"body":b64(r#"{"status":"1"}"#)}},
                             {"request":{},"response":{"status":200,"headers":{},"body":b64(r#"{"status":"1"}"#)}}]}),
            actual: completed("order-id", "u"),
        };
        let t = Targets {
            amounts: vec![],
            order: None,
            refund: None,
            identities: vec![],
        };
        let declared = [(
            Place::Response(1),
            "/status".to_owned(),
            FieldClass::NativeStatus,
        )];
        let all = variants(&case, &t, &declared);
        let expect = |field: &str| {
            all.iter()
                .find(|v| v.operator == "field_changed" && v.field == field)
                .map(|v| v.expect)
                .unwrap()
        };
        assert_eq!(
            expect("/exchanges/0/response/body/status"),
            Expect::RefuseOrIdentical
        );
        assert_eq!(
            expect("/exchanges/1/response/body/status"),
            Expect::Declared
        );

        let ops = vec!["query_payment".to_owned()];
        let success = Case {
            sample: {
                let mut s = case.sample.clone();
                s["exchanges"] = json!([{"request":{},"response":{"status":200,"headers":{},"body":b64(r#"{"pid":"x-1"}"#)}}]);
                s
            },
            ..case
        };
        let free = Declarations {
            schema: "kaivo.plugin.declarations.v1".into(),
            refunds: None,
            events: None,
            query: Some(MessageFacts {
                statuses: None,
                payee_on_wire: Some(false),
                evidence: "e".into(),
            }),
            callback: None,
            fields: vec![],
            unsigned_messages: vec![],
            routes: vec![],
            credential_authority: vec![],
        };
        let fields = [payee_field(
            "query_payment/success",
            exchange(0),
            json_at("/pid"),
        )];
        let inputs = Inputs {
            operations: &ops,
            declarations: Some(&free),
            identities: &[],
            has_credentials: true,
            wire_order: &order_id,
            fields: &fields,
            content_routed: false,
        };
        let out = semantic_controls(&inputs, std::slice::from_ref(&success), &[]);
        let v = out
            .iter()
            .find(|(_, m)| m.fixture == "query_payment/wrong_payee.json")
            .map(|(_, m)| serde_json::to_value(&m.verdict).unwrap())
            .unwrap();
        assert_eq!(v["status"], "failed", "{v}");
        assert!(
            v["reason"]
                .as_str()
                .unwrap()
                .contains("a payee field is declared"),
            "{v}"
        );
    }
    // Content routing that refuses a callback without its order number makes the callback's
    // missing_order_id control inapplicable, but only with matching route evidence.
    #[test]
    fn content_routing_evidence_replaces_the_callback_missing_order_control() {
        let route = |name: &str, query: &str, actual: Value| {
            let mut sample =
                json!({"input":{"body":"","raw_query":BASE64_STANDARD.encode(query),"headers":{}}});
            sample["name"] = name.into();
            sample["operation"] = "route_callback".into();
            Case {
                path: format!("fixtures/{}.json", name.replace('/', "_")),
                sample,
                actual,
            }
        };
        let routed = json!({"category":"completed","requests":0,"responses":0,
            "result":{"subjects":[{"kind":"order","order_id":"ord-7","wire_id":"ord-7"}]}});
        let refused = json!({"category":"not_sent","code":"plugin_error","diagnostic":"malformed","requests":0,"responses":0});
        let success = route(
            "route_callback/success",
            "money=3.00&out_trade_no=ord-7&pid=1002&sign=x",
            routed,
        );
        let malformed = |query: &str| route("route_callback/malformed", query, refused.clone());
        let ops = vec!["callback".to_owned()];
        let verdict = |cases: &[Case], content_routed: bool| {
            let inputs = Inputs {
                operations: &ops,
                declarations: None,
                identities: &[],
                has_credentials: true,
                wire_order: &order_id,
                fields: &[],
                content_routed,
            };
            semantic_controls(&inputs, cases, &[])
                .into_iter()
                .find(|(_, m)| m.fixture == "verify_callback/missing_order_id.json")
                .map(|(_, m)| serde_json::to_value(&m.verdict).unwrap())
                .unwrap()
        };
        let good = [success.clone(), malformed("money=3.00&pid=1002&sign=x")];
        let v = verdict(&good, true);
        assert_eq!(v["status"], "not_applicable", "{v}");
        assert!(
            v["reason"].as_str().unwrap().contains("out_trade_no"),
            "{v}"
        );
        // A URL-routed role (manifest callback routing "url") reaches verify_callback without
        // the order number, so the same route evidence does not apply.
        assert_eq!(verdict(&good, false)["status"], "uncovered");
        // The refused route lacks another field too, keeps the order field, or completed.
        for query in [
            "money=3.00&sign=x",
            "money=3.00&out_trade_no=ord-9&pid=1002&sign=x",
            "money=3.00&out_trade_no=&pid=1002&sign=x",
        ] {
            let v = verdict(&[success.clone(), malformed(query)], true);
            assert_eq!(v["status"], "uncovered", "{query}: {v}");
        }
        let completed = route(
            "route_callback/malformed",
            "money=3.00&pid=1002&sign=x",
            json!({"category":"completed","result":{"subjects":[]}}),
        );
        assert_eq!(verdict(&[success, completed], true)["status"], "uncovered");
    }
}
