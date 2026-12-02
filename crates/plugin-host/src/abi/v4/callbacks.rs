use super::{
    Check,
    execute::{Completed, Outcome},
    http::normalize,
    identifiers,
    ops::callback::{self, EventBody},
    results::{self, listed, timestamp, visible},
    state::State,
    step::Input,
    types::Extra,
};
use crate::{engine::Options, time};
use plugin_package::{Ack, Callback, CallbackBody};
use std::collections::BTreeSet;

#[derive(Debug)]
pub struct Subject {
    pub kind: String,
    pub order_id: Option<String>,
    pub refund_id: Option<String>,
    pub reference: Option<String>,
    // Verification compares these, as routed, with what the platform ids map to.
    pub wire_id: Option<String>,
    pub wire_refund_id: Option<String>,
}

fn rules(state: &State) -> Check<&Callback> {
    state
        .manifest
        .callback
        .as_ref()
        .ok_or("unsupported_operation")
}

pub(super) fn inbound(raw: &mut callback::Inbound, state: &State) -> Check<()> {
    check_inbound(raw, rules(state)?)
}

pub(super) fn check_inbound(raw: &mut callback::Inbound, cb: &Callback) -> Check<()> {
    if !listed(&cb.methods, &raw.method)
        || !cb.allow_query && !raw.raw_query.is_empty()
        || raw.raw_query.len() > super::Limits::CALLBACK_QUERY_BYTES
        || raw.body.len() > super::Limits::CALLBACK_BODY_BYTES
        || !raw.path_suffix.is_empty()
            && (cb.routing != "url"
                || raw.path_suffix.len() > 200
                || !raw.path_suffix.split('/').all(plugin_package::path_segment))
        || raw
            .source_ip
            .as_deref()
            .is_some_and(|ip| !crate::http::valid_client_ip(ip))
    {
        return Err("callback_request");
    }
    let mut headers =
        normalize(std::mem::take(&mut raw.headers), false).map_err(|_| "callback_request")?;
    match &cb.body {
        CallbackBody::Mode(s) if s == "none" && !raw.body.is_empty() => {
            return Err("callback_request");
        }
        CallbackBody::Content { content_types } => {
            // Notifications in a query have no body to name a type for.
            let allowed = match headers.iter().find(|(k, _)| k == "Content-Type") {
                Some((_, values)) => matches!(
                    values.as_slice(),
                    [v] if plugin_package::media(v).is_some_and(|t| listed(content_types, &t))
                ),
                None => raw.body.is_empty(),
            };
            if !allowed {
                return Err("callback_content_type");
            }
        }
        _ => (),
    }
    headers.retain(|(k, _)| cb.headers.iter().any(|h| h.eq_ignore_ascii_case(k)));
    raw.headers = headers;
    Ok(())
}

pub(super) fn check_subject(i: &callback::Input, state: &State) -> Check<()> {
    let order = i.order.as_ref().ok_or("input_subject")?;
    let refund_wire = i.refund.as_ref().map(|r| r.wire_refund_id.as_str());
    subject_matches(i, rules(state)?, &order.wire_id, refund_wire)
}

pub(super) fn subject_matches(
    i: &callback::Input,
    cb: &Callback,
    wire_id: &str,
    refund_wire: Option<&str>,
) -> Check<()> {
    let s = &i.subject;
    let matches_order = s.wire_id.as_ref().is_none_or(|id| id == wire_id);
    let valid = match s.kind.as_str() {
        "order" => {
            listed(&cb.events, "payment")
                && (s.wire_id.is_some() || cb.routing == "url")
                && s.wire_refund_id.is_none()
                && refund_wire.is_none()
        }
        "refund" => {
            listed(&cb.events, "refund")
                && refund_wire.is_some()
                && s.wire_refund_id.as_deref() == refund_wire
        }
        _ => false,
    };
    if !valid || !matches_order || s.reference.as_deref().is_some_and(|r| !visible(r)) {
        return Err("input_subject");
    }
    Ok(())
}

fn ack(state: &State, a: callback::Ack) -> Check<Ack> {
    let rule = rules(state)?
        .acks
        .get(&a.name)
        .filter(|_| a.fields.is_empty())
        .ok_or("callback_ack")?;
    if state.scan.bytes(rule.body.as_bytes())
        || rule
            .content_type
            .as_ref()
            .is_some_and(|t| state.scan.bytes(t.as_bytes()))
    {
        return Err("secret_leak");
    }
    Ok(Ack {
        status: rule.status,
        body: rule.body.clone(),
        content_type: rule.content_type.clone(),
    })
}

pub(super) fn route(state: &State, r: callback::Routing) -> Check<Outcome> {
    let cb = rules(state)?;
    if r.subjects.len() > 16 {
        return Err("output_structure");
    }
    let default = identifiers::identity();
    let (order_rule, refund_rule) = identifiers::rules(&state.manifest, &default);
    let mut seen = BTreeSet::new();
    let mut subjects = Vec::new();
    for s in &r.subjects {
        let kind_ok = match s.kind.as_str() {
            "order" => {
                listed(&cb.events, "payment") && s.wire_id.is_some() && s.wire_refund_id.is_none()
            }
            "refund" => listed(&cb.events, "refund") && s.wire_refund_id.is_some(),
            _ => false,
        };
        if !kind_ok
            || s.wire_id.iter().chain(&s.wire_refund_id).any(|id| {
                !(1..=255).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_graphic())
            })
            || s.reference.as_deref().is_some_and(|r| !visible(r))
            || !seen.insert((&s.kind, &s.wire_id, &s.wire_refund_id, &s.reference))
        {
            return Err("output_structure");
        }
        let map = |id: &Option<String>, rule| match id {
            None => Some(None),
            Some(id) => identifiers::platform(id, rule, state.config_values()).map(Some),
        };
        if let (Some(order_id), Some(refund_id)) = (
            map(&s.wire_id, order_rule),
            map(&s.wire_refund_id, refund_rule),
        ) {
            subjects.push(Subject {
                kind: s.kind.clone(),
                order_id,
                refund_id,
                reference: s.reference.clone(),
                wire_id: s.wire_id.clone(),
                wire_refund_id: s.wire_refund_id.clone(),
            });
        }
    }
    let ack = match (r.subjects.is_empty(), r.ack) {
        (true, Some(a)) => Some(ack(state, a)?),
        (false, None) => None,
        _ => return Err("callback_ack"),
    };
    if subjects.is_empty() && ack.is_none() {
        return Ok(Outcome::Rejected {
            code: "no_subject".into(),
            diagnostic: None,
        });
    }
    Ok(Outcome::Completed(Completed::Route { subjects, ack }))
}

pub(super) fn verify(
    input: &Input,
    state: &State,
    options: &Options,
    mut v: callback::Verified,
) -> Check<Completed> {
    let mut ids = BTreeSet::new();
    if !(1..=16).contains(&v.events.len())
        || v.events.iter().any(|e| {
            !visible(&e.event_id)
                || !ids.insert(&e.event_id)
                || e.occurred_at
                    .as_ref()
                    .is_some_and(|t| !time::valid(timestamp(t)))
                || matches!(e.body, EventBody::Other(_))
        })
    {
        return Err("output_structure");
    }
    let ack = ack(state, v.ack)?;
    // The subject decided which rules the input passed: an event of another kind has none.
    let refund = input.refund_facts();
    for e in &mut v.events {
        match (&mut e.body, &refund) {
            (EventBody::Payment(p), None) => results::check_payment_result(
                input,
                state,
                options,
                true,
                p,
                &Extra {
                    code: None,
                    state: None,
                },
            )?,
            (EventBody::Refund(r), Some(facts)) => facts.check_result(r, state)?,
            _ => return Err("output_identity"),
        }
    }
    Ok(Completed::Verify {
        events: v.events,
        ack,
    })
}
