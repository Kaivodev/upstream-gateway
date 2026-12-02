use super::{
    Check,
    attributes::instruction_host,
    http,
    scan::Scanner,
    state::State,
    step::Input,
    types::{Attribute, Extra, Instruction, Money, Movement, Order, Payment, Refund, UtcTime},
};
use crate::{engine::Options, time, valid_money};
use plugin_package::Registry;
use std::collections::BTreeSet;

#[derive(Debug)]
pub struct PaymentResult {
    pub payment: Box<Payment>,
    pub code: Option<String>,
    pub state: Option<Vec<u8>>,
}

pub(super) fn listed(list: &[String], value: &str) -> bool {
    list.iter().any(|s| s == value)
}

pub(super) fn visible(s: &str) -> bool {
    (1..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
}

fn reference_name(s: &str) -> bool {
    s.len() <= 64
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
}

pub(super) fn timestamp(t: &UtcTime) -> time::Timestamp {
    (t.seconds, t.nanos)
}

fn positive(m: &Money) -> bool {
    valid_money(&m.amount, &m.currency) && m.amount != "0"
}

impl Input {
    pub(super) fn payment_order(&self) -> Option<(&'static str, &Order)> {
        match self {
            Self::CreatePayment(i) => Some(("create_payment", &i.order)),
            Self::QueryPayment(o) => Some(("query_payment", o)),
            Self::ClosePayment(o) => Some(("close_payment", o)),
            Self::Verify(i) => i.order.as_ref().map(|o| ("callback", o)),
            _ => None,
        }
    }

    pub(super) fn check_payment(&self, state: &State) -> Check<()> {
        self.check_order(&state.manifest)
    }

    pub(super) fn check_order(&self, m: &plugin_package::Manifest) -> Check<()> {
        let order = match self {
            Self::CreatePayment(i) => &i.order,
            Self::QueryPayment(o) | Self::ClosePayment(o) => o,
            Self::CreateRefund(i) => &i.order,
            Self::QueryRefund(i) => &i.order,
            Self::Verify(i) => match &i.order {
                Some(order) => order,
                None => return Ok(()),
            },
            Self::Route(_) => return Ok(()),
        };
        if !m.currencies.contains_key(&order.money.currency) {
            return Err("currency_unsupported");
        }
        if !positive(&order.money) {
            return Err("input_amount");
        }
        if std::iter::once(&order.created_at)
            .chain(&order.pay_before)
            .any(|t| !time::valid(timestamp(t)))
        {
            return Err("input_time");
        }
        if let Self::CreatePayment(i) = self {
            if !listed(&m.payment_methods, &i.method) {
                return Err("method_unsupported");
            }
            if i.intent != "sale" {
                return Err("intent_unsupported");
            }
        } else if (matches!(self, Self::QueryPayment(_) | Self::ClosePayment(_))
            || matches!(self, Self::Verify(i) if i.subject.kind == "order"))
            && m.lazy_create == Some(true)
            && order.pay_before.is_none()
        {
            return Err("order_facts_unavailable");
        }
        if order
            .state
            .as_ref()
            .is_some_and(|s| m.state.is_none() || s.len() > super::Limits::ORDER_STATE_BYTES)
        {
            return Err("input_state");
        }
        Ok(())
    }

    pub(super) fn check_code(
        &self,
        state: &State,
        code: &str,
        allowed_standard: Option<&str>,
    ) -> Check<()> {
        if !visible(code)
            || listed(Registry::codes("standard"), code) && allowed_standard != Some(code)
            || self.names_buyer(state, code)
        {
            return Err("output_code");
        }
        Ok(())
    }

    pub(super) fn names_buyer(&self, state: &State, text: &str) -> bool {
        let attrs: &[Attribute] = match self {
            Self::CreatePayment(i) => &i.attributes,
            Self::CreateRefund(i) => &i.attributes,
            _ => &[],
        };
        let mut scan = Scanner::default();
        for a in attrs.iter().filter(|a| {
            a.value.len() >= 4
                && state.manifest.attributes[&a.name].privacy.as_deref() == Some("buyer")
        }) {
            scan.add(a.value.as_bytes());
        }
        scan.bytes(text.as_bytes())
    }
}

// Each decimal column holds at most 65 signed digits (64 movements and the order).
// Carrying the difference tests equality even when a sum exceeds 78 digits.
fn balances(movements: &[Movement], currency: &str, expected: &str) -> bool {
    let mut digits = [0i16; 78];
    let mut add = |amount: &str, sign: i16| {
        for (column, b) in digits.iter_mut().zip(amount.bytes().rev()) {
            *column += sign * i16::from(b - b'0');
        }
    };
    add(expected, -1);
    for m in movements
        .iter()
        .filter(|m| m.final_ && m.money.currency == currency)
    {
        match m.kind.as_str() {
            "charge" => add(&m.money.amount, 1),
            "reversal" | "refund" => add(&m.money.amount, -1),
            _ => (),
        }
    }
    let mut carry = 0;
    for digit in digits {
        let sum = digit + carry;
        if sum % 10 != 0 {
            return false;
        }
        carry = sum / 10;
    }
    carry == 0
}

fn url_host<'a>(i: &'a Instruction, options: &Options) -> Option<&'a str> {
    if i.value.len() > 8192 {
        return None;
    }
    instruction_host(&i.value, |authority| {
        options.development_hosts.contains(authority)
    })
}

fn endpoint_host(state: &State, options: &Options, host: &str) -> bool {
    state.manifest.endpoints.keys().any(|name| {
        http::base(&state.manifest, name, state.config_values(), options)
            .ok()
            .and_then(|url| plugin_package::base_url_host(url, true))
            .is_some_and(|h| h.eq_ignore_ascii_case(host))
    })
}

fn instruction(i: &Instruction, state: &State, options: &Options) -> bool {
    match i.kind.as_str() {
        "qr" => {
            (1..=8192).contains(&i.value.len())
                && !i.value.chars().any(char::is_control)
                && i.fields.is_empty()
        }
        "redirect" => url_host(i, options).is_some() && i.fields.is_empty(),
        "form_post" => {
            url_host(i, options).is_some_and(|h| endpoint_host(state, options, h))
                && (1..=64).contains(&i.fields.len())
                && i.fields.iter().all(|f| {
                    (1..=128).contains(&f.name.len()) && !f.name.chars().any(char::is_control)
                })
                && i.fields
                    .iter()
                    .map(|f| f.name.len() + f.value.len())
                    .sum::<usize>()
                    <= 32 << 10
        }
        _ => false,
    }
}

fn now(state: &State) -> Check<time::Timestamp> {
    state.active()?;
    let result = state.env.now(
        state.cancel.deadline.unwrap_or(state.deadline),
        &state.cancel,
    );
    state.active()?;
    result
        .ok()
        .filter(|t| time::valid(*t))
        .ok_or("host_service")
}

/// Return whether the payment deadline and the configured margin behind it have passed.
fn expired(order: &Order, state: &State) -> Check<bool> {
    let end = || {
        let (s, n) = timestamp(order.pay_before.as_ref()?);
        let margin = state.config_values().get("unpaid_timeout_seconds")?;
        Some((s.checked_add_unsigned(margin.parse().ok()?)?, n))
    };
    Ok(match end() {
        Some(end) => now(state)? >= end,
        None => false,
    })
}

/// Return whether the settlement delay changed the reported status.
fn check_status(p: &mut Payment, order: &Order, state: &State, inferred: bool) -> Check<bool> {
    let charge = |m: &Movement| m.kind == "charge";
    let currency = &p.money.currency;

    match p.status.as_str() {
        "paid" => {
            // A foreign return has no known value in the order currency.
            let foreign_return = |m: &Movement| {
                m.final_
                    && matches!(m.kind.as_str(), "refund" | "reversal")
                    && m.money.currency != *currency
            };
            if !p.movements.is_empty() && !balances(&p.movements, currency, &p.money.amount)
                || p.movements.iter().any(foreign_return)
            {
                return Err("amount_mismatch");
            }
            if let Some(delay) = state.manifest.settle_delay_seconds {
                let mut latest = None;
                for m in p.movements.iter().filter(|m| charge(m) && m.final_) {
                    let at = timestamp(m.occurred_at.as_ref().ok_or("output_movement")?);
                    latest = latest.max(Some(at));
                }
                // No payment precedes its order, so neither does the delay.
                let (s, n) = latest
                    .ok_or("output_movement")?
                    .max(timestamp(&order.created_at));
                if now(state)? < (s + i64::from(delay), n) {
                    p.status = "pending".into();
                    p.paid_at = None;
                    return Ok(true);
                }
            }
        }
        // Money that arrived or went back contradicts "never paid".
        "closed" | "failed" if p.movements.iter().any(|m| m.kind != "fee") => {
            return Err("output_status");
        }
        "reversed"
            if p.paid_at.is_none() && !p.movements.iter().any(charge)
                || p.movements.iter().any(|m| {
                    charge(m) && !m.final_ || !balances(&p.movements, &m.money.currency, "0")
                }) =>
        {
            return Err("output_status");
        }
        _ => (),
    }
    if inferred && p.status == "closed" && (!p.movements.is_empty() || p.instruction.is_some()) {
        return Err("output_status");
    }
    Ok(false)
}

pub(super) fn payment(
    input: &Input,
    state: &State,
    options: &Options,
    has_response: bool,
    mut p: Payment,
    extra: Extra,
) -> Check<PaymentResult> {
    check_payment_result(input, state, options, has_response, &mut p, &extra)?;
    Ok(PaymentResult {
        payment: Box::new(p),
        code: extra.code,
        state: extra.state,
    })
}

pub(super) fn check_payment_result(
    input: &Input,
    state: &State,
    options: &Options,
    has_evidence: bool,
    p: &mut Payment,
    extra: &Extra,
) -> Check<()> {
    let (op, order) = input.payment_order().ok_or("output_identity")?;
    let manifest = &state.manifest;
    let requires = |cap| listed(&manifest.requires, cap);
    if !has_evidence
        && !(op == "create_payment"
            && manifest
                .offline_operations
                .as_ref()
                .is_some_and(|ops| listed(ops, op))
            && p.status == "pending"
            && p.upstream_id.is_none()
            && p.references.is_empty()
            && p.movements.is_empty()
            && p.binding == "none"
            && p.instruction.as_ref().is_some_and(|i| {
                matches!(i.kind.as_str(), "redirect" | "form_post")
                    && url_host(i, options).is_some_and(|h| endpoint_host(state, options, h))
            }))
    {
        return Err("unsubstantiated_result");
    }
    if p.order_id != order.order_id {
        return Err("output_identity");
    }
    if p.money.amount != order.money.amount || p.money.currency != order.money.currency {
        return Err("amount_mismatch");
    }
    let registered = |kind, s: &str| listed(Registry::values(kind), s);
    if !registered("status", &p.status)
        || !registered("binding", &p.binding)
        || p.movements.iter().any(|m| !registered("movement", &m.kind))
        || p.instruction.as_ref().is_some_and(|i| {
            !registered("instruction", &i.kind) || !listed(&manifest.instructions, &i.kind)
        })
        || !p.facts.is_empty()
    {
        return Err("output_structure");
    }
    let mut names = BTreeSet::new();
    if p.references.len() > 4
        || p.references
            .iter()
            .any(|r| !reference_name(&r.name) || !visible(&r.value) || !names.insert(&r.name))
    {
        return Err("output_reference");
    }
    if op == "callback" && p.instruction.is_some() {
        return Err("output_instruction");
    }
    let inferred = extra.code.as_deref() == Some("timeout_inferred_close");
    if p.upstream_id.as_ref().is_some_and(|id| !visible(id))
        || order.upstream_id.is_some() && p.upstream_id != order.upstream_id
        || p.upstream_id.is_none()
            && match p.status.as_str() {
                "paid" | "reversed" => true,
                "closed" if inferred => false,
                // What never existed upstream can only be inferred to be closed.
                "closed" | "failed" if manifest.lazy_create == Some(true) => true,
                _ => has_evidence && !requires("create.late-upstream-id@1"),
            }
    {
        return Err("output_identity");
    }
    if p.paid_at
        .iter()
        .chain(&p.expires_at)
        .chain(p.movements.iter().filter_map(|m| m.occurred_at.as_ref()))
        .any(|t| !time::valid(timestamp(t)))
    {
        return Err("output_time");
    }
    if p.paid_at.is_some() && !matches!(p.status.as_str(), "paid" | "reversed" | "unknown") {
        return Err("output_status");
    }
    let mut ids = BTreeSet::new();
    if p.movements.len() > 64
        || p.movements.iter().any(|m| {
            m.id.as_deref()
                .is_some_and(|id| !visible(id) || !ids.insert((&m.kind, id)))
                || !positive(&m.money)
        })
    {
        return Err("output_movement");
    }
    let downgraded = check_status(p, order, state, inferred)?;
    // Until it expires the upstream may create the order and take the payment, whatever the
    // plugin says.
    if manifest.lazy_create == Some(true)
        && matches!(p.status.as_str(), "closed" | "failed")
        && !inferred
        && !expired(order, state)?
    {
        return Err("output_status");
    }
    if let Some(i) = &p.instruction
        && (p.status != "pending" || downgraded || !instruction(i, state, options))
    {
        return Err("output_instruction");
    }
    if let Some(t) = &p.expires_at {
        if p.status != "pending" || p.instruction.is_none() {
            return Err("output_time");
        }
        let current = now(state)?;
        if timestamp(t) <= current || timestamp(t) > (current.0 + 7 * 86400, current.1) {
            return Err("output_time");
        }
    }
    // A create that the settlement delay made pending has nothing to show the payer.
    if op == "create_payment"
        && p.status == "pending"
        && !downgraded
        && p.instruction.is_none()
        && !requires("create.deferred@1")
    {
        return Err("output_instruction");
    }
    check_state(manifest, op, extra)?;
    if let Some(code) = &extra.code {
        input.check_code(state, code, Some("timeout_inferred_close"))?;
        if inferred {
            if op != "query_payment" || p.status != "closed" || !requires("query.inferred-close@1")
            {
                return Err("output_code");
            }
            if !expired(order, state)? {
                return Err("output_code");
            }
        }
    }
    if p.binding == "order-id" && !state.saw_wire_id {
        p.binding = "reference".into();
    }
    if p.binding == "reference" && p.upstream_id.is_none() && p.references.is_empty() {
        p.binding = "none".into();
    }
    Ok(())
}

fn check_state(manifest: &plugin_package::Manifest, op: &str, extra: &Extra) -> Check<()> {
    if extra.state.as_ref().is_some_and(|s| {
        s.len() > super::Limits::ORDER_STATE_BYTES
            || !manifest
                .state
                .as_ref()
                .is_some_and(|r| listed(&r.write, op))
    }) {
        return Err("output_structure");
    }
    Ok(())
}

pub(super) struct RefundFacts<'a> {
    op: &'static str,
    pub order: &'a Order,
    id: &'a str,
    pub wire_id: &'a str,
    upstream_id: Option<&'a str>,
    total: &'a Money,
    money: &'a Money,
}

impl Input {
    pub(super) fn refund_facts(&self) -> Option<RefundFacts<'_>> {
        let (op, order, id, wire_id, upstream_id, total, money) = match self {
            Self::CreateRefund(i) => (
                "create_refund",
                &i.order,
                &i.refund_id,
                &i.wire_refund_id,
                None,
                &i.total,
                &i.money,
            ),
            Self::QueryRefund(i) => (
                "query_refund",
                &i.order,
                &i.refund_id,
                &i.wire_refund_id,
                i.upstream_refund_id.as_deref(),
                &i.total,
                &i.money,
            ),
            Self::Verify(i) => {
                let r = i.refund.as_ref()?;
                (
                    "callback",
                    i.order.as_ref()?,
                    &r.refund_id,
                    &r.wire_refund_id,
                    r.upstream_refund_id.as_deref(),
                    &r.total,
                    &r.money,
                )
            }
            _ => return None,
        };
        Some(RefundFacts {
            op,
            order,
            id,
            wire_id,
            upstream_id,
            total,
            money,
        })
    }
}

impl RefundFacts<'_> {
    pub(super) fn check_input(&self) -> Check<()> {
        // Canonical positive decimals sort by digit count, then lexicographically.
        let greater =
            |a: &Money, b: &Money| (a.amount.len(), &a.amount) > (b.amount.len(), &b.amount);
        if !positive(self.total)
            || !positive(self.money)
            || self.money.currency != self.total.currency
            || self.total.currency != self.order.money.currency
            || greater(self.money, self.total)
            || greater(self.total, &self.order.money)
        {
            return Err("input_refund");
        }
        Ok(())
    }

    pub(super) fn check_result(&self, r: &mut Refund, state: &State) -> Check<()> {
        if r.order_id != self.order.order_id || r.refund_id != self.id {
            return Err("output_identity");
        }
        let equal = |a: &Money, b: &Money| a.amount == b.amount && a.currency == b.currency;
        if !equal(&r.total, self.total) || !equal(&r.money, self.money) {
            return Err("amount_mismatch");
        }
        if !listed(Registry::values("refund_status"), &r.status)
            || !listed(Registry::values("refund_binding"), &r.binding)
            || !r.facts.is_empty()
        {
            return Err("output_structure");
        }
        if r.upstream_refund_id.as_ref().is_some_and(|s| !visible(s))
            || self.upstream_id.is_some() && r.upstream_refund_id.as_deref() != self.upstream_id
        {
            return Err("output_identity");
        }
        if let Some(t) = &r.succeeded_at {
            if !time::valid(timestamp(t)) {
                return Err("output_time");
            }
            if r.status != "succeeded" {
                return Err("output_status");
            }
        }
        if r.binding == "refund-id" && !state.saw_wire_refund_id {
            r.binding = "reference".into();
        }
        if r.binding == "reference" && r.upstream_refund_id.is_none() {
            r.binding = "none".into();
        }
        Ok(())
    }
}

pub(super) fn refund(
    input: &Input,
    state: &State,
    mut r: Refund,
    extra: Extra,
) -> Check<super::execute::Completed> {
    let facts = input.refund_facts().ok_or("output_identity")?;
    facts.check_result(&mut r, state)?;
    check_state(&state.manifest, facts.op, &extra)?;
    if let Some(code) = &extra.code {
        input.check_code(state, code, None)?;
    }
    Ok(super::execute::Completed::Refund {
        refund: Box::new(r),
        extra,
    })
}
