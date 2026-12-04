use super::{
    Check, Loaded, attributes, callbacks,
    http::{BODY_LIMIT, Template, normalize, supported_response_codings},
    identifiers,
    measure::{Measure, STEP_BYTES},
    ops::*,
    results::{self, PaymentResult},
    state::State,
    step::{Input, Step},
    types::{Failure, Response},
};
use crate::{
    engine::{Host, Options},
    environment::{
        AddressForbidden, Cancellation, CapturedResponse, Dispatch, Environment, MissingResponse,
        WireIncoming,
    },
};
use std::{io::Read, sync::Arc, time::Instant};

#[derive(Debug)]
pub enum Completed {
    Payment(PaymentResult),
    Refund {
        refund: Box<super::types::Refund>,
        extra: super::types::Extra,
    },
    Route {
        subjects: Vec<callbacks::Subject>,
        ack: Option<plugin_package::Ack>,
    },
    Verify {
        events: Vec<callback::Event>,
        ack: plugin_package::Ack,
    },
}

pub enum Outcome {
    Completed(Completed),
    Rejected {
        code: String,
        diagnostic: Option<String>,
    },
    Unknown {
        code: &'static str,
        diagnostic: Option<String>,
    },
    NotSent {
        code: &'static str,
        diagnostic: Option<String>,
    },
}

impl Outcome {
    fn failure(dispatched: bool, code: &'static str, diagnostic: Option<String>) -> Self {
        if dispatched {
            Self::Unknown { code, diagnostic }
        } else {
            Self::NotSent { code, diagnostic }
        }
    }
}

pub struct Execution {
    pub result: Outcome,
    pub requests: usize,
    pub responses: usize,
    pub steps: usize,
}

impl Input {
    /// Validate public owner input before the gateway binds a credential version.
    /// Execution repeats validation at its own trust boundary and scans with the bound keys.
    pub fn check_input(&self, loaded: &Loaded, config: &super::Config) -> Result<(), &'static str> {
        let m = loaded.manifest();
        if let Some(facts) = self.refund_facts() {
            facts.check_input()?;
        }
        self.check_order(m)?;
        match self {
            Self::CreatePayment(i) => attributes::check(&i.attributes, &m.attributes),
            Self::CreateRefund(i) => attributes::check(&i.attributes, &m.attributes),
            Self::Verify(i) => {
                let cb = m.callback.as_ref().ok_or("unsupported_operation")?;
                callbacks::check_inbound(&mut i.raw.clone(), cb)?;
                let order = i.order.as_ref().ok_or("input_subject")?;
                let default = identifiers::identity();
                let (order_rule, refund_rule) = identifiers::rules(m, &default);
                let order_wire = identifiers::wire(&order.order_id, order_rule, config)?;
                let refund_wire = i
                    .refund
                    .as_ref()
                    .map(|r| identifiers::wire(&r.refund_id, refund_rule, config))
                    .transpose()?;
                callbacks::subject_matches(i, cb, &order_wire, refund_wire.as_deref())
            }
            Self::Route(raw) => {
                let cb = m
                    .callback
                    .as_ref()
                    .filter(|c| c.routing != "url")
                    .ok_or("unsupported_operation")?;
                callbacks::check_inbound(&mut raw.clone(), cb)
            }
            _ => Ok(()),
        }
    }

    pub(super) fn prepare(&mut self, state: &mut State) -> Check<()> {
        let route = matches!(self, Input::Route(_));
        if route
            && state
                .manifest
                .callback
                .as_ref()
                .is_some_and(|c| c.routing == "url")
        {
            return Err("unsupported_operation");
        }
        match self {
            Self::Route(raw) => callbacks::inbound(raw, state)?,
            Self::Verify(i) => callbacks::inbound(&mut i.raw, state)?,
            _ => (),
        }
        state.prepare(route)?;
        if self.measure() > STEP_BYTES {
            return Err("input_limit");
        }
        if self.leaks(&state.scan) {
            return Err("secret_leak");
        }
        self.check_payment(state)?;
        if let Some(facts) = self.refund_facts() {
            facts.check_input()?;
        }
        let default = identifiers::identity();
        let (order_rule, refund_rule) = identifiers::rules(&state.manifest, &default);
        let (order, refund, attrs) = match self {
            Input::CreatePayment(i) => (Some(&mut i.order), None, Some(&mut i.attributes)),
            Input::QueryPayment(o) | Input::ClosePayment(o) => (Some(o), None, None),
            Input::CreateRefund(i) => (
                Some(&mut i.order),
                Some((&i.refund_id, &mut i.wire_refund_id)),
                Some(&mut i.attributes),
            ),
            Input::QueryRefund(i) => (
                Some(&mut i.order),
                Some((&i.refund_id, &mut i.wire_refund_id)),
                None,
            ),
            Input::Route(_) => (None, None, None),
            Input::Verify(i) => (
                i.order.as_mut(),
                i.refund
                    .as_mut()
                    .map(|r| (&r.refund_id, &mut r.wire_refund_id)),
                None,
            ),
        };
        if let Some(o) = order {
            o.wire_id = identifiers::wire(&o.order_id, order_rule, state.config_values())?;
        }
        if let Some((id, wire)) = refund {
            *wire = identifiers::wire(id, refund_rule, state.config_values())?;
        }
        if let Some(attrs) = attrs {
            attributes::filter(attrs, &state.manifest.attributes)?;
            for a in attrs {
                if state.manifest.attributes[&a.name].privacy.as_deref() == Some("buyer") {
                    state.private.add(a.value.as_bytes());
                }
            }
        }
        if self.leaks(&state.scan) {
            return Err("secret_leak");
        }
        let refund = self.refund_facts();
        let order = match &refund {
            Some(facts) => Some(facts.order),
            None => self.payment_order().map(|(_, order)| order),
        };
        let order = order.map_or("", |o| &o.wire_id);
        let refund = refund.map_or("", |f| f.wire_id);
        // Where one id could pass for the other, a sighting of it proves nothing.
        let own = |id: &str, other: &str| {
            if identifiers::confusable(other.as_bytes(), id.as_bytes()) {
                String::new()
            } else {
                id.to_owned()
            }
        };
        (state.wire_id, state.wire_refund_id) = (own(order, refund), own(refund, order));
        if let Self::Verify(i) = self {
            callbacks::check_subject(i, state)?;
            state.observe(&i.raw.raw_query);
            state.observe(&i.raw.body);
        }
        state.active()
    }
}

pub(super) fn time_left(state: &State, deadline: Instant) -> Check<()> {
    state.active()?;
    if (state.clock)() >= deadline {
        Err("transport_error")
    } else {
        Ok(())
    }
}

fn receive(
    state: &State,
    incoming: WireIncoming,
    deadline: Instant,
) -> (CapturedResponse, Check<Response>) {
    let limit = state
        .manifest
        .max_response_bytes
        .map_or(BODY_LIMIT, |n| n as usize)
        .min(BODY_LIMIT);
    let mut body = Vec::new();
    let read = incoming.body.take(limit as u64 + 1).read_to_end(&mut body);
    let oversized = body.len() > limit;
    let leak = state.scan.bytes(&body)
        || incoming.headers.iter().any(|(k, vs)| {
            state.scan.bytes(k.as_bytes()) || vs.iter().any(|v| state.scan.bytes(v))
        });
    let mut receipt = CapturedResponse {
        status: incoming.status,
        headers: vec![],
        body: vec![],
        complete: false,
    };
    if leak {
        return (receipt, Err("secret_leak"));
    }
    body.truncate(limit);
    receipt.headers = incoming.headers;
    receipt.body = body;
    receipt.complete = read.is_ok() && !oversized;
    let result = (|| {
        time_left(state, deadline)?;
        read.map_err(|_| "transport_error")?;
        if oversized {
            return Err("response_limit");
        }
        if !(200..600).contains(&receipt.status) {
            return Err("response_status");
        }
        if (300..400).contains(&receipt.status) {
            return Err("redirect_forbidden");
        }
        let headers = receipt
            .headers
            .iter()
            .map(|(k, vs)| {
                let values = vs
                    .iter()
                    .map(|v| String::from_utf8(v.clone()).map_err(|_| "response_headers"))
                    .collect::<Check<_>>()?;
                Ok((k.clone(), values))
            })
            .collect::<Check<_>>()?;
        Ok(Response {
            transport: "http".into(),
            status: receipt.status,
            headers: normalize(headers, false)?,
            body: receipt.body.clone(),
        })
    })();
    // Normalization can change header casing before the guest sees it.
    let refusal = if result.as_ref().is_ok_and(|r| r.leaks(&state.scan)) {
        Some("secret_leak")
    } else if !supported_response_codings(&receipt.headers) {
        // Opaque bytes cannot be screened for credentials, including in stored evidence.
        Some("response_encoding")
    } else {
        None
    };
    if let Some(code) = refusal {
        receipt.headers.clear();
        receipt.body.clear();
        receipt.complete = false;
        return (receipt, Err(code));
    }
    (
        receipt,
        result.and_then(|r| time_left(state, deadline).map(|()| r)),
    )
}

fn exchange(
    state: &State,
    requests: &mut usize,
    template: Template,
    deadline: Instant,
) -> Check<Response> {
    let t = &template.request;
    let transport = state.env.transport().ok_or("transport_unavailable")?;
    time_left(state, deadline)?;
    let opened = transport.open(t, deadline, &state.cancel);
    time_left(state, deadline)?;
    let connection = opened.map_err(|e| {
        if e.is::<AddressForbidden>() {
            "address_forbidden"
        } else {
            "transport_connect"
        }
    })?;
    let wire = template.expand(&state.secrets)?;
    time_left(state, deadline)?;
    let number = *requests + 1;
    let dispatch = state.env.authorize_dispatch(number, t);
    if let Dispatch::Denied(code) = dispatch {
        state.active()?;
        return Err(code);
    }
    *requests = number;
    let sent = match dispatch {
        Dispatch::Granted => time_left(state, deadline).and_then(|()| {
            connection
                .send_wire(t, &wire, deadline, &state.cancel)
                .map_err(|e| {
                    if state.cancel.cancelled() {
                        "cancelled"
                    } else if e.is::<MissingResponse>() {
                        "transport_response"
                    } else {
                        "transport_error"
                    }
                })
        }),
        Dispatch::Unconfirmed => {
            drop(connection);
            Err("dispatch_unconfirmed")
        }
        Dispatch::Denied(_) => unreachable!(),
    };
    drop(wire);
    let (captured, result) = match sent {
        Ok(incoming) => {
            let (c, r) = receive(state, incoming, deadline);
            (Some(c), r)
        }
        Err(code) => (None, Err(code)),
    };
    let code = result.as_ref().err().copied().unwrap_or("");
    let record = state.env.record_attempt(number, t, captured.as_ref(), code);
    if code != "secret_leak" {
        record.map_err(|_| "host_service")?;
        if result.is_err() {
            state.active()?;
        }
    }
    result
}

impl Host {
    pub fn execute_v4(
        &self,
        loaded: &Loaded,
        input: Input,
        env: Arc<dyn Environment>,
        cancel: Cancellation,
    ) -> Execution {
        self.run_operation(
            loaded,
            input,
            State::new(loaded, env, cancel, &[]),
            loaded.class(),
        )
    }
    pub(super) fn run_operation(
        &self,
        loaded: &Loaded,
        mut input: Input,
        mut state: State,
        class: super::step::Class,
    ) -> Execution {
        let cap = (state.clock)() + super::Limits::OPERATION_TIMEOUT;
        state.cancel.deadline = Some(state.cancel.deadline.map_or(cap, |d| d.min(cap)));
        let mut requests = 0;
        let mut steps = 0;
        let mut responses = vec![];
        let prepared = if wasmtime::Engine::same(&self.engine, &loaded.engine) {
            input.prepare(&mut state)
        } else {
            Err("host_service")
        };
        let mut privacy = super::OrderStateScan::default();
        // Without a terminal step, a stateful guest may have logged a prospective value.
        let mut logs_reviewed = state.manifest.state.is_none();
        if prepared.is_ok() {
            privacy.include(input.order_mut().and_then(|o| o.state.as_deref()));
        }
        let result = match prepared {
            Err(code) => Err(code),
            Ok(()) => loop {
                let (next, result, metric) =
                    self.step_with_class(loaded, state, &input, &responses, class);
                if let Some(recorder) = &next.replay {
                    recorder.observe_metric(&metric);
                }
                state = next;
                if metric.fuel != 0 {
                    steps += 1;
                }
                let step = match result {
                    Ok(s) => s,
                    Err(e) => break Err(e),
                };
                if let Some(recorder) = &state.replay {
                    recorder.observe_create_result(&step);
                }
                if step.leaks(&state.scan) {
                    break Err("secret_leak");
                }
                let active = state.active();
                let request = match step {
                    Step::CreatePayment(create_payment::Step::Request(r))
                    | Step::QueryPayment(query_payment::Step::Request(r))
                    | Step::ClosePayment(close_payment::Step::Request(r))
                    | Step::CreateRefund(create_refund::Step::Request(r))
                    | Step::QueryRefund(query_refund::Step::Request(r)) => r,
                    other => {
                        let public_fields = screen_terminal(&other, &mut privacy);
                        logs_reviewed = public_fields != Err("output_structure");
                        if let Err(e) = active {
                            break Err(e);
                        }
                        break terminal(
                            other,
                            &input,
                            &state,
                            &self.options,
                            requests > 0,
                            &responses,
                        )
                        .and_then(|out| {
                            public_fields?;
                            if let Outcome::Completed(Completed::Verify { ack, .. }) = &out
                                && (ack.body.leaks(privacy.echo_scanner())
                                    || ack.content_type.leaks(privacy.echo_scanner()))
                            {
                                return Err("secret_leak");
                            }
                            Ok(out)
                        });
                    }
                };
                if let Err(e) = active {
                    break Err(e);
                }
                if requests == super::Limits::REQUESTS {
                    break Err("step_limit");
                }
                let deadline = ((state.clock)()
                    + self
                        .options
                        .request_timeout
                        .min(super::Limits::REQUEST_TIMEOUT))
                .min(state.cancel.deadline.unwrap());
                match Template::validate(
                    &state.manifest,
                    request,
                    state.config_values(),
                    &self.options,
                )
                .and_then(|t| exchange(&state, &mut requests, t, deadline))
                {
                    Ok(r) => {
                        // Error pages and headers tend to echo the request.
                        if (200..300).contains(&r.status) {
                            state.observe(&r.body);
                        }
                        // The receipt has committed. Count it even if its journal write
                        // crossed the cancellation boundary, then stop before another step.
                        responses.push(r);
                        if let Err(code) = state.active() {
                            break Err(code);
                        }
                    }
                    Err(e) => break Err(e),
                }
            },
        };
        if matches!(result, Err("secret_leak")) {
            state.env.alert("secret_leak");
        } else if logs_reviewed && !state.logs_match(privacy.any_length_scanner()) {
            state.finish();
        }
        Execution {
            result: result.unwrap_or_else(|code| Outcome::failure(requests > 0, code, None)),
            requests,
            responses: responses.len(),
            steps,
        }
    }
}

// State may be used in an upstream request. Only its public projections and logs are screened.
fn screen_terminal(step: &Step, privacy: &mut super::OrderStateScan) -> Check<()> {
    fn done<T: Measure>(
        value: &T,
        extra: &super::Extra,
        privacy: &mut super::OrderStateScan,
    ) -> Check<bool> {
        if extra
            .state
            .as_ref()
            .is_some_and(|s| s.len() > super::Limits::ORDER_STATE_BYTES)
        {
            return Err("output_structure");
        }
        privacy.include(extra.state.as_deref());
        Ok(value.leaks(privacy.echo_scanner()) || extra.code.leaks(privacy.echo_scanner()))
    }
    let leak = match step {
        Step::CreatePayment(create_payment::Step::Done((p, e)))
        | Step::QueryPayment(query_payment::Step::Done((p, e)))
        | Step::ClosePayment(close_payment::Step::Done((p, e))) => done(p, e, privacy)?,
        Step::CreateRefund(create_refund::Step::Done((r, e)))
        | Step::QueryRefund(query_refund::Step::Done((r, e))) => done(r, e, privacy)?,
        other => other.leaks(privacy.echo_scanner()),
    };
    if leak { Err("secret_leak") } else { Ok(()) }
}

fn terminal(
    step: Step,
    input: &Input,
    state: &State,
    options: &Options,
    dispatched: bool,
    responses: &[Response],
) -> Check<Outcome> {
    let has_response = !responses.is_empty();
    // Behind a timeout or a gateway error the upstream may still act.
    let answered = |r: &Response| r.status != 408 && r.status <= 500;
    let requires = |capability| results::listed(&state.manifest.requires, capability);
    let refused = |r: &Response| {
        answered(r)
            && match r.status {
                // What was accepted may still be done.
                202 => false,
                // The conflict may be with the same request, done before.
                409 => requires("http.conflict-refusal@1"),
                // A server error may follow work already done. SOAP reports every fault with one.
                500 => requires("http.fault-500@1"),
                _ => true,
            }
    };
    let failure = match &step {
        Step::CreatePayment(create_payment::Step::Fail(f))
        | Step::QueryPayment(query_payment::Step::Fail(f))
        | Step::ClosePayment(close_payment::Step::Fail(f))
        | Step::CreateRefund(create_refund::Step::Fail(f))
        | Step::QueryRefund(query_refund::Step::Fail(f)) => Some(f),
        _ => None,
    };
    let diagnostic = |s: &String| {
        ((1..=64).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            && !input.names_buyer(state, s))
        .then(|| s.clone())
    };
    if let Some(failure) = failure {
        let outcome = match failure {
            Failure::Rejected(code) => {
                if !has_response || !responses.iter().all(refused) {
                    return Err("unsubstantiated_rejection");
                }
                // A lazily created order may be absent upstream and still be payable.
                let standard = (matches!(input, Input::QueryPayment(_))
                    && state.manifest.lazy_create != Some(true))
                .then_some("not_found");
                input.check_code(state, code, standard)?;
                Outcome::Rejected {
                    code: code.clone(),
                    diagnostic: None,
                }
            }
            Failure::Unknown(s) => Outcome::failure(dispatched, "upstream_unknown", diagnostic(s)),
            Failure::Failed(s) => Outcome::failure(dispatched, "plugin_error", diagnostic(s)),
        };
        return Ok(outcome);
    }
    // Claiming that nothing was or will be moved takes what a rejection takes.
    let denies = match &step {
        Step::CreatePayment(create_payment::Step::Done((p, _)))
        | Step::QueryPayment(query_payment::Step::Done((p, _)))
        | Step::ClosePayment(close_payment::Step::Done((p, _))) => {
            matches!(p.status.as_str(), "closed" | "failed")
        }
        Step::CreateRefund(create_refund::Step::Done((r, _)))
        | Step::QueryRefund(query_refund::Step::Done((r, _))) => r.status == "failed",
        _ => false,
    };
    if has_response
        && !if denies {
            responses.iter().all(refused)
        } else {
            responses.iter().any(answered)
        }
    {
        return Err("unsubstantiated_result");
    }
    let outcome = match step {
        Step::CreatePayment(create_payment::Step::Done((p, extra)))
        | Step::QueryPayment(query_payment::Step::Done((p, extra)))
        | Step::ClosePayment(close_payment::Step::Done((p, extra))) => {
            Outcome::Completed(Completed::Payment(results::payment(
                input,
                state,
                options,
                has_response,
                p,
                extra,
            )?))
        }
        Step::CreateRefund(create_refund::Step::Done((r, extra)))
        | Step::QueryRefund(query_refund::Step::Done((r, extra)))
            if has_response =>
        {
            Outcome::Completed(results::refund(input, state, r, extra)?)
        }
        Step::Route(Err(s)) => Outcome::NotSent {
            code: "plugin_error",
            diagnostic: diagnostic(&s),
        },
        Step::Verify(Err(s)) => Outcome::Rejected {
            code: "callback_invalid".into(),
            diagnostic: diagnostic(&s),
        },
        Step::Route(Ok(r)) => callbacks::route(state, r)?,
        Step::Verify(Ok(v)) => Outcome::Completed(callbacks::verify(input, state, options, v)?),
        _ => return Err("unsubstantiated_result"),
    };
    state.active()?;
    Ok(outcome)
}
