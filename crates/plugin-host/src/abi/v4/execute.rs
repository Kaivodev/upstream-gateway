use super::{
    Check, Loaded, attributes,
    http::{BODY_LIMIT, Template, normalize},
    identifiers,
    measure::{Measure, STEP_BYTES},
    ops::*,
    state::State,
    step::{Input, Step},
    types::{Failure, Response},
};
use crate::{
    engine::Host,
    environment::{
        AddressForbidden, Cancellation, CapturedResponse, Dispatch, Environment, MissingResponse,
        WireIncoming,
    },
};
use std::{
    io::Read,
    sync::Arc,
    time::{Duration, Instant},
};

/// Only result validation (S3e) may interpret this guest value.
pub(crate) struct Unvalidated {
    #[allow(dead_code)]
    step: Step,
}
#[allow(dead_code)] // Consumed by the v4 dispatcher in S3e.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error {
    NotSent(&'static str),
    Unknown(&'static str),
}
#[allow(dead_code)]
pub(crate) struct Execution {
    pub result: Result<Unvalidated, Error>,
    pub requests: usize,
    pub responses: usize,
    pub steps: usize,
}

impl Input {
    fn prepare(&mut self, state: &mut State) -> Check<()> {
        let route = matches!(self, Input::Route(_));
        state.prepare(route)?;
        if self.measure() > STEP_BYTES {
            return Err("input_limit");
        }
        if self.leaks(&state.scan) {
            return Err("secret_leak");
        }
        let default = identifiers::identity();
        let ids = state.manifest.identifiers.as_ref();
        let refund_rule = ids.and_then(|i| i.refund.as_ref()).unwrap_or(&default);
        let order_rule = ids.and_then(|i| i.order.as_ref()).unwrap_or(&default);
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
        state.active()
    }
}

fn time_left(state: &State, deadline: Instant) -> Check<()> {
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
        if !(100..600).contains(&receipt.status) {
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
    if result.as_ref().is_ok_and(|r| r.leaks(&state.scan)) {
        receipt.headers.clear();
        receipt.body.clear();
        receipt.complete = false;
        return (receipt, Err("secret_leak"));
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
        state.active()?;
    }
    result
}

impl Host {
    // V4 admission and result validation are still outside the production dispatcher.
    #[allow(dead_code)]
    pub(crate) fn execute_v4(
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
        let cap = (state.clock)() + Duration::from_secs(30);
        state.cancel.deadline = Some(state.cancel.deadline.map_or(cap, |d| d.min(cap)));
        let mut requests = 0;
        let mut steps = 0;
        let mut responses = vec![];
        let prepared = if wasmtime::Engine::same(&self.engine, &loaded.engine) {
            input.prepare(&mut state)
        } else {
            Err("host_service")
        };
        let result = match prepared {
            Err(code) => Err(code),
            Ok(()) => loop {
                let (next, result, metric) =
                    self.step_with_class(loaded, state, &input, &responses, class);
                state = next;
                if metric.memory != 0 || metric.fuel != 0 || result.is_ok() {
                    steps += 1;
                }
                let step = match result {
                    Ok(s) => s,
                    Err(e) => break Err(e),
                };
                if step.leaks(&state.scan) {
                    break Err("secret_leak");
                }
                if let Err(e) = state.active() {
                    break Err(e);
                }
                let request = match step {
                    Step::CreatePayment(create_payment::Step::Request(r))
                    | Step::QueryPayment(query_payment::Step::Request(r))
                    | Step::ClosePayment(close_payment::Step::Request(r))
                    | Step::CreateRefund(create_refund::Step::Request(r))
                    | Step::QueryRefund(query_refund::Step::Request(r)) => r,
                    other => break terminal(other, &responses),
                };
                if requests == 4 {
                    break Err("step_limit");
                }
                let deadline = ((state.clock)()
                    + self.options.request_timeout.min(Duration::from_secs(10)))
                .min(state.cancel.deadline.unwrap());
                match Template::validate(
                    &state.manifest,
                    request,
                    state.config_values(),
                    &self.options,
                )
                .and_then(|t| exchange(&state, &mut requests, t, deadline))
                {
                    Ok(r) => responses.push(r),
                    Err(e) => break Err(e),
                }
            },
        };
        if matches!(result, Err("secret_leak")) {
            state.env.alert("secret_leak");
        } else {
            state.finish();
        }
        Execution {
            result: result.map_err(|code| {
                if requests == 0 {
                    Error::NotSent(code)
                } else {
                    Error::Unknown(code)
                }
            }),
            requests,
            responses: responses.len(),
            steps,
        }
    }
}

fn terminal(step: Step, responses: &[Response]) -> Check<Unvalidated> {
    if responses.is_empty() && !matches!(step, Step::Route(_) | Step::Verify(_)) {
        return Err("unsubstantiated_result");
    }
    let failure = match &step {
        Step::CreatePayment(create_payment::Step::Fail(f))
        | Step::QueryPayment(query_payment::Step::Fail(f))
        | Step::ClosePayment(close_payment::Step::Fail(f))
        | Step::CreateRefund(create_refund::Step::Fail(f))
        | Step::QueryRefund(query_refund::Step::Fail(f)) => Some(f),
        _ => None,
    };
    match failure {
        Some(Failure::Unknown(_)) => return Err("upstream_unknown"),
        Some(Failure::Failed(_)) => return Err("plugin_error"),
        _ => (),
    }
    Ok(Unvalidated { step })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_http_operations_require_a_response() {
        let failed = || Failure::Rejected("declined".into());
        for step in [
            Step::CreatePayment(create_payment::Step::Fail(failed())),
            Step::QueryPayment(query_payment::Step::Fail(failed())),
            Step::ClosePayment(close_payment::Step::Fail(failed())),
            Step::CreateRefund(create_refund::Step::Fail(failed())),
            Step::QueryRefund(query_refund::Step::Fail(failed())),
        ] {
            assert_eq!(terminal(step, &[]).err(), Some("unsubstantiated_result"));
        }
    }
}
