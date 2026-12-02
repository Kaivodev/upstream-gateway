use super::{
    Loaded,
    measure::{Measure, STEP_BYTES},
    ops::*,
    state::State,
    types::{Order, Response},
};
use crate::{
    engine::{Admission, Host, StepPermit},
    environment::Cancellation,
};
use std::{
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};
use wasmtime::{Engine, Store, Trap, UpdateDeadline};

/// Fuel bounds guest execution. The wall clock also covers trusted host calls.
#[derive(Clone, Copy)]
pub(super) struct Class {
    pub fuel: u64,
    pub wall_clock: Duration,
    pub(super) large_slot: bool,
}
pub(super) const STANDARD: Class = Class {
    fuel: 50_000_000,
    wall_clock: Duration::from_secs(1),
    large_slot: false,
};
pub(super) const LARGE: Class = Class {
    fuel: 250_000_000,
    wall_clock: Duration::from_secs(5),
    large_slot: true,
};

#[derive(Debug)]
pub enum Input {
    CreatePayment(create_payment::Input),
    QueryPayment(Order),
    ClosePayment(Order),
    CreateRefund(create_refund::Input),
    QueryRefund(query_refund::Input),
    Route(callback::Inbound),
    Verify(callback::Input),
}
impl Input {
    pub fn order_mut(&mut self) -> Option<&mut Order> {
        match self {
            Self::CreatePayment(i) => Some(&mut i.order),
            Self::ClosePayment(o) | Self::QueryPayment(o) => Some(o),
            Self::CreateRefund(i) => Some(&mut i.order),
            Self::QueryRefund(i) => Some(&mut i.order),
            Self::Verify(i) => i.order.as_mut(),
            Self::Route(_) => None,
        }
    }
}
#[derive(Debug)]
pub(crate) enum Step {
    CreatePayment(create_payment::Step),
    QueryPayment(query_payment::Step),
    ClosePayment(close_payment::Step),
    CreateRefund(create_refund::Step),
    QueryRefund(query_refund::Step),
    Route(Result<callback::Routing, String>),
    Verify(Result<callback::Verified, String>),
}

#[allow(dead_code)]
#[derive(Debug, Default)]
pub(crate) struct Metric {
    pub fuel: u64,
    pub memory: usize,
    pub elapsed: Duration,
}

impl Loaded {
    pub(super) fn class(&self) -> Class {
        if self.manifest.resource_class == "large" {
            LARGE
        } else {
            STANDARD
        }
    }
}

impl Host {
    #[cfg(test)]
    pub(crate) fn step_v4(
        &self,
        loaded: &Loaded,
        state: State,
        input: &Input,
        responses: &[Response],
    ) -> (State, Result<Step, &'static str>, Metric) {
        self.step_with_class(loaded, state, input, responses, loaded.class())
    }

    fn v4_permits<'a>(
        &'a self,
        class: Class,
        cancel: &Cancellation,
    ) -> Result<(StepPermit<'a>, Option<StepPermit<'a>>), &'static str> {
        if cancel.cancelled() {
            return Err("cancelled");
        }
        let acquire = |gate: &'a Admission| {
            gate.acquire(cancel).map_err(|_| {
                if cancel.flag.load(Ordering::Acquire) {
                    "cancelled"
                } else {
                    "host_busy"
                }
            })
        };
        let large = class
            .large_slot
            .then(|| acquire(&self.large_admission))
            .transpose()?;
        // Tuple fields drop in order: return the shared permit before the large slot.
        Ok((acquire(&self.admission)?, large))
    }

    pub(super) fn step_with_class(
        &self,
        loaded: &Loaded,
        mut state: State,
        input: &Input,
        responses: &[Response],
        class: Class,
    ) -> (State, Result<Step, &'static str>, Metric) {
        state.route = matches!(input, Input::Route(_));
        state.memory = 0;
        state.fault = None;
        let _permits = match self.v4_permits(class, &state.cancel) {
            Ok(permits) => permits,
            Err(code) => return (state, Err(code), Metric::default()),
        };
        if !Engine::same(&self.engine, &loaded.engine)
            || !Arc::ptr_eq(&loaded.manifest, &state.manifest)
        {
            return (state, Err("host_service"), Metric::default());
        }
        let start = Instant::now();
        let class_deadline = start + class.wall_clock;
        state.deadline = state
            .cancel
            .deadline
            .map_or(class_deadline, |op| op.min(class_deadline));
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| s);
        store.set_hostcall_fuel(4 << 20);
        store.set_max_component_handles(128);
        store.set_epoch_deadline(1);
        store.epoch_deadline_callback(|mut ctx| {
            ctx.data_mut().checked()?;
            Ok(UpdateDeadline::Continue(1))
        });
        let run = (|| {
            store.set_fuel(class.fuel)?;
            store.data_mut().checked()?;
            if input.measure().saturating_add(responses.measure()) > STEP_BYTES {
                return store.data_mut().fail("input_limit");
            }
            macro_rules! call {
                ($op:ident, $getter:ident, $method:ident, $($args:expr),+) => {{
                    let Some(pre) = &loaded.$op else {
                        return store.data_mut().fail("unsupported_operation");
                    };
                    pre.instantiate(&mut store)?.$getter().$method(&mut store, $($args),+)?
                }};
            }
            let output = match input {
                Input::CreatePayment(i) => Step::CreatePayment(call!(
                    create_payment,
                    kaivo_upstream_create_payment,
                    call_run,
                    i,
                    responses
                )),
                Input::QueryPayment(i) => Step::QueryPayment(call!(
                    query_payment,
                    kaivo_upstream_query_payment,
                    call_run,
                    i,
                    responses
                )),
                Input::ClosePayment(i) => Step::ClosePayment(call!(
                    close_payment,
                    kaivo_upstream_close_payment,
                    call_run,
                    i,
                    responses
                )),
                Input::CreateRefund(i) => Step::CreateRefund(call!(
                    create_refund,
                    kaivo_upstream_create_refund,
                    call_run,
                    i,
                    responses
                )),
                Input::QueryRefund(i) => Step::QueryRefund(call!(
                    query_refund,
                    kaivo_upstream_query_refund,
                    call_run,
                    i,
                    responses
                )),
                Input::Route(i) => {
                    Step::Route(call!(callback, kaivo_upstream_callback, call_route, i))
                }
                Input::Verify(i) => {
                    Step::Verify(call!(callback, kaivo_upstream_callback, call_verify, i))
                }
            };
            if output.measure() > STEP_BYTES {
                return store.data_mut().fail("output_limit");
            }
            store.data_mut().checked()?;
            Ok(output)
        })();
        let result = run.map_err(|error| store.data().fault.unwrap_or_else(|| trap_code(&error)));
        let metric = Metric {
            fuel: class.fuel - store.get_fuel().unwrap_or(0),
            memory: store.data().memory,
            elapsed: start.elapsed(),
        };
        (store.into_data(), result, metric)
    }
}

fn trap_code(error: &wasmtime::Error) -> &'static str {
    match error.downcast_ref::<Trap>() {
        Some(Trap::OutOfFuel) => "fuel_exhausted",
        Some(Trap::MemoryOutOfBounds) => "invalid_memory",
        _ if error.is::<wasmtime::PoolConcurrencyLimitError>()
            || error.is::<wasmtime::OutOfMemory>()
            || error.is::<std::io::Error>() =>
        {
            "host_service"
        }
        _ => {
            let cause = error.root_cause().to_string();
            if cause.contains("pointer") && (cause.contains("bounds") || cause.contains("aligned"))
            {
                "invalid_memory"
            } else if cause.contains("fuel allocated for hostcalls") {
                "host_io_limit"
            } else {
                "sandbox_trap"
            }
        }
    }
}
