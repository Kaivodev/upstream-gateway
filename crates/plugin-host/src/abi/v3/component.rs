//! Component admission and calls for ABI v3.
use super::{
    package::{Manifest, Package},
    state::State,
    trade::{TradePlugin, TradePluginPre},
    types::*,
    verification::VerificationPluginPre,
};
use crate::engine::Host;
use anyhow::{Result, ensure};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use wasmtime::{
    Engine, Store, Trap, UpdateDeadline,
    component::{
        Component, HasSelf, Linker,
        types::{ComponentExtern, ComponentItem},
    },
};
pub(crate) enum Pre {
    Trade(TradePluginPre<State>),
    Verify(VerificationPluginPre<State>),
}
pub struct Loaded {
    pub(crate) manifest: Arc<Manifest>,
    pub digest: String,
    pub(crate) pre: Pre,
}
impl Loaded {
    pub(crate) fn belongs_to(&self, h: &Host) -> bool {
        Engine::same(
            &h.engine,
            match &self.pre {
                Pre::Trade(p) => p.engine(),
                Pre::Verify(p) => p.engine(),
            },
        )
    }
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
}
fn same_interface(engine: &Engine, a: ComponentExtern, b: ComponentExtern) -> bool {
    if a.implements != b.implements || a.external_id != b.external_id {
        return false;
    }
    match (a.ty, b.ty) {
        (ComponentItem::ComponentInstance(a), ComponentItem::ComponentInstance(b)) => {
            a.exports(engine).len() == b.exports(engine).len()
                && a.exports(engine).all(|(n, t)| {
                    b.get_export(engine, n)
                        .is_some_and(|u| same_interface(engine, t, u))
                })
        }
        (ComponentItem::ComponentFunc(a), ComponentItem::ComponentFunc(b)) => {
            a.async_() == b.async_() && a.params().eq(b.params()) && a.results().eq(b.results())
        }
        (ComponentItem::Type(a), ComponentItem::Type(b)) => a == b,
        _ => false,
    }
}
impl Host {
    pub fn load(&self, p: &Package) -> Result<Arc<Loaded>> {
        let m = &p.manifest;
        m.validate()?;
        ensure!(
            crate::abi::v3::json::canonical(&serde_json::to_value(m)?).len() <= 65536,
            "canonical manifest size limit"
        );
        ensure!(
            m.r#type == self.options.plugin_type
                && (self.options.test_only_allow_uncommitted
                    || m.build.source_commit != "uncommitted"),
            "plugin role/provenance denied"
        );
        ensure!(
            !p.wasm.is_empty() && p.wasm.len() <= 4 << 20,
            "component size limit"
        );
        let digest = p.hash();
        // A compiler panic leaves the previously loaded components intact.
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(v) = cache.get(&digest) {
            return Ok(v.clone());
        }
        let c = Component::new(&self.engine, &p.wasm)?;
        let a = self.reference.component_type();
        let b = c.component_type();
        let e = &self.engine;
        ensure!(
            a.imports(e).len() == b.imports(e).len()
                && a.exports(e).len() == b.exports(e).len()
                && a.imports(e)
                    .all(|(n, t)| b.get_import(e, n).is_some_and(|u| same_interface(e, t, u)))
                && a.exports(e)
                    .all(|(n, t)| b.get_export(e, n).is_some_and(|u| same_interface(e, t, u))),
            "component does not match declared WIT world"
        );
        let mut linker = Linker::new(e);
        TradePlugin::add_to_linker::<_, HasSelf<_>>(&mut linker, |s| s)?;
        let pre = linker.instantiate_pre(&c)?;
        let pre = if m.r#type == "payment" {
            Pre::Trade(TradePluginPre::new(pre)?)
        } else {
            Pre::Verify(VerificationPluginPre::new(pre)?)
        };
        let v = Arc::new(Loaded {
            manifest: Arc::new(m.clone()),
            digest: digest.clone(),
            pre,
        });
        cache.insert(digest, v.clone());
        Ok(v)
    }
    pub(crate) fn call(
        &self,
        l: &Loaded,
        state: State,
        start: Instant,
        input: &Input,
        r: &[HttpResponse],
    ) -> (State, Result<Step, &'static str>, Metric) {
        let mut store = Store::new(&self.engine, state);
        store.data_mut().deadline = start + self.options.step_wall_clock;
        store.data_mut().memory = 0;
        store.limiter(|s| s);
        store.set_hostcall_fuel(4 << 20);
        store.set_max_component_handles(128);
        store.set_epoch_deadline(1);
        store.epoch_deadline_callback(|mut ctx| {
            ctx.data_mut().checked()?;
            Ok(UpdateDeadline::Continue(1))
        });
        let result = (|| -> wasmtime::Result<Step> {
            store.set_fuel(self.options.fuel_per_step)?;
            store.data_mut().checked()?;
            let op = store.data().op.clone();
            macro_rules! call {
                ($guest:expr,$method:ident,$call:ident,$i:expr) => {
                    $guest.$method(
                        &mut store,
                        &$call {
                            input: $i.clone(),
                            responses: r.to_vec(),
                        },
                    )
                };
            }
            match &l.pre {
                Pre::Trade(pre) => {
                    let inst = pre.instantiate(&mut store)?;
                    let g = inst.kaivo_upstream_trade();
                    match input {
                        Input::Create(i) => call!(g, call_create_payment, CreateCall, i),
                        Input::Payment(i) if op == "close_payment" => {
                            call!(g, call_close_payment, PaymentCall, i)
                        }
                        Input::Payment(i) => call!(g, call_query_payment, PaymentCall, i),
                        Input::Refund(i) if op == "refund" => call!(g, call_refund, RefundCall, i),
                        Input::Refund(i) => call!(g, call_query_refund, RefundCall, i),
                        Input::Route(i) => call!(g, call_route_callback, RouteCall, i),
                        Input::Callback(i) => call!(g, call_verify_callback, CallbackCall, i),
                    }
                }
                Pre::Verify(pre) => {
                    let inst = pre.instantiate(&mut store)?;
                    let g = inst.kaivo_upstream_verification();
                    match input {
                        Input::Payment(i) => call!(g, call_query_payment, PaymentCall, i),
                        Input::Refund(i) => call!(g, call_query_refund, RefundCall, i),
                        _ => store.data_mut().fail("unsupported_operation"),
                    }
                }
            }
        })();
        let result = result
            .map_err(|e| {
                store
                    .data()
                    .fault
                    .unwrap_or_else(|| match e.downcast_ref::<Trap>() {
                        Some(Trap::OutOfFuel) => "fuel_exhausted",
                        Some(Trap::MemoryOutOfBounds) => "invalid_memory",
                        _ if e.is::<wasmtime::PoolConcurrencyLimitError>()
                            || e.is::<wasmtime::OutOfMemory>()
                            || e.is::<std::io::Error>() =>
                        {
                            "host_service"
                        }
                        _ => {
                            let diagnostic = e.root_cause().to_string();
                            if diagnostic.contains("pointer")
                                && (diagnostic.contains("bounds") || diagnostic.contains("aligned"))
                            {
                                "invalid_memory"
                            } else if diagnostic.contains("fuel allocated for hostcalls") {
                                "host_io_limit"
                            } else {
                                "sandbox_trap"
                            }
                        }
                    })
            })
            .and_then(|s| {
                store.data().check()?;
                Ok(s)
            });
        let metric = Metric {
            fuel: self.options.fuel_per_step - store.get_fuel().unwrap_or(0),
            memory: store.data().memory,
            elapsed: Duration::ZERO,
        };
        (store.into_data(), result, metric)
    }
}
pub(crate) enum Input {
    Create(CreatePaymentInput),
    Payment(PaymentInput),
    Refund(RefundInput),
    Route(RouteCallbackInput),
    Callback(CallbackInput),
}
#[derive(Default, Clone, Debug)]
pub struct Metric {
    pub fuel: u64,
    pub memory: usize,
    pub elapsed: Duration,
}
