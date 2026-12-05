use crate::{abi::v3::state::MEMORY, environment::Cancellation};
use anyhow::{Result, ensure};
use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Condvar, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};
use wasmtime::{
    Config, Engine, PoolingAllocationConfig, Strategy, WasmFeatures as F, component::Component,
};

pub use crate::abi::v3::component::Loaded;
pub(crate) use crate::abi::v3::component::{Input, Metric};

// UG-3 four-package calibration, including the pre-dispatch create boundary.
const MEASURED_MAX_STEP_FUEL: u64 = 24_154_643;
const FUEL_SAFETY_FACTOR: u64 = 2;
const FUEL_ROUNDING: u64 = 10_000_000;
const DEFAULT_FUEL: u64 =
    (MEASURED_MAX_STEP_FUEL * FUEL_SAFETY_FACTOR).div_ceil(FUEL_ROUNDING) * FUEL_ROUNDING;

#[derive(Clone)]
pub struct Options {
    pub plugin_type: String,
    pub development_hosts: BTreeSet<String>,
    pub test_only_allow_http: bool,
    /// Allow HTTP field substitution in offline replay or on a development loopback transport.
    pub test_only_allow_http_secret_fields: bool,
    pub test_only_allow_uncommitted: bool,
    /// Provisional two-package budget. Recalibrate with all four packages before freezing.
    pub fuel_per_step: u64,
    pub pool_slots: u32,
    pub max_concurrent_steps: usize,
    pub step_wall_clock: Duration,
    pub request_timeout: Duration,
}
impl Options {
    pub fn production(role: &str) -> Self {
        Self {
            plugin_type: role.into(),
            development_hosts: BTreeSet::new(),
            test_only_allow_http: false,
            test_only_allow_http_secret_fields: false,
            test_only_allow_uncommitted: false,
            fuel_per_step: DEFAULT_FUEL,
            pool_slots: 32,
            max_concurrent_steps: thread::available_parallelism()
                .map_or(1, usize::from)
                .min(32),
            step_wall_clock: Duration::from_millis(200),
            request_timeout: Duration::from_secs(10),
        }
    }
    pub fn replay(role: &str) -> Self {
        Self {
            step_wall_clock: Duration::from_secs(5),
            test_only_allow_http: true,
            test_only_allow_http_secret_fields: true,
            test_only_allow_uncommitted: true,
            ..Self::production(role)
        }
    }
}
/// One permit covers instantiation, execution and validation. HTTP never holds one.
pub(crate) struct Admission {
    free: Mutex<usize>,
    ready: Condvar,
    #[cfg(test)]
    next_wait: Mutex<Option<mpsc::Sender<()>>>,
}
impl Admission {
    fn new(limit: usize) -> Self {
        Self {
            free: Mutex::new(limit),
            ready: Condvar::new(),
            #[cfg(test)]
            next_wait: Mutex::default(),
        }
    }
    /// Let a test synchronize with a contended acquisition on this gate.
    #[cfg(test)]
    pub(crate) fn notify_on_wait(&self) -> mpsc::Receiver<()> {
        let (tx, rx) = mpsc::channel();
        assert!(self.next_wait.lock().unwrap().replace(tx).is_none());
        rx
    }
    pub(crate) fn acquire(&self, cancel: &Cancellation) -> Result<StepPermit<'_>, &'static str> {
        let mut free = self.free.lock().unwrap();
        loop {
            if cancel.cancelled() {
                return Err("cancelled");
            }
            if *free > 0 {
                *free -= 1;
                return Ok(StepPermit(self));
            }
            #[cfg(test)]
            if let Some(tx) = self.next_wait.lock().unwrap().take() {
                let _ = tx.send(());
            }
            // A cancellation flag can be shared across hosts. Wake periodically to
            // observe it, or sooner when a permit or the caller's deadline arrives.
            let poll = Duration::from_millis(5);
            let wait = cancel.deadline.map_or(poll, |d| {
                d.saturating_duration_since(Instant::now()).min(poll)
            });
            (free, _) = self.ready.wait_timeout(free, wait).unwrap();
        }
    }
}
pub(crate) struct StepPermit<'a>(&'a Admission);
impl Drop for StepPermit<'_> {
    fn drop(&mut self) {
        *self.0.free.lock().unwrap() += 1;
        self.0.ready.notify_one()
    }
}
pub struct Host {
    pub(crate) options: Options,
    pub(crate) engine: Engine,
    pub(crate) admission: Admission,
    pub(crate) large_admission: Admission,
    pub(crate) reference: Component,
    pub(crate) cache: Mutex<HashMap<String, Arc<Loaded>>>,
    pub(crate) v4: Mutex<Option<crate::abi::v4::Runtime>>,
    _ticker: mpsc::Sender<()>,
}
impl Host {
    pub fn new(mut options: Options) -> Result<Self> {
        ensure!(
            matches!(options.plugin_type.as_str(), "payment" | "verification")
                && (1..=1024).contains(&options.pool_slots)
                && options.max_concurrent_steps > 0
                && !options.step_wall_clock.is_zero()
                && Instant::now()
                    .checked_add(options.step_wall_clock)
                    .is_some()
                && options.request_timeout <= Duration::from_secs(30),
            "invalid host options"
        );
        if options.request_timeout.is_zero() {
            options.request_timeout = Duration::from_secs(10)
        }
        let n = options.pool_slots;
        options.max_concurrent_steps = options.max_concurrent_steps.min(n as usize);
        let concurrent = options.max_concurrent_steps as u32;
        let mut pool = PoolingAllocationConfig::default();
        pool.total_component_instances(n)
            .total_core_instances(concurrent * 16)
            .total_memories(concurrent * 8)
            .total_tables(concurrent * 8)
            .max_core_instances_per_component(16)
            .max_memories_per_component(8)
            .max_tables_per_component(8)
            .max_memory_size(MEMORY)
            .table_elements(8192);
        // Whitelist bare Rust core features and synchronous components. Reserve 32 MiB
        // of virtual address space per memory slot plus a guard page. Actual memory
        // across all core instances in a step is separately capped by State.
        let mut cfg = Config::new();
        let allowed = (F::WASM2 - F::SIMD - F::GC_TYPES)
            | F::COMPONENT_MODEL
            | F::BULK_MEMORY_OPT
            | F::CALL_INDIRECT_OVERLONG;
        cfg.wasm_features(F::all() - allowed, false)
            .wasm_features(allowed, true)
            .strategy(Strategy::Cranelift)
            .consume_fuel(true)
            .epoch_interruption(true)
            .cranelift_nan_canonicalization(true)
            .memory_reservation(MEMORY as u64)
            .memory_guard_size(65536)
            .allocation_strategy(pool);
        let engine = Engine::new(&cfg)?;
        let reference = Component::new(
            &engine,
            if options.plugin_type == "payment" {
                &include_bytes!(concat!(env!("OUT_DIR"), "/trade-plugin.wasm"))[..]
            } else {
                &include_bytes!(concat!(env!("OUT_DIR"), "/verification-plugin.wasm"))[..]
            },
        )?;
        let (tx, rx) = mpsc::channel();
        let ticker = engine.clone();
        thread::Builder::new()
            .name("upstream-epoch".into())
            .spawn(move || {
                while let Err(mpsc::RecvTimeoutError::Timeout) =
                    rx.recv_timeout(Duration::from_millis(5))
                {
                    ticker.increment_epoch()
                }
            })?;
        Ok(Self {
            admission: Admission::new(options.max_concurrent_steps),
            large_admission: Admission::new((options.max_concurrent_steps / 2).max(1)),
            options,
            v4: Mutex::default(),
            engine,
            reference,
            cache: Mutex::default(),
            _ticker: tx,
        })
    }
}
#[cfg(test)]
mod admission_tests {
    use super::*;
    use crate::abi::v3::{component::Pre, package::Manifest, state::State};
    use wasmtime::Store;
    #[test]
    fn queued_wait_observes_cancellation_and_deadlines() {
        let gate = Admission::new(1);
        let held = gate.acquire(&Cancellation::default()).unwrap();
        let cancel = Cancellation::default();
        thread::scope(|scope| {
            let (tx, rx) = mpsc::channel();
            let gate = &gate;
            let shared = &cancel;
            let waiter = scope.spawn(move || {
                tx.send(()).unwrap();
                gate.acquire(shared).err()
            });
            rx.recv().unwrap();
            cancel.cancel();
            assert_eq!(waiter.join().unwrap(), Some("cancelled"));
        });
        let deadline = Cancellation {
            deadline: Some(Instant::now() + Duration::from_millis(10)),
            ..Default::default()
        };
        assert_eq!(gate.acquire(&deadline).err(), Some("cancelled"));
        drop(held);
        assert!(gate.acquire(&Cancellation::default()).is_ok());
    }
    #[test]
    fn allocator_exhaustion_is_a_host_failure() {
        use crate::{abi::v3::package::Package, environment::SystemEnvironment};
        let mut options = Options::replay("payment");
        options.pool_slots = 1;
        let host = Host::new(options).unwrap();
        let mut manifest: Manifest =
            serde_json::from_value(crate::abi::v3::tests::manifest()).unwrap();
        manifest.config.clear();
        manifest.secrets.clear();
        let package = Package {
            manifest,
            wasm: include_bytes!(concat!(env!("OUT_DIR"), "/trade-plugin.wasm")).to_vec(),
            fixtures: Default::default(),
        };
        let loaded = host.load(&package).unwrap();
        // Occupy the allocator directly to exercise the fallback behind admission.
        let env = Arc::new(SystemEnvironment);
        let state = State::new(
            loaded.manifest.clone(),
            env.clone(),
            Default::default(),
            "query_payment",
        );
        let mut store = Store::new(&host.engine, state);
        store.set_fuel(DEFAULT_FUEL).unwrap();
        store.set_epoch_deadline(1000);
        let Pre::Trade(pre) = &loaded.pre else {
            unreachable!()
        };
        let _occupied = pre.instantiate(&mut store).unwrap();
        let result = host.execute(
            &loaded,
            "query_payment",
            br#"{"order_id":"probe","money":{"amount":"1","currency":"CNY"}}"#,
            env,
            Default::default(),
        );
        assert_eq!(result.error_code.as_deref(), Some("host_service"));
        assert_eq!(result.category, "not_sent");
    }
    /// RUSTSEC-2026-0638: with fuel on, Cranelift must not hoist guarded loop-invariant work
    /// out of the branch whose fuel accounts for it. Under wasmtime 48.0.10 a 64-step chain ran
    /// 1.4-2.3 s and a 256-step chain about 7.6 s on the standard 50 M fuel; fixed versions
    /// exhaust it in milliseconds. Fuel must run out before the strictest production wall
    /// clock: fuel, not the clock, bounds CPU per step (standard 4.10). Under 48.0.10 only the
    /// wall clock stopped such a step.
    #[test]
    fn guarded_loop_invariant_work_is_metered_by_fuel() {
        let mut options = Options::replay("payment");
        options.pool_slots = 1;
        let host = Host::new(options).unwrap();
        let step = "(local.set $x (f64.sqrt (f64.add (f64.div (local.get $x) (f64.const 1.0000001)) (f64.convert_i32_u (local.get $i)))))";
        let chain = step.repeat(256);
        let wat = format!(
            r#"(module (memory 1) (func (export "run")
                (local $i i32) (local $j i32) (local $x f64) (local $flag i32)
                (local.set $flag (i32.load (i32.const 0)))
                (loop $outer
                  (local.set $j (i32.const 0))
                  (loop $inner
                    (if (local.get $flag) (then
                      (local.set $x (f64.convert_i32_u (local.get $i)))
                      {chain}
                      (f64.store (i32.const 8) (local.get $x))))
                    (local.set $j (i32.add (local.get $j) (i32.const 1)))
                    (br_if $inner (i32.lt_u (local.get $j) (i32.const 2))))
                  (local.set $i (i32.add (local.get $i) (i32.const 1)))
                  (br $outer))))"#
        );
        let module = wasmtime::Module::new(&host.engine, wat::parse_str(&wat).unwrap()).unwrap();
        let mut store = Store::new(&host.engine, ());
        store.set_fuel(DEFAULT_FUEL).unwrap();
        store.set_epoch_deadline(u64::MAX / 2);
        let instance = wasmtime::Instance::new(&mut store, &module, &[]).unwrap();
        let run = instance
            .get_typed_func::<(), ()>(&mut store, "run")
            .unwrap();
        let started = Instant::now();
        let error = run.call(&mut store, ()).unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(
            error.downcast_ref::<wasmtime::Trap>(),
            Some(&wasmtime::Trap::OutOfFuel)
        );
        let wall_clock = Options::production("payment").step_wall_clock;
        assert!(
            elapsed < wall_clock,
            "{elapsed:?} for {DEFAULT_FUEL} fuel, wall clock {wall_clock:?}"
        );
    }
    #[test]
    fn options_use_frozen_fuel_and_separate_live_and_replay_clocks() {
        assert_eq!(Options::production("payment").fuel_per_step, 50_000_000);
        assert_eq!(Options::replay("verification").fuel_per_step, 50_000_000);
        assert_eq!(
            Options::production("payment").step_wall_clock,
            Duration::from_millis(200)
        );
        let mut opts = Options::replay("payment");
        assert_eq!(opts.step_wall_clock, Duration::from_secs(5));
        opts.pool_slots = 1;
        opts.max_concurrent_steps = 8;
        assert_eq!(Host::new(opts).unwrap().options.max_concurrent_steps, 1);
    }
}
