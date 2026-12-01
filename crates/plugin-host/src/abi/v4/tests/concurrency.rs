use super::*;
use crate::{package, replay::Fixture};
use std::{
    sync::mpsc::{self, Receiver, Sender},
    thread::{self, Scope, ScopedJoinHandle},
    time::{Duration, Instant},
};

// Only a broken test should hit this timeout. Enter/release messages order the steps.
const GUARD: Duration = Duration::from_secs(30);

fn host_with_permits(limit: usize) -> Host {
    let mut options = Options::replay("payment");
    options.pool_slots = 4;
    options.max_concurrent_steps = limit;
    options.step_wall_clock = GUARD;
    Host::new(options).unwrap()
}

fn queries(h: &Host, class: &str) -> Arc<Loaded> {
    load(h, manifest("payment", QUERIES, class), clock_component()).unwrap()
}

struct ParkedService {
    entered: Sender<()>,
    release: Mutex<Receiver<()>>,
}

impl ParkedService {
    fn new() -> (Arc<Self>, Receiver<()>, Sender<()>) {
        let (tx, entered) = mpsc::channel();
        let (release, rx) = mpsc::channel();
        (
            Arc::new(Self {
                entered: tx,
                release: Mutex::new(rx),
            }),
            entered,
            release,
        )
    }

    fn wait(&self) {
        self.entered.send(()).unwrap();
        self.release.lock().unwrap().recv_timeout(GUARD).unwrap();
    }
}
impl Environment for ParkedService {
    fn now(&self, _: Instant, _: &Cancellation) -> anyhow::Result<(i64, u32)> {
        self.wait();
        Ok((123, 456))
    }
}

struct Worker<'a> {
    entered: Receiver<()>,
    release: Sender<()>,
    task: ScopedJoinHandle<'a, ()>,
}
impl Worker<'_> {
    fn wait_for_clock(&self) {
        self.entered.recv_timeout(GUARD).unwrap();
    }
    fn finish(self) {
        self.release.send(()).unwrap();
        self.task.join().unwrap();
    }
}

fn worker<'a>(scope: &'a Scope<'a, '_>, h: &'a Host, l: &'a Loaded) -> Worker<'a> {
    let (env, entered, release) = ParkedService::new();
    let task = scope.spawn(move || {
        let s = State::new(l, env, Default::default(), &[]);
        let class = Class {
            wall_clock: GUARD,
            ..l.class()
        };
        let (_, r, _) = h.step_with_class(l, s, &query(), &[], class);
        assert!(matches!(
            r.unwrap(),
            Step::QueryPayment(query_payment::Step::Request(_))
        ));
    });
    Worker {
        entered,
        release,
        task,
    }
}

fn expect_no_step(h: &Host, l: &Loaded, cancel: Cancellation, code: &str) {
    let s = State::new(l, Arc::new(Services::default()), cancel, &[]);
    let (_, result, metric) = h.step_v4(l, s, &query(), &[]);
    assert_eq!(result.err(), Some(code));
    assert_eq!((metric.fuel, metric.memory), (0, 0));
}

fn expect_busy(h: &Host, l: &Loaded) {
    // Long enough that the step is queued before the deadline, however slow the machine.
    let cancel = Cancellation {
        deadline: Some(Instant::now() + Duration::from_secs(1)),
        ..Default::default()
    };
    expect_no_step(h, l, cancel, "host_busy");
}

fn succeeds(h: &Host, l: &Loaded) {
    let result = h.step_v4(l, state(l, "ok"), &query(), &[]).1.unwrap();
    assert!(matches!(
        result,
        Step::QueryPayment(query_payment::Step::Request(_))
    ));
}

struct ParkKeyLookup {
    config: BTreeMap<String, String>,
    park: Arc<ParkedService>,
}
impl Environment for ParkKeyLookup {
    fn config(&self, _: &Cancellation) -> BTreeMap<String, String> {
        self.config.clone()
    }
    fn public_key_pem(&self, _: &str, _: Instant, _: &Cancellation) -> anyhow::Result<String> {
        self.park.wait();
        anyhow::bail!("test key service unavailable")
    }
}

#[test]
fn v3_and_v4_share_the_step_permit() {
    let h = host_with_permits(1);
    let standard = queries(&h, "standard");
    let large = queries(&h, "large");
    let (package, _) = &generations::latest_packages()["sim_json_rsa"];
    let fixture =
        Fixture::decode(&package.fixtures["fixtures/verify_callback_success.json"]).unwrap();
    // Callback verification needs only the public key service. Omit the signing credential.
    let mut manifest = package.manifest.clone();
    manifest.secrets.clear();
    let v3 = h
        .load(&package::Package {
            manifest,
            wasm: package.wasm.clone(),
            fixtures: Default::default(),
        })
        .unwrap();
    let (park, entered, release) = ParkedService::new();
    let env = Arc::new(ParkKeyLookup {
        park,
        config: fixture.config,
    });
    thread::scope(|scope| {
        let running = scope.spawn(|| {
            h.execute(
                &v3,
                &fixture.operation,
                &canonical(&fixture.input),
                env,
                Default::default(),
            )
        });
        entered.recv_timeout(GUARD).unwrap();
        expect_busy(&h, &standard);
        expect_busy(&h, &large);
        release.send(()).unwrap();
        assert_eq!(
            running.join().unwrap().error_code.as_deref(),
            Some("host_service")
        );
    });
    succeeds(&h, &standard);
    succeeds(&h, &large);
}

#[test]
fn two_permits_reserve_capacity_for_standard_and_v3() {
    let h = host_with_permits(2);
    let large = queries(&h, "large");
    let standard = queries(&h, "standard");
    let v3 = generations::callback_plugin(&h);
    thread::scope(|scope| {
        let first = worker(scope, &h, &large);
        first.wait_for_clock();
        let waiting = h.large_admission.notify_on_wait();
        let second = scope.spawn(|| expect_busy(&h, &large));
        waiting.recv_timeout(GUARD).unwrap();
        succeeds(&h, &standard);
        generations::callback_case(&h, &v3);
        second.join().unwrap();
        first.finish();
        succeeds(&h, &large);
    });
}

#[test]
fn four_permits_admit_two_large_steps() {
    let h = host_with_permits(4);
    let large = queries(&h, "large");
    thread::scope(|scope| {
        let first = worker(scope, &h, &large);
        first.wait_for_clock();
        let second = worker(scope, &h, &large);
        second.wait_for_clock();
        expect_busy(&h, &large);
        first.finish();
        succeeds(&h, &large);
        second.finish();
    });
}

#[test]
fn one_permit_is_shared_by_both_classes() {
    let h = host_with_permits(1);
    let large = queries(&h, "large");
    let standard = queries(&h, "standard");
    thread::scope(|scope| {
        let parked = worker(scope, &h, &large);
        parked.wait_for_clock();
        expect_busy(&h, &standard);
        parked.finish();
        succeeds(&h, &standard);
    });
}

#[test]
fn large_waiting_for_shared_allows_standard_to_finish() {
    let h = host_with_permits(2);
    let large = queries(&h, "large");
    let standard = queries(&h, "standard");
    thread::scope(|scope| {
        let a = worker(scope, &h, &standard);
        let b = worker(scope, &h, &standard);
        a.wait_for_clock();
        b.wait_for_clock();
        let shared_wait = h.admission.notify_on_wait();
        let pending = worker(scope, &h, &large);
        shared_wait.recv_timeout(GUARD).unwrap();

        // The first large waiter already owns the only large slot.
        let large_wait = h.large_admission.notify_on_wait();
        let cancel = Cancellation::default();
        let flag = cancel.clone();
        let second = scope.spawn(|| expect_no_step(&h, &large, cancel, "cancelled"));
        large_wait.recv_timeout(GUARD).unwrap();
        flag.cancel();
        second.join().unwrap();

        a.finish();
        pending.wait_for_clock();
        b.finish();
        succeeds(&h, &standard);
        pending.finish();
    });
}
