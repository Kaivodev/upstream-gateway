use super::*;
use std::{
    sync::mpsc,
    time::{Duration, Instant},
};

fn call(
    host: &Host,
    l: &Loaded,
    mode: &str,
    input: &Input,
    responses: &[Response],
) -> Result<Step, &'static str> {
    host.step_v4(l, state(l, mode), input, responses).1
}
fn healthy(host: &Host, l: &Loaded) {
    assert!(matches!(
        call(host, l, "ok", &query(), &[]),
        Ok(Step::QueryPayment(query_payment::Step::Request(_)))
    ));
}
fn raw() -> callback::Inbound {
    callback::Inbound {
        method: "POST".into(),
        path_suffix: "callback-path".into(),
        raw_query: vec![10],
        headers: vec![],
        body: vec![12],
        source_ip: None,
    }
}
fn subject() -> callback::Subject {
    callback::Subject {
        kind: "order".into(),
        wire_id: Some("wire".into()),
        wire_refund_id: None,
        reference: None,
    }
}
#[test]
fn all_calls_decode() {
    let (h, l) = shared("payment");
    let create = Input::CreatePayment(create_payment::Input {
        order: order(),
        method: "card".into(),
        intent: "pay".into(),
        callback_url: None,
        attributes: vec![],
    });
    let refund = Input::CreateRefund(create_refund::Input {
        order: order(),
        refund_id: "ref".into(),
        wire_refund_id: "wire-ref".into(),
        total: order().money,
        money: order().money,
        reason: None,
        callback_url: None,
        attributes: vec![],
    });
    let refund_query = Input::QueryRefund(query_refund::Input {
        order: order(),
        refund_id: "ref".into(),
        wire_refund_id: "wire-ref".into(),
        upstream_refund_id: None,
        total: order().money,
        money: order().money,
    });
    macro_rules! check {
        ($input:expr,$case:ident,$op:ident,$target:literal,$id:ident,$value:literal) => {{
            let input = $input;
            let (s, result, _) = h.step_v4(l, state(l, "seen"), &input, &[]);
            let Step::$case($op::Step::Request(r)) = result.unwrap() else {
                panic!("expected request")
            };
            assert_eq!(
                (
                    r.transport.as_str(),
                    r.endpoint.as_str(),
                    r.method.as_str(),
                    r.target.as_str(),
                    r.body.as_slice()
                ),
                ("http", "api", "POST", $target, &[1, 2, 3][..])
            );
            let (_, result, _) = h.step_v4(l, s, &input, &[response()]);
            let Step::$case($op::Step::Done((p, extra))) = result.unwrap() else {
                panic!("expected done")
            };
            assert_eq!(p.$id, $value);
            assert_eq!(
                (
                    p.status.as_str(),
                    p.money.amount.as_str(),
                    p.money.currency.as_str()
                ),
                ("seen", "73", "USD")
            );
            assert_eq!(
                (extra.code.as_deref(), extra.state.as_deref()),
                (Some("202"), Some(&[8, 9][..]))
            );
            assert!(matches!(
                call(h, l, "fail", &input, &[]),
                Ok(Step::$case($op::Step::Fail(_)))
            ));
        }};
    }
    check!(
        create,
        CreatePayment,
        create_payment,
        "wire-id",
        order_id,
        "order-id"
    );
    check!(
        query(),
        QueryPayment,
        query_payment,
        "wire-id",
        order_id,
        "order-id"
    );
    check!(
        Input::ClosePayment(order()),
        ClosePayment,
        close_payment,
        "wire-id",
        order_id,
        "order-id"
    );
    check!(
        refund,
        CreateRefund,
        create_refund,
        "wire-ref",
        refund_id,
        "ref"
    );
    check!(
        refund_query,
        QueryRefund,
        query_refund,
        "wire-ref",
        refund_id,
        "ref"
    );
    let route = Input::Route(raw());
    let verify = Input::Verify(callback::Input {
        raw: raw(),
        subject: subject(),
        order: Some(order()),
        refund: None,
    });
    let Step::Route(Ok(r)) = call(h, l, "ok", &route, &[]).unwrap() else {
        panic!()
    };
    assert!(r.ack.is_none());
    assert_eq!(r.subjects.len(), 1);
    assert_eq!(r.subjects[0].wire_id.as_deref(), Some("callback-path"));
    let Step::Verify(Ok(v)) = call(h, l, "ok", &verify, &[]).unwrap() else {
        panic!()
    };
    assert_eq!(v.ack.name, "ok");
    assert_eq!(v.events.len(), 1);
    assert_eq!(v.events[0].event_id, "callback-path");
    let callback::EventBody::Other(event) = &v.events[0].body else {
        panic!()
    };
    assert_eq!(event.order_id.as_deref(), Some("wire"));
    assert!(matches!(call(h,l,"fail",&route,&[]),Ok(Step::Route(Err(s))) if s=="POST"));
    assert!(matches!(call(h,l,"fail",&verify,&[]),Ok(Step::Verify(Err(s))) if s=="POST"));
}

#[test]
fn loaded_component_belongs_to_its_host() {
    let (owner, loaded) = shared("payment");
    let other = Host::new(Options::production("payment")).unwrap();
    let (_, result, _) = other.step_v4(loaded, state(loaded, "ok"), &query(), &[]);
    assert_eq!(result.err(), Some("host_service"));
    // A state made for one package cannot run another, even on the same host.
    let large = payment_probe(owner, "large");
    let (_, result, _) = owner.step_v4(&large, state(loaded, "ok"), &query(), &[]);
    assert_eq!(result.err(), Some("host_service"));
    healthy(owner, loaded);
}

#[test]
fn sandbox_failures_release_the_permit() {
    let (h, l) = shared("payment");
    for (mode, code) in [
        ("unreachable", "sandbox_trap"),
        ("recurse:1000000", "sandbox_trap"),
        ("grow:513", "memory_limit"),
        ("huge", "output_limit"),
        ("host-io", "host_io_limit"),
        ("calls:128", "host_call_limit"),
        ("logs:33", "log_rate_limit"),
        ("log-bytes:8192", "log_limit"),
        ("bad-level", "log_level"),
        ("random:65537", "random_limit"),
        ("undeclared", "undeclared_config"),
    ] {
        assert_eq!(call(h, l, mode, &query(), &[]).err(), Some(code), "{mode}");
        healthy(h, l);
    }
    let fuel_only = Class {
        wall_clock: Duration::from_secs(3600),
        ..STANDARD
    };
    assert_eq!(
        h.step_with_class(l, state(l, "loop"), &query(), &[], fuel_only)
            .1
            .err(),
        Some("fuel_exhausted")
    );
    healthy(h, l);
    // The initial config lookup also counts. Exactly 128 calls are allowed.
    call(h, l, "calls:127", &query(), &[]).unwrap();
    let mut s = state(l, "grow:512");
    for _ in 0..2 {
        let (next, result, metric) = h.step_v4(l, s, &query(), &[]);
        result.unwrap();
        assert_eq!(metric.memory, 32 << 20);
        s = next;
    }
    let mut s = state(l, "random:65536");
    for _ in 0..4 {
        let (next, result, _) = h.step_v4(l, s, &query(), &[response()]);
        let Step::QueryPayment(query_payment::Step::Done((p, _))) = result.unwrap() else {
            panic!()
        };
        assert_eq!(p.status, "Some(42)");
        s = next;
    }
    assert_eq!(h.step_v4(l, s, &query(), &[]).1.err(), Some("random_limit"));
    healthy(h, l);
    let mut s = state(l, "calls:63");
    let (next, result, _) = h.step_v4(l, s, &query(), &[]);
    result.unwrap();
    s = next;
    let (s, result, _) = h.step_v4(l, s, &query(), &[]);
    result.unwrap();
    assert_eq!(
        h.step_v4(l, s, &query(), &[]).1.err(),
        Some("host_call_limit")
    );
    healthy(h, l);
}

#[test]
fn input_and_output_size_boundaries() {
    use super::super::measure::Measure;
    let (h, l) = shared("payment");
    let absent = State::new(
        l,
        Arc::new(crate::environment::SystemEnvironment),
        Default::default(),
        &[],
    );
    let Step::QueryPayment(query_payment::Step::Done((value, _))) =
        h.step_v4(l, absent, &query(), &[response()]).1.unwrap()
    else {
        panic!()
    };
    assert!(value.status.is_empty());
    let mut fresh = state(l, "fresh");
    for _ in 0..2 {
        let (next, result, _) = h.step_v4(l, fresh, &query(), &[]);
        result.unwrap();
        fresh = next;
    }
    let overhead = call(h, l, "body:0", &query(), &[]).unwrap().measure();
    for (size, expected) in [(1 << 20, None), ((1 << 20) + 1, Some("output_limit"))] {
        let mode = format!("body:{}", size - overhead);
        let result = call(h, l, &mode, &query(), &[]);
        assert_eq!(result.err(), expected);
        healthy(h, l);
    }
    let mut o = order();
    o.state = Some(Vec::new());
    let size = o.measure();
    o.state.as_mut().unwrap().resize((1 << 20) - size, 0);
    call(h, l, "ok", &Input::QueryPayment(o.clone()), &[]).unwrap();
    o.state.as_mut().unwrap().push(0);
    assert_eq!(
        call(h, l, "ok", &Input::QueryPayment(o), &[]).err(),
        Some("input_limit")
    );
    healthy(h, l);
    let mut r = response();
    r.body = vec![0; 1 << 20];
    assert_eq!(call(h, l, "ok", &query(), &[r]).err(), Some("input_limit"));
    healthy(h, l);
    // Empty elements, records, None and Some all have a cost, independent of contents.
    let mut r = response();
    let start = r.measure();
    r.headers
        .push(("k".into(), vec![String::new(), "v".into()]));
    assert_eq!(r.measure() - start, 16 + 1 + 2 * 16 + 1);
    assert_eq!(Option::<UtcTime>::None.measure(), 16);
    assert_eq!(
        Some(UtcTime {
            seconds: 0,
            nanos: 0
        })
        .measure(),
        32
    );
    assert_eq!(vec![String::new(); 65537].measure(), 65537 * 16);
}

#[test]
fn route_logs_are_withheld_and_query_logs_are_released() {
    let (host, loaded) = shared("payment");
    let event = json!({"level":"info","message":"record","fields":{"attribute":"sample"}});
    for (input, expected) in [(query(), vec![event]), (Input::Route(raw()), vec![])] {
        let env = Arc::new(Services {
            mode: "log-value:sample".into(),
            ..Default::default()
        });
        let state = State::new(loaded, env.clone(), Default::default(), &[]);
        let (state, result, _) = host.step_v4(loaded, state, &input, &[]);
        result.unwrap();
        state.finish();
        assert_eq!(*env.logs.lock().unwrap(), expected);
    }
}

#[test]
fn logs_finish_once_and_suppress_private_streams() {
    let (h, l) = shared("payment");
    for (mode, private, n) in [
        ("logs:16", "clean", 32),
        ("warn", "clean", 2),
        ("error", "clean", 2),
        ("log-value:abc", "abcabc", 0),
        ("log-value:616263", "abc", 0),
    ] {
        let env = Arc::new(Services {
            mode: mode.into(),
            ..Default::default()
        });
        let mut s = State::new(l, env.clone(), Default::default(), &[private.into()]);
        for _ in 0..2 {
            let (next, result, _) = h.step_v4(l, s, &query(), &[]);
            result.unwrap();
            s = next;
            assert!(env.logs.lock().unwrap().is_empty());
        }
        s.finish();
        assert_eq!(env.logs.lock().unwrap().len(), n, "{mode}");
    }
}

#[test]
fn log_bytes_and_duplicate_fields() {
    use super::super::runtime::Host as _;
    let (_, l) = shared("payment");
    // 4 level bytes, 1 message byte, 1 key byte and 8186 UTF-8 value bytes.
    for (extra, error) in [("", None), ("x", Some("log_limit"))] {
        let mut s = state(l, "ok");
        s.deadline = Instant::now() + Duration::from_secs(1);
        let value = "é".repeat(4093) + extra;
        let result = s.log("info".into(), "\"".into(), vec![("k".into(), value)]);
        assert_eq!(result.is_ok(), error.is_none());
        assert_eq!(s.fault, error);
        if result.is_ok() {
            s.log("warn".into(), String::new(), Vec::new()).unwrap_err();
            assert_eq!(s.fault, Some("log_limit"));
        }
    }
    let mut s = state(l, "ok");
    s.deadline = Instant::now() + Duration::from_secs(1);
    let field = ("key".to_owned(), "value".to_owned());
    s.log("info".into(), String::new(), vec![field.clone(), field])
        .unwrap_err();
    assert_eq!(s.fault, Some("log_fields"));
}

enum Clock {
    Cancel,
    Fail,
    Wait,
}
impl Environment for Clock {
    fn config(&self, _: &Cancellation) -> BTreeMap<String, String> {
        BTreeMap::from([("mode".into(), "clock".into())])
    }
    fn now(&self, deadline: Instant, c: &Cancellation) -> anyhow::Result<(i64, u32)> {
        match self {
            Self::Cancel => c.cancel(),
            Self::Fail => (),
            Self::Wait => {
                let (_tx, rx) = mpsc::channel::<()>();
                let _ = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
            }
        }
        anyhow::bail!("clock unavailable")
    }
}

#[test]
fn deadline_and_cancellation_include_host_calls() {
    let (h, l) = shared("payment");
    let wall_only = Class {
        fuel: u64::MAX / 2,
        wall_clock: Duration::from_millis(20),
        ..STANDARD
    };
    let zero = Class {
        wall_clock: Duration::ZERO,
        ..wall_only
    };
    let flag = Cancellation::default();
    flag.cancel();
    let past = Cancellation {
        deadline: Some(Instant::now()),
        ..Default::default()
    };
    for (cancel, code) in [
        (flag, "cancelled"),
        (past, "cancelled"),
        (Cancellation::default(), "sandbox_timeout"),
    ] {
        let s = State::new(l, Arc::new(Services::default()), cancel, &[]);
        let (_, result, m) = h.step_with_class(l, s, &query(), &[], zero);
        assert_eq!(result.err(), Some(code));
        assert_eq!((m.fuel, m.memory), (0, 0));
        healthy(h, l);
    }

    let later = Some(Instant::now() + Duration::from_secs(60));
    let mut s = state(l, "loop");
    s.cancel.deadline = later;
    assert_eq!(
        h.step_with_class(l, s, &query(), &[], wall_only).1.err(),
        Some("sandbox_timeout")
    );
    healthy(h, l);
    for (clock, code) in [(Clock::Cancel, "cancelled"), (Clock::Fail, "host_service")] {
        let s = State::new(l, Arc::new(clock), Default::default(), &[]);
        assert_eq!(h.step_v4(l, s, &query(), &[]).1.err(), Some(code));
        healthy(h, l);
    }
    for (wall, operation, code) in [
        (
            wall_only.wall_clock,
            Duration::from_secs(60),
            "sandbox_timeout",
        ),
        (
            Duration::from_secs(60),
            Duration::from_millis(100),
            "cancelled",
        ),
    ] {
        let deadline = Instant::now() + operation;
        let cancel = Cancellation {
            deadline: Some(deadline),
            ..Default::default()
        };
        let s = State::new(l, Arc::new(Clock::Wait), cancel, &[]);
        let class = Class {
            wall_clock: wall,
            ..wall_only
        };
        assert_eq!(
            h.step_with_class(l, s, &query(), &[], class).1.err(),
            Some(code)
        );
        healthy(h, l);
    }
    // If both have expired on return from native code, keep the class timeout when it was first.
    let mut s = state(l, "ok");
    let now = Instant::now();
    s.deadline = now - Duration::from_secs(1);
    s.cancel.deadline = Some(now);
    s.checked().unwrap_err();
    assert_eq!(s.fault, Some("sandbox_timeout"));
    let Step::QueryPayment(query_payment::Step::Done((p, _))) =
        call(h, l, "clock", &query(), &[response()]).unwrap()
    else {
        panic!()
    };
    assert_eq!(p.status, "123.456");
}

struct ServiceDeadlines {
    mode: &'static str,
    seen: mpsc::Sender<Instant>,
}
impl Environment for ServiceDeadlines {
    fn config(&self, cancel: &Cancellation) -> BTreeMap<String, String> {
        self.seen.send(cancel.deadline.unwrap()).unwrap();
        BTreeMap::from([("mode".into(), self.mode.into())])
    }
    fn now(&self, deadline: Instant, cancel: &Cancellation) -> anyhow::Result<(i64, u32)> {
        assert_eq!(cancel.deadline, Some(deadline));
        self.seen.send(deadline).unwrap();
        Ok((123, 456))
    }
    fn random(&self, _: &mut [u8], deadline: Instant, cancel: &Cancellation) -> anyhow::Result<()> {
        assert_eq!(cancel.deadline, Some(deadline));
        self.seen.send(deadline).unwrap();
        Ok(())
    }
}

#[test]
fn host_services_receive_the_earlier_deadline() {
    let (h, l) = shared("payment");
    let class = Class {
        wall_clock: Duration::from_secs(3600),
        ..STANDARD
    };
    for mode in ["clock", "random:1"] {
        for (operation_seconds, operation_first) in [(1800, true), (7200, false)] {
            let op = Instant::now() + Duration::from_secs(operation_seconds);
            let cancel = Cancellation {
                deadline: Some(op),
                ..Default::default()
            };
            let (seen, calls) = mpsc::channel();
            let s = State::new(l, Arc::new(ServiceDeadlines { mode, seen }), cancel, &[]);
            let (s, result, _) = h.step_with_class(l, s, &query(), &[], class);
            result.unwrap();
            assert_eq!(s.deadline == op, operation_first);
            assert_eq!(calls.try_iter().collect::<Vec<_>>(), [s.deadline; 2]);
        }
    }
}

fn fuel_boundary(h: &Host, l: &Loaded, class: Class) {
    let class = Class {
        wall_clock: Duration::from_secs(3600),
        ..class
    };
    let limit = class.fuel;
    let burn = |n: u64| h.step_with_class(l, state(l, &format!("burn:{n}")), &query(), &[], class);
    let (_, r, m1) = burn(10_000);
    r.unwrap();
    let (_, r, m2) = burn(20_000);
    r.unwrap();
    let per_iteration = (m2.fuel - m1.fuel) / 10_000;
    assert_ne!(per_iteration, 0);
    let near = 10_000 + (limit - m1.fuel) / per_iteration;
    // Account for the additional decimal digits in the mode's iteration count.
    let (_, r, m) = burn(near - 100);
    r.unwrap();
    assert!(limit - m.fuel < 10_000, "{m:?}");
    assert_eq!(burn(near + 100).1.err(), Some("fuel_exhausted"));
    healthy(h, l);
}
/// The user decided these numbers (A160 in the docs repository). Change A160 first.
#[test]
fn class_limits_are_the_decided_ones() {
    assert_eq!(
        (STANDARD.fuel, STANDARD.wall_clock, STANDARD.large_slot),
        (50_000_000, Duration::from_secs(1), false)
    );
    assert_eq!(
        (LARGE.fuel, LARGE.wall_clock, LARGE.large_slot),
        (250_000_000, Duration::from_secs(5), true)
    );
    let v3 = Options::production("payment");
    assert_eq!(
        (v3.fuel_per_step, v3.step_wall_clock),
        (50_000_000, Duration::from_millis(200))
    );
    let (h, standard) = shared("payment");
    let large = payment_probe(h, "large");
    assert!(!standard.class().large_slot && large.class().large_slot);
}

#[test]
fn both_resource_classes_meter_the_loop() {
    let (h, standard) = shared("payment");
    let large = payment_probe(h, "large");
    for (loaded, expected) in [(standard.as_ref(), STANDARD), (large.as_ref(), LARGE)] {
        let class = loaded.class();
        assert_eq!(class.fuel, expected.fuel);
        assert_eq!(class.wall_clock, expected.wall_clock);
        fuel_boundary(h, loaded, class);
    }
}
