use super::*;
use crate::abi::v4::results::{PaymentResult, payment};
use plugin_package::Registry;
use std::collections::BTreeMap;

const NOW: i64 = 123;
const NANO: u32 = 456;
fn at(seconds: i64, nanos: u32) -> UtcTime {
    UtcTime { seconds, nanos }
}
fn attr(name: &str, value: &str) -> Attribute {
    Attribute {
        name: name.into(),
        value: value.into(),
    }
}
fn extra(code: Option<&str>) -> Extra {
    Extra {
        code: code.map(str::to_owned),
        state: None,
    }
}
fn qr() -> Instruction {
    instruction("qr", "scan", vec![])
}
fn instruction(kind: &str, value: &str, fields: Vec<Attribute>) -> Instruction {
    Instruction {
        kind: kind.into(),
        value: value.into(),
        fields,
    }
}
fn result(status: &str) -> Payment {
    let o = order();
    Payment {
        order_id: o.order_id,
        upstream_id: Some("up".into()),
        references: vec![],
        money: o.money,
        status: status.into(),
        binding: "order-id".into(),
        movements: vec![],
        instruction: None,
        paid_at: None,
        expires_at: None,
        facts: vec![],
    }
}
fn movement(kind: &str, id: &str, amount: &str, currency: &str, final_: bool) -> Movement {
    Movement {
        id: Some(id.into()),
        kind: kind.into(),
        money: Money {
            amount: amount.into(),
            currency: currency.into(),
        },
        final_,
        occurred_at: None,
    }
}
fn charge(amount: &str) -> Movement {
    movement("charge", "id", amount, "USD", true)
}
fn create(o: Order) -> Input {
    Input::CreatePayment(create_payment::Input {
        order: o,
        method: "card".into(),
        intent: "sale".into(),
        callback_url: None,
        attributes: vec![],
    })
}
struct Rules {
    input: Input,
    state: State,
    options: Options,
    response: bool,
}
impl Rules {
    fn new() -> Self {
        let (_, loaded) = shared("verification");
        let mut s = state(loaded, "test");
        s.manifest = Arc::new(manifest("payment", ALL, "standard"));
        Arc::get_mut(&mut s.manifest).unwrap().instructions =
            Registry::values("instruction").to_vec();
        s.prepare(false).unwrap();
        Self {
            input: query(),
            state: s,
            options: Options::production("payment"),
            response: true,
        }
    }
    fn manifest(&mut self) -> &mut Manifest {
        Arc::get_mut(&mut self.state.manifest).unwrap()
    }
    fn check(&self, p: Payment, e: Extra) -> Result<PaymentResult, &'static str> {
        payment(&self.input, &self.state, &self.options, self.response, p, e)
    }
    fn accept(&self, p: Payment) -> Box<Payment> {
        self.check(p, extra(None)).unwrap().payment
    }
    fn reject(&self, p: Payment, want: &'static str) {
        assert_eq!(self.check(p, extra(None)).unwrap_err(), want);
    }
}

#[test]
fn statuses_across_operations_and_registered_fields() {
    let mut rules = Rules::new();
    for input in [create(order()), query(), Input::ClosePayment(order())] {
        rules.input = input;
        for status in Registry::values("status") {
            let mut p = result(status);
            if status == "pending" {
                p.instruction = Some(qr());
            }
            if status == "reversed" {
                p.paid_at = Some(at(NOW, 0));
            }
            assert_eq!(&rules.accept(p).status, status);
        }
    }
    let mut p = result("pending");
    p.order_id.push('x');
    p.money.amount = "0".into();
    rules.reject(p.clone(), "output_identity");
    p.order_id = order().order_id;
    p.status = "registered_elsewhere".into();
    rules.reject(p.clone(), "amount_mismatch");
    p.money = order().money;
    rules.reject(p, "output_structure");
    let mut p = result("unknown");
    p.money.currency = "EUR".into();
    rules.reject(p, "amount_mismatch");
    let mut p = result("pending");
    p.binding = "order_id".into();
    rules.reject(p, "output_structure");
    let mut p = result("pending");
    p.movements.push(movement("credit", "id", "1", "USD", true));
    rules.reject(p, "output_structure");
    for kind in ["deep_link", "redirect"] {
        rules.manifest().instructions = vec!["qr".into(), "deep_link".into()];
        let mut p = result("pending");
        p.instruction = Some(instruction(kind, "https://example.com", vec![]));
        rules.reject(p, "output_structure");
    }
    let mut p = result("pending");
    p.facts.push(attr("fact", "wow"));
    p.references.push(attr("BAD", ""));
    rules.reject(p, "output_structure");
}

#[test]
fn references_upstream_identity_and_binding() {
    let mut rules = Rules::new();
    let mut p = result("unknown");
    p.references = ["x", "z", "a.0_b", &"a".repeat(64)]
        .map(|n| attr(n, &"!".repeat(128)))
        .into();
    rules.accept(p.clone());
    for reference in [attr("b", "v"), p.references[0].clone()] {
        let mut invalid = p.clone();
        invalid.references.push(reference);
        rules.reject(invalid, "output_reference");
    }
    for (name, val) in [
        ("1", "ok"),
        (".x", "ok"),
        ("x.", "ok"),
        ("a..b", "ok"),
        ("a-b", "ok"),
        ("A", "ok"),
        (&"a".repeat(65), "ok"),
        ("x", ""),
        ("x", "a b"),
        ("x", "é"),
        ("x", &"v".repeat(129)),
    ] {
        p.references = vec![attr(name, val)];
        rules.reject(p.clone(), "output_reference");
    }
    p.references = vec![attr("a", "1"), attr("a", "2")];
    p.upstream_id = Some("".into());
    rules.reject(p.clone(), "output_reference");
    p.references.clear();
    for id in ["", "a b", "é", &"x".repeat(129)] {
        p.upstream_id = Some(id.into());
        rules.reject(p.clone(), "output_identity");
    }
    p.upstream_id = Some("x".repeat(128));
    rules.accept(p.clone());
    p.upstream_id = None;
    rules.reject(p.clone(), "output_identity");
    rules
        .manifest()
        .requires
        .push("create.late-upstream-id@1".into());
    for status in ["paid", "reversed"] {
        p.status = status.into();
        rules.reject(p.clone(), "output_identity");
    }
    p.status = "unknown".into();
    for (claimed, seen, has_ref, has_up, expected) in [
        ("order-id", false, false, false, "none"),
        ("order-id", false, true, false, "reference"),
        ("order-id", false, false, true, "reference"),
        ("order-id", true, false, false, "order-id"),
        ("reference", true, false, false, "none"),
        ("reference", true, true, false, "reference"),
        ("reference", false, false, true, "reference"),
        ("none", true, true, true, "none"),
        ("none", false, true, true, "none"),
    ] {
        p.binding = claimed.into();
        rules.state.saw_wire_id = seen;
        p.references = has_ref.then(|| attr("x", "r")).into_iter().collect();
        p.upstream_id = has_up.then(|| "up".into());
        assert_eq!(rules.accept(p.clone()).binding, expected);
    }
    let mut o = order();
    o.upstream_id = Some("owner".into());
    rules.input = Input::QueryPayment(o);
    for id in [None, Some("wrong"), Some("owner")] {
        p.upstream_id = id.map(str::to_owned);
        assert_eq!(
            rules.check(p.clone(), extra(None)).err(),
            (id != Some("owner")).then_some("output_identity")
        );
    }
}

#[test]
fn paid_at_and_timestamp_ranges() {
    let rules = Rules::new();
    for status in Registry::values("status") {
        let mut p = result(status);
        p.paid_at = Some(at(-62135596800, 0));
        assert_eq!(
            rules.check(p, extra(None)).err(),
            (!matches!(status.as_str(), "paid" | "reversed" | "unknown"))
                .then_some("output_status")
        );
    }
    for (s, n, valid) in [
        (-62135596801, 0, false),
        (-62135596800, 0, true),
        (253402300799, 999999999, true),
        (253402300800, 0, false),
        (0, 1000000000, false),
    ] {
        let t = at(s, n);
        let mut p = result("unknown");
        p.paid_at = Some(t);
        assert_eq!(
            rules.check(p, extra(None)).err(),
            (!valid).then_some("output_time")
        );
        let mut p = result("pending");
        let mut m = charge("1");
        m.occurred_at = Some(t);
        p.movements.push(m);
        assert_eq!(
            rules.check(p, extra(None)).err(),
            (!valid).then_some("output_time")
        );
    }
}

#[test]
fn movement_bounds_and_status_evidence() {
    let rules = Rules::new();
    let mut p = result("pending");
    p.movements = (0..64)
        .map(|n| movement("fee", &n.to_string(), "1", "COIN123", false))
        .collect();
    rules.accept(p.clone());
    p.movements.push(charge("1"));
    rules.reject(p, "output_movement");
    let mut p = result("unknown");
    for id in ["", "x y", &"x".repeat(129)] {
        let mut m = charge("1");
        m.id = Some(id.into());
        p.movements = vec![m];
        rules.reject(p.clone(), "output_movement");
    }
    // An upstream may not number its entries. Only equal ids of one kind are repeats.
    let mut unnumbered = charge("1");
    unnumbered.id = None;
    p.movements = vec![unnumbered.clone(), unnumbered, charge("1")];
    rules.accept(p.clone());
    for (amount, currency) in [
        ("0", "USD"),
        ("01", "USD"),
        ("-1", "USD"),
        ("1", "usd"),
        ("1", "A"),
        (&"1".repeat(79), "USD"),
    ] {
        p.movements = vec![movement("fee", "x", amount, currency, true)];
        rules.reject(p.clone(), "output_movement");
    }
    p.movements = vec![charge("1"), movement("fee", "id", "1", "EUR", true)];
    rules.accept(p.clone());
    p.movements[1].kind = "charge".into();
    p.movements[1].final_ = false;
    rules.reject(p, "output_movement");
    // Money that arrived or went back contradicts a status that says none ever did.
    for status in ["closed", "failed", "pending", "unknown"] {
        for kind in Registry::values("movement") {
            for currency in ["USD", "EUR"] {
                for final_ in [false, true] {
                    let mut p = result(status);
                    p.movements.push(movement(kind, "m", "1", currency, final_));
                    assert_eq!(
                        rules.check(p, extra(None)).err(),
                        (matches!(status, "closed" | "failed") && kind != "fee")
                            .then_some("output_status")
                    );
                }
            }
        }
    }
    // A foreign return has no known value in the order currency.
    for kind in Registry::values("movement") {
        for final_ in [false, true] {
            let mut p = result("paid");
            p.movements = vec![charge("73"), movement(kind, "f", "1", "EUR", final_)];
            assert_eq!(
                rules.check(p, extra(None)).err(),
                (final_ && matches!(kind.as_str(), "refund" | "reversal"))
                    .then_some("amount_mismatch")
            );
        }
    }
    let mut p = result("reversed");
    rules.reject(p.clone(), "output_status");
    p.paid_at = Some(at(1, 0));
    rules.accept(p.clone());
    p.paid_at = None;
    p.movements.push(charge("73"));
    rules.reject(p.clone(), "output_status");
    p.movements.push(movement("refund", "r", "30", "USD", true));
    p.movements
        .push(movement("reversal", "r", "43", "USD", false));
    rules.reject(p.clone(), "output_status");
    p.movements[2].final_ = true;
    rules.accept(p.clone());
    // Every currency must have gone back, and no charge may still be pending.
    p.movements
        .push(movement("charge", "foreign", "99", "EUR", true));
    rules.reject(p.clone(), "output_status");
    p.movements
        .push(movement("refund", "foreign", "99", "EUR", true));
    rules.accept(p.clone());
    p.movements.push(movement("fee", "fee", "2", "JPY", true));
    rules.accept(p.clone());
    p.movements
        .push(movement("refund", "again", "5", "USD", false));
    rules.accept(p.clone());
    p.movements.pop();
    p.movements
        .push(movement("charge", "late", "1", "USD", false));
    rules.reject(p.clone(), "output_status");
    p.movements.pop();
    p.movements[2].money.amount = "44".into();
    rules.reject(p, "output_status");
}

#[test]
fn full_precision_totals_include_carries_beyond_78_digits() {
    let mut rules = Rules::new();
    let mut o = order();
    o.money.amount = "9".repeat(78);
    let mut p = result("paid");
    p.money = o.money.clone();
    rules.input = Input::QueryPayment(o);
    let large = &"9".repeat(78);
    p.movements = vec![
        charge(large),
        movement("charge", "two", large, "USD", true),
        movement(
            "reversal",
            "one",
            &format!("{}8", "9".repeat(77)),
            "USD",
            true,
        ),
        movement("refund", "one", "1", "USD", true),
        movement("fee", "one", "3", "USD", true),
        movement("charge", "three", large, "EUR", true),
        movement("refund", "ignored", "99", "USD", false),
    ];
    rules.accept(p.clone());
    p.movements[3].money.amount = "2".into();
    rules.reject(p.clone(), "amount_mismatch");
    p.movements[3].final_ = false;
    rules.reject(p.clone(), "amount_mismatch");
    // Exactly 10^78 too much: every column agrees and only the final carry differs.
    p.movements = vec![
        movement("charge", "one", large, "USD", true),
        movement("charge", "two", large, "USD", true),
        movement("charge", "three", "1", "USD", true),
    ];
    rules.reject(p, "amount_mismatch");
}

#[test]
fn an_impossible_host_clock_is_a_host_failure() {
    struct Clock(i64);
    impl Environment for Clock {
        fn config(&self, _: &Cancellation) -> BTreeMap<String, String> {
            BTreeMap::new()
        }
        fn now(&self, _: std::time::Instant, _: &Cancellation) -> anyhow::Result<(i64, u32)> {
            Ok((self.0, 0))
        }
    }
    let mut rules = Rules::new();
    rules.manifest().settle_delay_seconds = Some(10);
    let mut p = result("paid");
    p.movements = vec![charge("73")];
    p.movements[0].occurred_at = Some(at(1, 0));
    for (seconds, valid) in [(253402300799, true), (253402300800, false)] {
        rules.state.env = Arc::new(Clock(seconds));
        assert_eq!(
            rules.check(p.clone(), extra(None)).err(),
            (!valid).then_some("host_service")
        );
    }
}

#[test]
fn settlement_uses_latest_final_charge_to_the_nanosecond() {
    let mut rules = Rules::new();
    rules.manifest().settle_delay_seconds = Some(10);
    let mut p = result("paid");
    rules.reject(p.clone(), "output_movement");
    p.paid_at = Some(at(100, 0));
    p.movements = vec![charge("73"), movement("charge", "eur", "2", "EUR", true)];
    p.movements[0].occurred_at = Some(at(40, 0));
    rules.reject(p.clone(), "output_movement");
    for (s, n, status) in [
        (NOW - 11, NANO, "paid"),
        (NOW - 10, NANO, "paid"),
        (NOW - 10, NANO + 1, "pending"),
        (NOW - 9, NANO, "pending"),
    ] {
        p.movements[1].occurred_at = Some(at(s, n));
        let out = rules.accept(p.clone());
        assert_eq!(out.status, status);
        assert_eq!(out.paid_at.is_some(), status == "paid");
        assert_eq!(out.movements.len(), 2);
        assert!(out.instruction.is_none());
    }
    // Money cannot arrive before the order exists, whatever the plugin says.
    let mut early = p.clone();
    for m in &mut early.movements {
        m.occurred_at = Some(at(1, 0));
    }
    let mut o = order();
    for (s, n, status) in [
        (NOW - 10, NANO, "paid"),
        (NOW - 10, NANO + 1, "pending"),
        (NOW + 1, 0, "pending"),
    ] {
        o.created_at = at(s, n);
        rules.input = Input::QueryPayment(o.clone());
        assert_eq!(rules.accept(early.clone()).status, status);
    }
    rules.input = query();
    // Entries that are not final charges have no say in the delay.
    let mut settled = p.clone();
    settled.movements[1].occurred_at = Some(at(NOW - 10, NANO));
    let mut open = movement("charge", "open", "5", "USD", false);
    open.occurred_at = None;
    settled.movements.push(open);
    settled
        .movements
        .push(movement("fee", "fee", "1", "USD", true));
    assert_eq!(rules.accept(settled).status, "paid");
    // A create made pending by the delay needs no `create.deferred@1`.
    rules.input = create(order());
    assert_eq!(rules.accept(p.clone()).status, "pending");
    rules.input = query();
    p.instruction = Some(qr());
    rules.reject(p.clone(), "output_instruction");
    p.instruction = None;
    p.movements[0].money.amount = "72".into();
    p.movements[1].occurred_at = None;
    rules.reject(p, "amount_mismatch");
}

#[test]
fn instructions_expiry_and_deferred_create() {
    let mut rules = Rules::new();
    rules.input = create(order());
    let mut p = result("pending");
    rules.reject(p.clone(), "output_instruction");
    rules.manifest().requires.push("create.deferred@1".into());
    rules.accept(p.clone());
    let fields = || vec![attr("amount", "73")];
    for (kind, value, fields, valid) in [
        ("qr", "scan code", vec![], true),
        ("qr", "", vec![], false),
        ("qr", "bad\u{85}", vec![], false),
        ("qr", &"x".repeat(8192), vec![], true),
        ("qr", &"x".repeat(8193), vec![], false),
        ("qr", "v", fields(), false),
        (
            "redirect",
            "https://elsewhere.example/path?q=ok",
            vec![],
            true,
        ),
        ("redirect", "https://elsewhere.example", fields(), false),
        ("redirect", "http://outside.example", vec![], false),
        ("redirect", "https://a.example/%4A", vec![], true),
        ("redirect", "https://a.example/%xx", vec![], false),
        ("redirect", "https://a.example/%4g", vec![], false),
        ("redirect", "https://a.example/%g4", vec![], false),
        ("redirect", "https://a.example/%4", vec![], false),
        ("redirect", "https://a.example/%", vec![], false),
        ("redirect", "https://1.example/", vec![], true),
        ("redirect", "https://a1.b2/", vec![], true),
        ("redirect", "https://0xzf.0xzf/", vec![], true),
        ("redirect", "https://a.example/a b", vec![], false),
        ("redirect", "https://a.example/a\\b", vec![], false),
        ("redirect", "https://a.example/a\u{7f}b", vec![], false),
        ("redirect", "https://a.example/#host", vec![], false),
        ("redirect", "https://a.example:65535/", vec![], true),
        ("redirect", "https://a.example:0/", vec![], false),
        ("redirect", "https://[::1]:0/", vec![], false),
        ("redirect", "https://a.example:+1/", vec![], false),
        ("redirect", "https://a.example:/", vec![], false),
        ("redirect", "https://user@a.example/", vec![], false),
        ("redirect", "https://u:p@a.example/", vec![], false),
        ("redirect", "https://a.example:80@b.example/", vec![], false),
        ("redirect", "https://[::1]@a.example/", vec![], false),
        ("redirect", "https://[::1%25x]/", vec![], false),
        ("redirect", "https://a%2eexample/", vec![], false),
        ("redirect", "https://1.2.3/", vec![], false),
        ("redirect", "https://0x7f.1/", vec![], false),
        ("redirect", "https://2130706433/", vec![], false),
        ("redirect", "https://[::1]/pay", vec![], true),
        (
            "redirect",
            &format!("https://a/{}", "x".repeat(8182)),
            vec![],
            true,
        ),
        (
            "redirect",
            &format!("https://a/{}", "x".repeat(8183)),
            vec![],
            false,
        ),
        (
            "form_post",
            "https://API.Example.com:443/path?q=x",
            fields(),
            true,
        ),
        (
            "form_post",
            "https://api.example.com.other/path",
            fields(),
            false,
        ),
        ("form_post", "https://api.example.com", vec![], false),
        (
            "form_post",
            "https://api.example.com",
            vec![attr("", "v")],
            false,
        ),
        (
            "form_post",
            "https://api.example.com",
            vec![attr("n\n", "v")],
            false,
        ),
        (
            "form_post",
            "https://api.example.com",
            vec![attr(&"x".repeat(129), "")],
            false,
        ),
        (
            "form_post",
            "https://api.example.com",
            vec![attr(&"x".repeat(128), &"x".repeat(32640))],
            true,
        ),
        (
            "form_post",
            "https://api.example.com",
            vec![attr(&"x".repeat(128), &"x".repeat(32641))],
            false,
        ),
        (
            "form_post",
            "https://api.example.com",
            vec![attr("n", ""); 64],
            true,
        ),
        (
            "form_post",
            "https://api.example.com",
            vec![attr("n", ""); 65],
            false,
        ),
    ] {
        p.instruction = Some(instruction(kind, value, fields));
        assert_eq!(
            rules.check(p.clone(), extra(None)).err(),
            (!valid).then_some("output_instruction"),
            "{kind}"
        );
    }
    rules
        .options
        .development_hosts
        .insert("dev.local:9001".into());
    for (url, valid) in [
        ("http://dev.local:9001/x", true),
        ("http://dev.local/x", false),
        ("http://dev.local:9002", false),
    ] {
        p.instruction = Some(instruction("redirect", url, vec![]));
        assert_eq!(
            rules.check(p.clone(), extra(None)).err(),
            (!valid).then_some("output_instruction")
        );
    }
    p.instruction = Some(qr());
    for (t, valid) in [
        (at(NOW, NANO), false),
        (at(NOW, NANO + 1), true),
        (at(NOW + 604800, NANO), true),
        (at(NOW + 604800, NANO + 1), false),
        (at(NOW + 1, 1000000000), false),
    ] {
        p.expires_at = Some(t);
        assert_eq!(
            rules.check(p.clone(), extra(None)).err(),
            (!valid).then_some("output_time")
        );
    }
    p.expires_at = Some(at(NOW + 1, 0));
    p.instruction = None;
    rules.reject(p.clone(), "output_time");
    p.status = "paid".into();
    p.instruction = Some(qr());
    rules.reject(p.clone(), "output_instruction");
    p.instruction = None;
    rules.reject(p, "output_time");
}

#[test]
fn form_targets_and_fields_are_checked_one_by_one() {
    use plugin_package::Endpoint;
    let mut rules = Rules::new();
    rules.input = create(order());
    let mut p = result("pending");
    let mut check = |rules: &Rules, value: &str, fields: Vec<Attribute>, valid: bool| {
        p.instruction = Some(instruction("form_post", value, fields));
        assert_eq!(
            rules.check(p.clone(), extra(None)).err(),
            (!valid).then_some("output_instruction"),
            "{value}"
        );
    };
    let one = || vec![attr("a", "1")];
    // One valid field does not excuse another.
    check(
        &rules,
        "https://api.example.com",
        vec![attr("a", "1"), attr("", "2")],
        false,
    );
    // A target without a valid host is not a target.
    for value in [
        "",
        "javascript:alert(1)",
        "https://user@api.example.com/",
        "http://api.example.com/",
        "https:///api.example.com",
    ] {
        check(&rules, value, one(), false);
    }
    // Any endpoint is a target. One that does not resolve for this operation is none.
    rules.manifest().endpoints.insert(
        "other".into(),
        Endpoint::Fixed {
            fixed: "https://pay.example.net/x".into(),
        },
    );
    rules.manifest().endpoints.insert(
        "broken".into(),
        Endpoint::Config {
            config: "absent".into(),
            hosts: vec!["broken.example".into()],
        },
    );
    check(&rules, "https://api.example.com/", one(), true);
    check(&rules, "https://pay.example.net/y", one(), true);
    check(&rules, "https://broken.example/", one(), false);
    check(&rules, "https://unrelated.example/", one(), false);
}

#[test]
fn state_writes_deliver_exact_bytes_only_to_declared_operations() {
    let mut rules = Rules::new();
    let mut e = extra(Some("provider.code"));
    e.state = Some(vec![]);
    assert_eq!(
        rules.check(result("unknown"), e.clone()).unwrap_err(),
        "output_structure"
    );
    rules.manifest().state = Some(plugin_package::State {
        schema: 1,
        write: vec!["close_payment".into()],
    });
    let mut o = order();
    o.state = Some(vec![42]);
    assert_eq!(Input::ClosePayment(o).check_payment(&rules.state), Ok(()));
    for i in [create(order()), query()] {
        rules.input = i;
        assert_eq!(
            rules.check(result("unknown"), e.clone()).unwrap_err(),
            "output_structure"
        );
    }
    rules.input = Input::ClosePayment(order());
    for len in [0, 4096, 4097] {
        e.state = Some(vec![42; len]);
        let r = rules.check(result("unknown"), e.clone());
        if len > 4096 {
            assert_eq!(r.unwrap_err(), "output_structure");
        } else {
            let out = r.unwrap();
            assert_eq!(out.state, e.state);
            assert_eq!(out.code, e.code);
        }
    }
}

struct ConfigEnv(BTreeMap<String, String>);
impl Environment for ConfigEnv {
    fn config(&self, _: &Cancellation) -> BTreeMap<String, String> {
        self.0.clone()
    }
    fn now(&self, _: std::time::Instant, _: &Cancellation) -> anyhow::Result<(i64, u32)> {
        Ok((NOW, NANO))
    }
}

/// Orders expire ten seconds after they can last be paid.
fn expiring() -> Rules {
    let mut rules = Rules::new();
    rules.manifest().config.insert(
        "unpaid_timeout_seconds".into(),
        serde_json::from_value(json!({"type":"integer","required":false,"min":0,"max":100}))
            .unwrap(),
    );
    rules.state.env = Arc::new(ConfigEnv(BTreeMap::from([(
        "unpaid_timeout_seconds".into(),
        "10".into(),
    )])));
    rules.state.prepare(false).unwrap();
    rules
}

#[test]
fn inferred_close_requires_query_capability_deadline_and_no_payment_evidence() {
    let mut rules = expiring();
    let code = || extra(Some("timeout_inferred_close"));
    let mut p = result("closed");
    p.upstream_id = None;
    let mut o = order();
    o.pay_before = Some(at(NOW - 10, NANO));
    rules.input = Input::QueryPayment(o.clone());
    assert_eq!(rules.check(p.clone(), code()).unwrap_err(), "output_code");
    rules
        .manifest()
        .requires
        .push("query.inferred-close@1".into());
    for (t, valid) in [
        (None, false),
        (Some(at(NOW - 9, NANO)), false),
        (Some(at(NOW - 10, NANO + 1)), false),
        (Some(at(NOW - 10, NANO)), true),
        (Some(at(NOW - 11, NANO)), true),
    ] {
        o.pay_before = t;
        rules.input = Input::QueryPayment(o.clone());
        for lazy in [Some(true), None] {
            rules.manifest().lazy_create = lazy;
            assert_eq!(
                rules.check(p.clone(), code()).err(),
                (!valid).then_some("output_code")
            );
        }
    }
    for i in [create(o.clone()), Input::ClosePayment(o.clone())] {
        rules.input = i;
        assert_eq!(rules.check(p.clone(), code()).unwrap_err(), "output_code");
    }
    // Only an inferred close may lack the upstream id.
    rules.input = Input::QueryPayment(o.clone());
    rules.reject(p.clone(), "output_identity");
    let mut open = p.clone();
    open.status = "unknown".into();
    assert_eq!(rules.check(open, code()).unwrap_err(), "output_identity");
    rules.input = Input::QueryPayment(o);
    // A lazily created order without one has no other way to close, even after it expired.
    rules.manifest().lazy_create = Some(true);
    rules
        .manifest()
        .requires
        .push("create.late-upstream-id@1".into());
    assert!(rules.check(p.clone(), code()).is_ok());
    for status in ["closed", "failed"] {
        let mut plain = p.clone();
        plain.status = status.into();
        rules.reject(plain.clone(), "output_identity");
        plain.upstream_id = Some("up".into());
        rules.accept(plain);
    }
    let mut failed = p.clone();
    failed.status = "failed".into();
    assert_eq!(rules.check(failed, code()).unwrap_err(), "output_identity");
    rules.manifest().lazy_create = None;
    rules.manifest().requires.pop();
    for field in ["fee", "paid_at", "instruction"] {
        let mut bad = p.clone();
        match field {
            "fee" => bad.movements.push(movement("fee", "id", "1", "USD", false)),
            "paid_at" => bad.paid_at = Some(at(1, 0)),
            _ => bad.instruction = Some(qr()),
        }
        assert_eq!(rules.check(bad, code()).unwrap_err(), "output_status");
    }
    p.status = "unknown".into();
    p.upstream_id = Some("up".into());
    assert_eq!(rules.check(p.clone(), code()).unwrap_err(), "output_code");
    rules.state.env = Arc::new(ConfigEnv(BTreeMap::new()));
    rules.state.prepare(false).unwrap();
    p.status = "closed".into();
    assert_eq!(rules.check(p, code()).unwrap_err(), "output_code");
}

// Until it expires, an order that is closed or missing upstream can be created and paid there.
// No claim of the plugin moves that moment.
#[test]
fn lazily_created_orders_close_only_after_they_expire() {
    let mut rules = expiring();
    rules.manifest().requires.extend(
        [
            "create.late-upstream-id@1",
            "create.deferred@1",
            "query.inferred-close@1",
        ]
        .map(String::from),
    );
    rules.state.saw_wire_id = true;
    for (lazy, before, open) in [
        (None, None, false),
        (None, Some(at(NOW + 60, 0)), false),
        (Some(true), None, true),
        (Some(true), Some(at(NOW + 60, 0)), true),
        (Some(true), Some(at(NOW, NANO)), true),
        (Some(true), Some(at(NOW - 10, NANO + 1)), true),
        (Some(true), Some(at(NOW - 10, NANO)), false),
        (Some(true), Some(at(0, 0)), false),
    ] {
        rules.manifest().lazy_create = lazy;
        let mut o = order();
        o.pay_before = before;
        let mut known = o.clone();
        known.upstream_id = Some("up".into());
        for input in [
            create(o.clone()),
            Input::QueryPayment(o.clone()),
            Input::ClosePayment(o),
            Input::QueryPayment(known),
        ] {
            let needs_id = matches!(&input, Input::QueryPayment(o) if o.upstream_id.is_some());
            rules.input = input;
            for status in ["closed", "failed", "pending", "unknown"] {
                for id in [None, Some("up")] {
                    if needs_id && id.is_none() {
                        continue;
                    }
                    let mut p = result(status);
                    p.upstream_id = id.map(str::to_owned);
                    let unpaid = matches!(status, "closed" | "failed");
                    let want = if unpaid && lazy.is_some() && id.is_none() {
                        Some("output_identity")
                    } else if unpaid && open {
                        Some("output_status")
                    } else {
                        None
                    };
                    assert_eq!(
                        rules.check(p, extra(None)).err(),
                        want,
                        "{lazy:?} {before:?} {status} {id:?}"
                    );
                }
            }
        }
    }
    // Without the margin an order never expires.
    rules.state.env = Arc::new(ConfigEnv(BTreeMap::new()));
    rules.state.prepare(false).unwrap();
    let mut o = order();
    o.pay_before = Some(at(0, 0));
    rules.input = Input::QueryPayment(o);
    rules.reject(result("closed"), "output_status");
}

#[test]
fn offline_create_checks_original_claims_and_resolved_endpoint() {
    let mut rules = Rules::new();
    rules.input = create(order());
    rules.response = false;
    let mut p = result("pending");
    p.upstream_id = None;
    p.binding = "none".into();
    p.instruction = Some(instruction(
        "redirect",
        "https://api.example.com/checkout",
        vec![],
    ));
    rules.reject(p.clone(), "unsubstantiated_result");
    rules.manifest().offline_operations = Some(vec!["create_payment".into()]);
    rules.accept(p.clone());
    for field in [
        "status",
        "upstream",
        "reference",
        "movement",
        "binding",
        "no instruction",
        "qr",
        "redirect host",
        "form host",
    ] {
        let mut bad = p.clone();
        match field {
            "status" => bad.status = "closed".into(),
            "upstream" => bad.upstream_id = Some("up".into()),
            "reference" => bad.references.push(attr("x", "ref")),
            "movement" => bad.movements.push(charge("73")),
            "binding" => bad.binding = "order-id".into(),
            "no instruction" => bad.instruction = None,
            "qr" => bad.instruction = Some(qr()),
            "redirect host" => {
                bad.instruction.as_mut().unwrap().value = "https://other.example".into()
            }
            _ => {
                bad.instruction = Some(instruction(
                    "form_post",
                    "https://other.example",
                    vec![attr("x", "y")],
                ))
            }
        }
        rules.reject(bad, "unsubstantiated_result");
    }
    for input in [query(), Input::ClosePayment(order())] {
        rules.input = input;
        rules.reject(p.clone(), "unsubstantiated_result");
    }
    rules.input = create(order());
    rules.manifest().config.insert(
        "url".into(),
        serde_json::from_value(json!({"type":"base_url","required":true})).unwrap(),
    );
    rules.manifest().endpoints.insert(
        "api".into(),
        plugin_package::Endpoint::Config {
            config: "url".into(),
            hosts: vec!["api.example.com".into(), "other.example".into()],
        },
    );
    rules.state.env = Arc::new(ConfigEnv(BTreeMap::from([(
        "url".into(),
        "https://other.example/base".into(),
    )])));
    rules.state.prepare(false).unwrap();
    rules.reject(p.clone(), "unsubstantiated_result");
    p.instruction = Some(instruction(
        "form_post",
        "https://other.example:8443",
        vec![attr("x", "y")],
    ));
    rules.accept(p.clone());
    rules.state.env = Arc::new(ConfigEnv(BTreeMap::from([(
        "url".into(),
        "http://dev.local:8123/base".into(),
    )])));
    rules.state.prepare(false).unwrap();
    p.instruction.as_mut().unwrap().value = "http://dev.local:8123/checkout".into();
    rules.reject(p.clone(), "unsubstantiated_result");
    rules
        .options
        .development_hosts
        .insert("dev.local:8123".into());
    rules.accept(p);
}

#[test]
fn random_payment_invariants() {
    let rules = Rules::new();
    let mut seed = 0xfac012523_u64;
    let mut draw = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize % n
    };
    let mut accepted = [0; 6];
    let mut paid_with_movements = 0;
    let mut reversed_with_movements = 0;
    for _ in 0..8192 {
        let statuses = [
            "pending", "paid", "closed", "reversed", "failed", "unknown", "other",
        ];
        let index = draw(statuses.len());
        let mut p = result(statuses[index]);
        if draw(16) == 0 {
            p.money.amount = ["0", "01", "74"][draw(3)].into();
        }
        if draw(16) == 0 {
            p.money.currency = "EUR".into();
        }
        if draw(16) == 0 {
            p.order_id.push('x');
        }
        p.binding = ["reference", "order-id", "none", "upstream"][draw(4)].into();
        if draw(3) == 0 {
            p.paid_at = Some(at(42, 0));
        }
        if draw(5) == 0 {
            p.instruction = Some(instruction(
                ["qr", "redirect", "other"][draw(3)],
                "scan",
                vec![],
            ));
        }
        if draw(8) == 0 {
            p.facts.push(attr("x", "a"));
        }
        if draw(5) == 0 {
            p.upstream_id = None;
        }
        if draw(5) == 0 {
            p.references.push(attr(["x", "X"][draw(2)], "ref"));
        }
        for i in 0..draw(5) {
            let kind = ["refund", "reversal", "fee", "charge", "bad"][draw(5)];
            let amount = [1, 2, 70, 71, 72, 73, 74, 99][draw(8)];
            let currency = ["USD", "EUR", "bad"][draw(3)];
            p.movements.push(movement(
                kind,
                &i.to_string(),
                &amount.to_string(),
                currency,
                draw(2) == 1,
            ));
        }
        if index == 3 && draw(3) == 0 {
            let currency = ["USD", "EUR"][draw(2)];
            p.movements = vec![
                movement("charge", "c", "9", currency, true),
                movement("refund", "r", "9", currency, draw(4) > 0),
            ];
        }
        // Sample the equality surface as well as unrelated random amounts.
        if index == 1 && draw(3) == 0 {
            let refund = 1 + draw(1000);
            let offset = [0, 0, 1, 2][draw(4)];
            p.movements = vec![
                charge(&(73 + refund + offset).to_string()),
                movement("refund", "r", &refund.to_string(), "USD", true),
            ];
        }
        let Ok(c) = rules.check(p, extra(None)) else {
            continue;
        };
        let p = c.payment;
        accepted[index] += 1;
        for (kind, value) in [("status", &p.status), ("binding", &p.binding)] {
            assert!(Registry::values(kind).contains(value));
        }
        if let Some(i) = p.instruction {
            assert!(Registry::values("instruction").contains(&i.kind));
        }
        assert_eq!(p.money.amount, "73");
        assert_eq!(p.money.currency, "USD");
        let mut net = BTreeMap::from([("USD", 0_i64)]);
        let mut returned = false;
        for m in &p.movements {
            assert!(Registry::values("movement").contains(&m.kind));
            if matches!(p.status.as_str(), "closed" | "failed") {
                assert_eq!(m.kind, "fee");
            }
            assert!(p.status != "reversed" || m.kind != "charge" || m.final_);
            if m.final_ {
                let n = m.money.amount.parse::<i64>().unwrap();
                let sum = net.entry(&m.money.currency).or_default();
                match m.kind.as_str() {
                    "charge" => *sum += n,
                    "refund" | "reversal" => {
                        *sum -= n;
                        returned |= m.money.currency != "USD";
                    }
                    _ => (),
                }
            }
        }
        if p.status == "paid" && !p.movements.is_empty() {
            paid_with_movements += 1;
            assert_eq!(net["USD"], 73);
            assert!(!returned);
        }
        if p.status == "reversed" {
            assert!(net.values().all(|&n| n == 0));
            reversed_with_movements += usize::from(!p.movements.is_empty());
        }
    }
    assert!(accepted.iter().all(|&n| n > 0));
    assert!(paid_with_movements > 0 && reversed_with_movements > 0);
}

#[test]
fn response_binding_uses_the_configured_wire_mapping_and_prefix() {
    use crate::abi::v4::identifiers;
    let mut rules = Rules::new();
    let uuid = "00000000-0000-0000-0000-0000000000ab";
    for (mapping, digits) in [
        ("identity", uuid),
        ("strip_hyphens", "000000000000000000000000000000ab"),
        ("hex_upper", "000000000000000000000000000000AB"),
        ("base36", "000000000000000000000004R"),
        ("decimal", "000000000000000000000000000000000000171"),
    ] {
        let rule = plugin_package::Identifier {
            mapping: mapping.into(),
            charset: "token".into(),
            max_length: 80,
            prefix: Some("prefix".into()),
        };
        let config = BTreeMap::from([("prefix".into(), "P-".into())]);
        let wire = identifiers::wire(uuid, &rule, &config).unwrap();
        assert_eq!(wire, format!("P-{digits}"));
        for (body, expected) in [
            (format!("[{wire}]"), "order-id"),
            (format!("{uuid} {digits} x{wire} {wire}1"), "reference"),
        ] {
            rules.state.wire_id.clone_from(&wire);
            rules.state.saw_wire_id = false;
            rules.state.observe(body.as_bytes());
            assert_eq!(
                rules.accept(result("unknown")).binding,
                expected,
                "{mapping}"
            );
        }
    }
}

#[test]
fn sightings_read_every_representation_of_the_body() {
    use crate::abi::v4::identifiers::sighted;
    for (body, id, expected) in [
        // Text before, inside and after a string with escapes.
        (r#"{"no":"A1","msg":"line\nbreak"}"#, "A1", true),
        (r#"{"url":"https:\/\/x\/A1"}"#, "A1", true),
        (r#"{"msg":"line\nbreak","no":"A1"}"#, "A1", true),
        (r#"{"msg":"line\nbreak","no":"A10"}"#, "A1", false),
        // Visible prefixes may hold URL and JSON punctuation.
        ("no=a%41&x=1", "a%41", true),
        ("no=a%41&x=1", "aA", true),
        (r#"{"no":"a\"b"}"#, "a\"b", true),
        (r#"[a"b]"#, "a\"b", true),
        (r#"["x\ty"a"b]"#, "a\"b", true),
        ("", "A1", false),
    ] {
        assert_eq!(sighted(body.as_bytes(), id.as_bytes()), expected, "{body}");
    }
}

#[test]
fn order_state_input_cannot_exceed_4096_bytes() {
    let mut rules = Rules::new();
    rules.manifest().state = Some(plugin_package::State {
        schema: 1,
        write: vec!["close_payment".into()],
    });
    for n in [4096, 4097] {
        let mut order = order();
        order.state = Some(vec![0; n]);
        assert_eq!(
            Input::ClosePayment(order).check_payment(&rules.state),
            if n == 4096 {
                Ok(())
            } else {
                Err("input_state")
            }
        );
    }
}

#[test]
fn state_screening_matches_whole_values_within_one_fragment() {
    // Documents the verbatim-only contract: two fragments each hold half of the state.
    let state = b"abcdefghijklmnopqrstuvwx";
    let scan = crate::abi::v4::OrderStateScan::new(Some(state));
    assert!(!scan.matches(&state[..12]) && !scan.matches(&state[12..]));
}

#[test]
fn short_state_base64_windows_cover_every_determined_alignment() {
    use base64::prelude::*;
    let bytes = [
        0xfb, 0xff, 0x1f, 0x83, 0xfa, 0xb7, 0xd1, 0xfa, 0xad, 0xff, 0x4e, 0xc5, 0xfe, 0x7b, 0xf9,
    ];
    for len in 1..=bytes.len() {
        let state = &bytes[..len];
        let scan = crate::abi::v4::OrderStateScan::new(Some(state));
        assert!(!scan.matches(b""), "empty pattern for length {len}");
        for offset in 0..3 {
            let prefix = &[0x11, 0x22][..offset];
            for suffix in [b"".as_slice(), &[0x01, 0x89]] {
                let raw = [prefix, state, suffix].concat();
                for engine in [
                    BASE64_STANDARD,
                    BASE64_STANDARD_NO_PAD,
                    BASE64_URL_SAFE,
                    BASE64_URL_SAFE_NO_PAD,
                ] {
                    let blob = engine.encode(&raw);
                    // This fixture has no incidental match at the one undetermined alignment.
                    assert_eq!(
                        scan.matches(blob.as_bytes()),
                        (len, offset) != (1, 1),
                        "length {len}, offset {offset}, encoded {blob}"
                    );
                }
            }
        }
    }
}
