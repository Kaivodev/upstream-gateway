use super::*;

/// Return a package whose order ids start with the config value `left`, and refund ids with `right`.
fn prefixed() -> &'static Arc<Loaded> {
    static L: OnceLock<Arc<Loaded>> = OnceLock::new();
    L.get_or_init(|| {
        let mut m = policy_manifest(false);
        let rule = |prefix| {
            json!({"mapping":"identity","charset":"visible","max_length":100,"prefix":prefix})
        };
        m.identifiers =
            Some(serde_json::from_value(json!({"order":rule("left"),"refund":rule("right")})).unwrap());
        load(loaded().0, m, probe()).unwrap()
    })
}

fn bound(out: Execution) -> Refund {
    match out.result {
        Outcome::Completed(Completed::Refund { refund, .. }) => *refund,
        Outcome::Completed(Completed::Verify { events, .. }) => match events.into_iter().next() {
            Some(Event {
                body: EventBody::Refund(r),
                ..
            }) => r,
            _ => panic!("expected a refund event"),
        },
        _ => panic!("expected a refund"),
    }
}

// Each id has its own sighting, and one that could pass for the other has none.
#[test]
fn order_and_refund_ids_are_sighted_apart() {
    for ((left, order_id), (right, refund_id), text, order, refund) in [
        (("order", "-id"), ("ref", "-id"), "ok", false, false),
        (("order", "-id"), ("ref", "-id"), "order-id", true, false),
        (("order", "-id"), ("ref", "-id"), "ref-id", false, true),
        (("order", "-id"), ("ref", "-id"), "ref%2Did", false, true),
        (("order", "-id"), ("ref", "-id"), r#""ref-id""#, false, true),
        (
            ("order", "-id"),
            ("ref", "-id"),
            "order-id,ref-id",
            true,
            true,
        ),
        (
            ("order", "-id"),
            ("ref", "-id"),
            "ref-id,order-id",
            true,
            true,
        ),
        (
            ("order", "-id"),
            ("ref", "-id"),
            "order-idref-id",
            false,
            false,
        ),
        // One id is the start of the other.
        (("A", "1"), ("A", "10"), "A1", true, false),
        (("A", "1"), ("A", "10"), "A10", false, true),
        (("A", "1"), ("A", "10"), "A1 A10", true, true),
        (("A", "1"), ("A", "10"), "A10 A1", true, true),
        (("A", "10"), ("A", "1"), "A10", true, false),
        (("A", "10"), ("A", "1"), "A1", false, true),
        (("A", "10"), ("A", "1"), "A10 A1", true, true),
        // One id is the end of the other.
        (("B", "A1"), ("A", "1"), "BA1", true, false),
        (("B", "A1"), ("A", "1"), "A1", false, true),
        (("B", "A1"), ("A", "1"), "BA1&A1", true, true),
        (("A", "1"), ("B", "A1"), "BA1", false, true),
        (("A", "1"), ("B", "A1"), "A1&BA1", true, true),
        // A prefix ends where an id may start.
        (("P.", "A1"), ("A", "1"), "P.A1", false, false),
        (("P.", "A1"), ("A", "1"), "A1", false, false),
        (("P.", "A1"), ("A", "1"), "A1 P.A1", false, false),
        (("P%2E", "A1"), ("A", "1"), "P%2EA1", false, false),
        (("A", "1"), ("P.", "A1"), "P.A1", false, false),
        (("A", "1"), ("P.", "A1"), "A1", false, false),
        // The end of one is the start of the other.
        (("A.", "B"), ("B.", "C"), "A.B.C", false, false),
        (("A.", "B"), ("B.", "C"), "A.B B.C", false, false),
        (("A.", "B"), ("B", "C"), "A.B BC", true, true),
        (("A.", "B"), ("B", "C"), "A.BC", false, true),
        // Overlaps must agree throughout, in the form the text is searched.
        (("P.", "AB"), ("A", "C"), "P.AB AC", true, true),
        (("Q.%4", "1"), ("%4", "1"), "Q.%41", false, false),
        (("A", "-B"), ("B", "-C"), "A-B-C", false, false),
        (("A", "-B"), ("B", "-C"), "A-B B-C", true, true),
        (("P.", "A1"), ("Q.", "A1"), "P.A1", true, false),
        (("P.", "A1"), ("Q.", "A1"), "Q.A1", false, true),
        (("P.", "A1"), ("Q.", "A1"), "Q.A1 P.A1", true, true),
        // Text is searched raw and percent-decoded, so either id can sit in either form.
        (("A!.", "C"), ("%2E", "C"), "id=A!%2EC", false, false),
        (("X!.", "C"), ("X!%2E", "C"), "X!%2EC", false, false),
        (("%41.", "Q"), ("%25", "41"), "%2541.Q", false, false),
        // A percent escape is not a delimiter of the raw form unless it decodes to one.
        (("A.C.", "D"), ("2EC%2E", "D"), "A%2EC%2ED", true, false),
        (("P!.Q", "A"), ("%2E", "Q"), "P!%2EQ%41", true, false),
        (("O", "1"), ("%2E", "Q"), "%2EQ%2E", false, true),
        (("O", "1"), ("%2E", "Q"), "%%2EQ", false, true),
        (("O", "1"), ("AB%2E", "1"), "[AB%2E1]", false, true),
        // Decoded text has no escapes left.
        (("O", "1"), ("Q", "1"), "Q1%2541", false, true),
        (("O", "1"), ("4", "1"), "%2541", false, true),
        // The two are one number.
        (("A", "1"), ("A", "1"), "A1", false, false),
        (("P", "A1"), ("P", "A1"), "PA1", false, false),
    ] {
        let name = format!("{left}{order_id} {right}{refund_id} in {text}");
        let mut f = Fixture::default();
        f.set("mode", "callback-ok");
        f.set("left", left);
        f.set("right", right);
        let f = Arc::new(f);
        let mut i = verify_input(true);
        i.raw.body = text.into();
        i.order.as_mut().unwrap().order_id = order_id.into();
        i.refund.as_mut().unwrap().refund_id = refund_id.into();
        i.subject.wire_id = Some(format!("{left}{order_id}"));
        i.subject.wire_refund_id = Some(format!("{right}{refund_id}"));
        let mut s = State::new(prefixed(), f.clone(), Default::default(), &[]);
        Input::Verify(i.clone()).prepare(&mut s).unwrap();
        assert_eq!(
            (s.saw_wire_id, s.saw_wire_refund_id),
            (order, refund),
            "{name}"
        );
        let r = bound(execute(prefixed(), Input::Verify(i), f));
        let want = if refund { "refund-id" } else { "none" };
        assert_eq!(r.binding, want, "{name}");
        // The refund operations look for it in the response.
        for create in [true, false] {
            let mut f = Fixture {
                body: text.into(),
                ..Default::default()
            };
            f.set("mode", "transport-refund:done:late");
            f.set("left", left);
            f.set("right", right);
            let mut i = refund_query();
            i.order.order_id = order_id.into();
            i.refund_id = refund_id.into();
            let mut s = State::new(prefixed(), Arc::new(f), Default::default(), &[]);
            refund_input(i, create).prepare(&mut s).unwrap();
            s.observe(text.as_bytes());
            assert_eq!(s.saw_wire_refund_id, refund, "{name}");
        }
    }
}

// Without a refund id, nothing can pass for the order id.
#[test]
fn order_ids_with_delimiters_are_sighted_without_a_refund() {
    for left in ["A..", "A.", "..", ".", "A.%2E", "%41"] {
        let order_id = "B";
        let mut f = Fixture::default();
        f.set("mode", "callback-ok");
        f.set("left", left);
        f.set("right", "R");
        let mut i = verify_input(false);
        let wire = format!("{left}{order_id}");
        i.raw.body = format!("[{wire}]").into();
        i.order.as_mut().unwrap().order_id = order_id.into();
        i.subject.wire_id = Some(wire.clone());
        let mut s = State::new(prefixed(), Arc::new(f), Default::default(), &[]);
        Input::Verify(i).prepare(&mut s).unwrap();
        assert!(s.saw_wire_id, "{wire}");
    }
}

// Every pair of short ids agrees with an overlay of the two, in both forms the text is searched in.
#[test]
fn confusable_ids_match_an_overlay_of_their_forms() {
    use crate::abi::v4::identifiers::confusable;
    let token = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
    let decoded = |s: &[u8]| {
        let mut out = vec![];
        let mut i = 0;
        while i < s.len() {
            match (s[i], s.get(i + 1..i + 3)) {
                (b'%', Some(hex)) if hex.iter().all(u8::is_ascii_hexdigit) => {
                    out.push(u8::from_str_radix(std::str::from_utf8(hex).unwrap(), 16).unwrap());
                    i += 3;
                }
                (b, _) => {
                    out.push(b);
                    i += 1;
                }
            }
        }
        out
    };
    // Lay `y` over `x` at each offset; both must agree and be delimited in the result.
    let overlay = |x: &[u8], y: &[u8]| {
        (-(y.len() as isize)..=x.len() as isize).any(|k| {
            let lo = k.min(0);
            let mut text = vec![None; ((x.len() as isize).max(k + y.len() as isize) - lo) as usize];
            let mut agree = true;
            for (at, s) in [(0, x), (k, y)] {
                for (i, b) in s.iter().enumerate() {
                    let cell = &mut text[(at + i as isize - lo) as usize];
                    agree &= cell.is_none_or(|c| c == *b);
                    *cell = Some(*b);
                }
            }
            let free = |p: isize| {
                p < 0
                    || text
                        .get(p as usize)
                        .is_none_or(|c| c.is_none_or(|c| !token(c)))
            };
            let overlap = k < x.len() as isize && k + y.len() as isize > 0;
            agree
                && overlap
                && [(0, x.len()), (k, y.len())]
                    .iter()
                    .all(|(at, len)| free(at - 1 - lo) && free(at + *len as isize - lo))
        })
    };
    // Every id of up to `n` pieces.
    let ids = |pieces: &[&str], n| {
        let mut ids = vec![vec![]];
        let mut last = vec![vec![]];
        for _ in 0..n {
            last = last
                .iter()
                .flat_map(|p: &Vec<u8>| pieces.iter().map(move |c| [&p[..], c.as_bytes()].concat()))
                .collect();
            ids.extend(last.clone());
        }
        ids
    };
    let bytes = ["A", ".", "-", "%", "4", "1"];
    let escapes = [
        "A", "!", ".", "+", "A!", "!B", "%", "41", "%41", "%2E", "%2e", "%2B", "%25", "%2541",
    ];
    for ids in [ids(&bytes, 3), ids(&escapes, 2)] {
        for a in &ids {
            for b in &ids {
                let forms = |s: &[u8]| [s.to_vec(), decoded(s)];
                let want = !a.is_empty()
                    && !b.is_empty()
                    && forms(a)
                        .iter()
                        .any(|x| forms(b).iter().any(|y| overlay(x, y)));
                let name = (String::from_utf8_lossy(a), String::from_utf8_lossy(b));
                assert_eq!(confusable(a, b), want, "{name:?}");
            }
        }
    }
}

#[test]
fn refund_bindings_are_only_lowered() {
    let mut s = state_rules();
    let input = Input::Verify(verify_input(true));
    let Input::Verify(i) = &input else {
        unreachable!()
    };
    let known = {
        let mut i = i.clone();
        i.refund.as_mut().unwrap().upstream_refund_id = Some("known".into());
        Input::Verify(i)
    };
    for (claim, saw, upstream, want) in [
        ("refund-id", true, false, "refund-id"),
        ("refund-id", true, true, "refund-id"),
        ("refund-id", false, false, "none"),
        ("refund-id", false, true, "reference"),
        ("reference", true, false, "none"),
        ("reference", true, true, "reference"),
        ("reference", false, false, "none"),
        ("reference", false, true, "reference"),
        ("none", true, true, "none"),
        ("none", false, true, "none"),
        ("none", false, false, "none"),
    ] {
        s.saw_wire_refund_id = saw;
        s.saw_wire_id = !saw;
        for status in Registry::values("refund_status") {
            let make = || Refund {
                status: status.clone(),
                binding: claim.into(),
                upstream_refund_id: upstream.then(|| "known".into()),
                ..refund()
            };
            for create in [true, false] {
                let input = refund_input(refund_query(), create);
                let Ok(Completed::Refund { refund, .. }) =
                    results::refund(&input, &s, make(), extra())
                else {
                    panic!("expected a refund")
                };
                assert_eq!((&*refund.binding, &refund.status), (want, status));
            }
            let mut e = event();
            e.body = EventBody::Refund(make());
            let events = vec![e];
            let v = Verified { events, ack: ack() };
            let input = if upstream { &known } else { &input };
            let out = callbacks::verify(input, &s, &Options::production("payment"), v);
            let Ok(Completed::Verify { events, .. }) = out else {
                panic!("expected an event")
            };
            let EventBody::Refund(r) = &events[0].body else {
                panic!("expected a refund event")
            };
            assert_eq!((&*r.binding, &r.status), (want, status));
        }
    }
    for claim in ["order-id", "", "Refund-id", "refund_id"] {
        for create in [true, false] {
            let r = Refund {
                binding: claim.into(),
                ..refund()
            };
            let out = results::refund(&refund_input(refund_query(), create), &s, r, extra());
            assert_eq!(out.err(), Some("output_structure"), "{claim}");
        }
    }
}

// The known upstream refund id of a callback is compared like that of a query.
#[test]
fn refund_events_repeat_a_known_upstream_id() {
    let s = state_rules();
    for (known, given, ok) in [
        (None, None, true),
        (None, Some("fresh"), true),
        (Some("known"), Some("known"), true),
        (Some("known"), Some("knowo"), false),
        (Some("known"), None, false),
    ] {
        let mut i = verify_input(true);
        i.refund.as_mut().unwrap().upstream_refund_id = known.map(String::from);
        let mut e = event();
        e.body = EventBody::Refund(Refund {
            upstream_refund_id: given.map(String::from),
            ..refund()
        });
        let v = Verified {
            events: vec![e],
            ack: ack(),
        };
        let out = callbacks::verify(&Input::Verify(i), &s, &Options::production("payment"), v);
        assert_eq!(out.err(), (!ok).then_some("output_identity"));
    }
}

// What the owner or the request wrote, headers, and failed responses say nothing about a refund.
#[test]
fn refund_sightings_come_from_the_same_places_as_order_sightings() {
    for create in [true, false] {
        for (statuses, body, header, want) in [
            (vec![200], "ref-id", "", "refund-id"),
            (vec![299], "ref-id", "", "refund-id"),
            (vec![200], "order-id", "", "reference"),
            (vec![200], "up", "ref-id", "reference"),
            (vec![400], "ref-id", "", "reference"),
            (vec![404], "ref-id", "", "reference"),
            (vec![500], "ref-id", "", "reference"),
            (vec![404, 200], "ref-id", "", "refund-id"),
            (vec![200, 404], "ref-id", "", "refund-id"),
            (vec![404, 404, 404, 404], "ref-id", "", "reference"),
        ] {
            let mut f = Fixture {
                body: body.into(),
                headers: vec![("x-refund".into(), vec![header.as_bytes().to_vec()])],
                first: statuses.clone(),
                ..Default::default()
            };
            let mode = format!("transport-refund:upstream:{}", statuses.len());
            f.set("mode", &mode);
            let f = Arc::new(f);
            let out = execute(
                policy(false),
                refund_input(refund_query(), create),
                f.clone(),
            );
            assert!(f.wire.lock().unwrap()[0].url.ends_with("/ref-id"));
            let r = bound(out);
            assert_eq!(r.binding, want, "{statuses:?} {body}");
            assert_eq!(r.status, "succeeded");
        }
        for claim in ["reference", "none"] {
            let mut f = Fixture {
                body: b"ref-id".into(),
                ..Default::default()
            };
            f.set("mode", &format!("transport-refund:{claim}:late"));
            let input = refund_input(refund_query(), create);
            assert_eq!(
                bound(execute(policy(false), input, Arc::new(f))).binding,
                "none"
            );
        }
    }
    for (field, upstream, want) in [
        ("nothing", false, "none"),
        ("nothing", true, "reference"),
        ("query", false, "refund-id"),
        ("body", true, "refund-id"),
        ("order in body", true, "reference"),
        ("header", true, "reference"),
        ("path", true, "reference"),
        ("subject", true, "reference"),
        ("source", true, "reference"),
    ] {
        let mut i = verify_input(true);
        let id = || "ref-id".to_string();
        i.refund.as_mut().unwrap().upstream_refund_id = upstream.then(|| "up".into());
        match field {
            "query" => i.raw.raw_query = b"r=ref%2Did".into(),
            "body" => i.raw.body = b"{\"id\":\"ref-id\"}".into(),
            "order in body" => i.raw.body = b"order-id".into(),
            "header" => i.raw.headers.push(("x-receipt".into(), vec![id()])),
            "path" => i.raw.path_suffix = id(),
            "subject" => i.subject.reference = Some(id()),
            "source" => i.raw.source_ip = Some("1.2.3.4".into()),
            _ => (),
        }
        let l = policy(field == "path");
        let r = bound(execute(l, Input::Verify(i), fixture("callback-ok")));
        assert_eq!(r.binding, want, "{field}");
    }
    // A refund id in a notification about the order does not bind the order.
    let mut i = verify_input(false);
    i.raw.body = b"ref-id".into();
    let out = execute(policy(false), Input::Verify(i), fixture("callback-ok"));
    let Outcome::Completed(Completed::Verify { events, .. }) = out.result else {
        panic!("expected an event")
    };
    assert!(matches!(&events[0].body, EventBody::Payment(p) if p.binding == "reference"));
}

// The compile-time `Copy` guard keeps text out of the scalar lists; this checks the scan itself.
#[test]
fn every_text_of_a_refund_or_callback_value_is_scanned() {
    use crate::abi::v4::{measure::Measure, scan::Scanner};
    let s = "S3cret-credential-0123456789".to_string();
    let mut scan = Scanner::default();
    scan.add(s.as_bytes());
    let leaks = |m: &dyn Measure| m.leaks(&scan);
    let text = || s.clone();
    assert!(leaks(&Failure::Rejected(text())));
    assert!(leaks(&Failure::Unknown(text())) && leaks(&Failure::Failed(text())));
    assert!(leaks(&Extra {
        code: None,
        state: Some(text().into_bytes())
    }));
    assert!(leaks(&Extra {
        code: Some(text()),
        state: None
    }));
    let refunds: [fn(&mut Refund, String); 5] = [
        |r, t| {
            r.facts.push(Attribute {
                name: "x".into(),
                value: t,
            })
        },
        |r, t| r.binding = t,
        |r, t| r.upstream_refund_id = Some(t),
        |r, t| r.status = t,
        |r, t| r.refund_id = t,
    ];
    for (n, set) in refunds.iter().enumerate() {
        let mut r = refund();
        set(&mut r, text());
        assert!(leaks(&r), "refund {n}");
    }
    let inputs: [fn(&mut callback::Input, String); 6] = [
        |i, t| i.refund.as_mut().unwrap().wire_refund_id = t,
        |i, t| i.refund.as_mut().unwrap().upstream_refund_id = Some(t),
        |i, t| i.subject.reference = Some(t),
        |i, t| i.subject.wire_refund_id = Some(t),
        |i, t| i.raw.path_suffix = t,
        |i, t| i.raw.body = t.into_bytes(),
    ];
    for (n, set) in inputs.iter().enumerate() {
        let mut i = verify_input(true);
        set(&mut i, text());
        assert!(leaks(&i), "input {n}");
    }
    let ack = || Ack {
        name: text(),
        fields: vec![],
    };
    assert!(leaks(&Verified {
        events: vec![],
        ack: ack()
    }));
    assert!(leaks(&Routing {
        subjects: vec![],
        ack: Some(ack())
    }));
    let mut e = event();
    e.event_id = text();
    assert!(leaks(&e));
    let mut e = event();
    e.body = EventBody::Refund(Refund {
        binding: text(),
        ..refund()
    });
    assert!(leaks(&e));
}
