use super::gate::CapturedSet;
use super::*;

pub(super) fn record(
    mut r: recipe::Recipe,
    mut shapes: BTreeMap<String, Value>,
    package: &RolePackage,
    peer: SocketAddr,
    dest: gate::Destination,
    diag: &mut Diagnosis,
) -> Result<()> {
    let RolePackage {
        admitted,
        host,
        loaded,
        ..
    } = package;
    let inventory = Replay::recording_inventory();
    let mut capture = || -> Result<_> {
        let needs_control = r.needs_credential_reply()
            || r.scenarios.iter().any(|s| {
                s.actions
                    .iter()
                    .any(|a| matches!(a, Action::Control { .. }))
            });
        let token = std::env::var("UPSTREAM_SIM_CONTROL_TOKEN")
            .ok()
            .filter(|v| !v.is_empty())
            .map(Zeroizing::new);
        ensure!(!needs_control || token.is_some());
        if let Some(t) = &token {
            inventory.protect(t.as_bytes())?;
        }
        let token = token.as_ref().map(|s| s.as_str());
        let control_guard = Arc::new(plugin_host::abi::v4::OrderStateScan::new(
            token.map(str::as_bytes),
        ));
        let protect = |s: &str| {
            if s.trim_ascii().starts_with("-----BEGIN PUBLIC KEY-----") {
                credentials::protect_public_key(s, &|bytes| inventory.protect(bytes))
            } else {
                inventory.credential(s)
            }
        };
        let disjoint = |value: &[u8]| inventory.disjoint_identity(value);
        diag.check = "credentials";
        let (keys, specs) = credentials::acquire(
            &mut r,
            &mut shapes,
            admitted.manifest(),
            peer,
            token,
            &protect,
            &disjoint,
        )
        .inspect_err(|e| diag.observe(e))?;
        r.check_declared_values(&disjoint, diag)?;
        for bytes in &r.documents {
            inventory.check("recipe", bytes).inspect_err(|_| {
                // Attribute a protected config value after the existing whole-document check.
                let unsafe_config = |config: &BTreeMap<String, String>| {
                    !config.is_empty()
                        && inventory
                            .check("recipe", &canonical(&json!(config)))
                            .is_err()
                };
                if unsafe_config(&r.config) {
                    *diag = Diagnosis::global("config");
                } else if let Some(i) = r.scenarios.iter().position(|s| unsafe_config(&s.config)) {
                    *diag = Diagnosis {
                        scenario: Some(i),
                        ..Diagnosis::global("config")
                    };
                }
            })?;
        }
        let args = canonical(&json!({"arguments":std::env::args().skip(1).collect::<Vec<_>>()}));
        inventory.check("arguments", &args)?;
        let keys = Arc::new(keys);
        let callback_keys = keys.clone();
        let callback_inventory = inventory.clone();
        *diag = Diagnosis::global("callback");
        let listener = callbacks::Listener::bind(&r, &shapes, move |raw, spec, negative| {
            inbound::project(
                raw,
                spec,
                &callback_keys,
                &|v| callback_inventory.protect(v),
                &[],
                negative,
            )
        })?;
        let mut set = Fixtures::new();
        let mut first_shape_failure = None;
        let mut positions = BTreeMap::new();
        let mut bytes_used = 0;
        let mut states = OrderStates::default();
        let mut delivery: Option<callbacks::Received> = None;
        let content_routing = admitted
            .manifest()
            .callback
            .as_ref()
            .is_some_and(|c| c.routing == "content");
        let mut routed = None;
        let mut previous: Option<Value> = None;
        for (index, s) in r.scenarios.iter().enumerate() {
            *diag = Diagnosis {
                scenario: Some(index),
                ..Diagnosis::global("config")
            };
            let config = r.scenario_config(s, admitted.manifest())?;
            let origins = r
                .endpoints
                .keys()
                .map(|name| {
                    let ep = &admitted.manifest().endpoints[name];
                    let base = match ep {
                        plugin_package::Endpoint::Fixed { fixed } => fixed,
                        plugin_package::Endpoint::Config { config: key, .. } => {
                            config.get(key).context("endpoint")?
                        }
                    };
                    let (scheme, tail) = base.split_once("://").context("endpoint")?;
                    Ok(format!(
                        "{scheme}://{}",
                        tail.split('/').next().context("endpoint")?
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            let mut capture_scenario = || -> Result<()> {
                let terminal = s
                    .actions
                    .iter()
                    .rposition(|a| {
                        matches!(
                            a,
                            Action::Run { .. } | Action::Route { .. } | Action::Verify { .. }
                        )
                    })
                    .context("operation")?;
                for (action_index, action) in s.actions.iter().enumerate() {
                    *diag = Diagnosis::at(
                        index,
                        action_index,
                        match action {
                            Action::Control { .. } => "control",
                            Action::Cashier { .. } => "cashier",
                            Action::Wait { .. } | Action::Route { .. } | Action::Verify { .. } => {
                                "callback"
                            }
                            Action::Run { .. } => "capture",
                        },
                    );
                    let mut slots = Vec::new();
                    let mut witnesses = Vec::new();
                    let mut hashes = BTreeMap::new();
                    let mut callback_wire = None;
                    let (op, mut input, shape, expect) = match action {
                        Action::Control { control: c } => {
                            http::driver(
                                peer,
                                &c.method,
                                &c.path,
                                token,
                                &listener.control_body(c.json.as_ref()),
                            )?;
                            continue;
                        }
                        Action::Cashier { cashier: c } => {
                            let prev = previous.as_ref().context("prior response")?;
                            let url = prev
                                .pointer(&c.pointer)
                                .and_then(Value::as_str)
                                .context("cashier")?;
                            let mut peers = origins.clone();
                            peers.push(format!("http://{peer}"));
                            let (_, path) = http::target(url, &peers)?;
                            ensure!(!control_guard.matches(path.as_bytes()));
                            http::driver(peer, &c.method, path, None, &[])?;
                            continue;
                        }
                        Action::Wait { wait_callback: w } => {
                            let received = listener.wait(&w.path)?;
                            delivery = Some(received);
                            routed = None;
                            continue;
                        }
                        Action::Route { expect, .. } => {
                            let packet = delivery.as_ref().context("callback")?;
                            slots = packet.projected.slots.clone();
                            witnesses = packet.projected.witnesses.clone();
                            hashes = packet.projected.sanitized_hashes.clone();
                            callback_wire = Some(packet.projected.wire.clone());
                            ("route_callback", packet.raw.clone(), None, expect)
                        }
                        Action::Verify { verify, expect } => {
                            let packet = delivery.take().context("callback")?;
                            let i =
                                packet.verify(verify.clone(), routed.take(), content_routing)?;
                            slots = packet.projected.slots;
                            witnesses = packet.projected.witnesses;
                            hashes = packet.projected.sanitized_hashes;
                            callback_wire = Some(packet.projected.wire);
                            ("verify_callback", i, None, expect)
                        }
                        Action::Run {
                            run,
                            input,
                            response_shape,
                            expect,
                        } => (run.as_str(), input.clone(), response_shape.as_ref(), expect),
                    };
                    if let Some(url) = input["callback_url"].as_str() {
                        diag.check = "callback";
                        input["callback_url"] = listener
                            .register(
                                url,
                                input["order"]["order_id"].as_str().context("order")?,
                                input["refund_id"].as_str(),
                                content_routing,
                            )?
                            .into();
                    }
                    diag.check = "capture";
                    let order_id = states.prepare(&mut input)?;
                    let now = match &s.clock {
                        Some(t) => plugin_host::time::parse(t).context("clock")?,
                        None => plugin_host::environment::SystemEnvironment
                            .now(std::time::Instant::now(), &Default::default())?,
                    };
                    let mut seed = [0; 32];
                    if let Some(text) = &s.random_seed {
                        seed.copy_from_slice(&BASE64_STANDARD.decode(text)?);
                    } else {
                        getrandom::fill(&mut seed).map_err(|_| anyhow!("entropy"))?;
                    }
                    let obs = inventory.operation();
                    let render = obs.clone();
                    let live = Arc::new(transport::Live {
                        control_guard: control_guard.clone(),
                        peer,
                        origins: origins.clone(),
                        http: !op.ends_with("_callback"),
                        keys: if op == "route_callback" {
                            Arc::default()
                        } else {
                            keys.clone()
                        },
                        config: config.clone(),
                        time: now,
                        random: Mutex::new(plugin_host::replay::SeedStream::new(seed)),
                        render: Box::new(move |t| render.template(t)),
                        exchanges: Mutex::default(),
                        failed: Mutex::default(),
                    });
                    let projection = obs.run(host, loaded, op, &input, live.clone())?;
                    ensure!(!*live.failed.lock().unwrap());
                    let mut xs = std::mem::take(&mut *live.exchanges.lock().unwrap());
                    drop(live);
                    let actual = &projection["expected"];
                    ensure!(
                        actual["code"] != "transport_error"
                            || xs.last().is_some_and(|x| x["error"] == "transport")
                    );
                    if let Some(check) = expect.mismatch(actual, &input) {
                        diag.check = check;
                        bail!("classification");
                    }
                    diag.check = "shape";
                    let responses = xs
                        .iter_mut()
                        .filter_map(|x| x.get_mut("response"))
                        .collect::<Vec<_>>();
                    if !responses.is_empty() {
                        let shape = recipe::resolve(shape.ok_or(UnresolvedSlot)?, &shapes)?;
                        let response_array = shape.is_array();
                        let shapes = shape
                            .as_array()
                            .map_or_else(|| vec![shape], |v| v.iter().collect());
                        ensure!(responses.len() == shapes.len(), UnresolvedSlot);
                        for (n, (resp, spec)) in responses.into_iter().zip(shapes).enumerate() {
                            let original_body = resp["body"].clone();
                            let wire = inbound::template(spec);
                            let mismatch = if spec.get("wire").is_some() {
                                // Validate transport framing against the captured body length.
                                // An implicit recording length cannot describe a regenerated body.
                                let original_headers = resp["headers"].clone();
                                let mut headers = serde_json::from_value(original_headers.clone())?;
                                framing(
                                    &mut headers,
                                    BASE64_STANDARD
                                        .decode(resp["body"].as_str().context("body")?)?
                                        .len(),
                                    wire["headers"].as_object().context("headers")?,
                                )?;
                                resp["headers"] = json!(headers);
                                let prior = witnesses
                                    .iter()
                                    .map(|w| w.encoded.to_vec())
                                    .collect::<Vec<_>>();
                                let (matched, p) = inbound::project(
                                    resp,
                                    spec,
                                    &keys,
                                    &|v| inventory.protect(v),
                                    &prior,
                                    expect.category != "completed",
                                )
                                .map_err(|e| {
                                    located(
                                        e,
                                        index,
                                        action_index,
                                        ShapeSite::Response {
                                            index: n,
                                            array: response_array,
                                        },
                                    )
                                })?;
                                for (old, new) in p.sanitized_hashes {
                                    ensure!(
                                        hashes.insert(old, new.clone()).is_none_or(|v| v == new)
                                    );
                                }
                                slots.extend(p.slots);
                                witnesses.extend(p.witnesses);
                                let mismatch =
                                    (!matched).then(|| diagnosis::difference(&p.wire, wire));
                                *resp = p.wire;
                                // A framing value that is still accurate belongs to the response.
                                for name in ["connection", "content-length"] {
                                    if resp["headers"].get(name).is_none()
                                        && (name == "connection" || resp["body"] == original_body)
                                        && let Some(v) = original_headers.get(name)
                                    {
                                        resp["headers"][name] = v.clone();
                                    }
                                }
                                mismatch
                            } else {
                                response_difference(resp, wire).unwrap_or_else(|e| {
                                    Some(e.downcast_ref::<Detail>().cloned().unwrap_or_default())
                                })
                            };
                            let matched = mismatch.is_none();
                            if let Some(detail) = mismatch
                                && first_shape_failure.is_none()
                            {
                                let mut d = Diagnosis::at(index, action_index, "shape");
                                d.detail = detail;
                                first_shape_failure = Some(d);
                            }
                            // Cashier is a live driver action and uses the verified original URL.
                            previous = if matched {
                                object(
                                    &BASE64_STANDARD
                                        .decode(original_body.as_str().context("body")?)?,
                                )
                                .ok()
                            } else {
                                None
                            };
                        }
                    } else {
                        ensure!(shape.is_none());
                    }
                    diag.check = "slot";
                    ensure!(
                        obs.inbound_covered(witnesses.iter().map(|w| (
                            w.op.as_str(),
                            w.decoded.as_slice(),
                            w.encoded.as_slice()
                        ))),
                        UnresolvedSlot
                    );
                    let mut signatures = projection["signatures"].clone();
                    inbound::sanitize_descriptors(&mut signatures, &hashes);
                    if let Some(wire) = callback_wire {
                        if op == "route_callback" {
                            input = wire;
                        } else {
                            input["raw"] = wire;
                        }
                    }
                    let writable = r.role == "trade"
                        && admitted
                            .manifest()
                            .state
                            .as_ref()
                            .is_some_and(|st| st.write.iter().any(|w| w == op));
                    diag.check = "result";
                    states.advance(
                        order_id.as_deref(),
                        actual,
                        s.public_synthetic_state.as_deref(),
                        writable,
                    )?;
                    if op == "route_callback" {
                        routed = actual["result"].get("subjects").cloned();
                    }
                    let name = if terminal == action_index {
                        s.name.clone()
                    } else {
                        format!("{op}/driver_{index}_{action_index}")
                    };
                    let path = format!("fixtures/{}.json", name.replace('/', "_"));
                    positions.insert(path.clone(), (index, action_index));
                    let bytes = canonical(
                        &json!({"name":name,"operation":op,"source":"loopback-recorder","time":plugin_host::time::format(now),"random_seed":BASE64_STANDARD.encode(seed),
                        "config":config,"credentials":specs,"slots":slots,"signatures":signatures,"unplaced_signatures":projection["unplaced_signatures"],
                        "input":input,"expected":actual,"exchanges":xs}),
                    );
                    diag.check = "slot";
                    if !slots.is_empty() {
                        Replay::check_recorded_fixture(admitted.manifest(), &bytes)?;
                    }
                    diag.check = "capture";
                    bytes_used += bytes.len();
                    ensure!(
                        set.len() < 256
                            && bytes.len() <= 1 << 20
                            && bytes_used <= 3 << 20
                            && set.insert(path, bytes).is_none()
                    );
                }
                Ok(())
            };
            capture_scenario().map_err(|e| {
                diag.observe(&e);
                if e.is::<RecipeLocation>() {
                    e
                } else if e.is::<UnresolvedSlot>() {
                    anyhow!(UnresolvedSlot)
                } else {
                    anyhow!(ScenarioFailure(index))
                }
            })?;
        }
        *diag = Diagnosis::global("callback");
        listener.finish()?;
        ensure!(!set.is_empty());
        Ok(CapturedSet {
            fixtures: set,
            first_shape_failure,
            positions,
        })
    };
    let captured = capture().map_err(|e| {
        diag.guard_header(|name| {
            inventory
                .check("header", &canonical(&json!({"header":name})))
                .is_ok()
        });
        if let Some(ScenarioFailure(index)) = e.downcast_ref() {
            anyhow!("record: scenario {index}")
        } else {
            fixed(e, "capture failed", diag)
        }
    })?;
    *diag = Diagnosis::global("scan");
    let scan = inventory
        .finish()
        .map_err(|_| anyhow!("record: scan failed"))?;
    let passed = captured.scan(scan, diag)?.replay(package, diag)?;
    *diag = Diagnosis::global("publish");
    dest.publish(&passed)
        .map_err(|_| anyhow!("record: publication failed"))?;
    let digests = passed.digests();
    println!(
        "package_sha256 {}\nfixtures_sha256 {}\nregression_sha256 {}",
        digests.package, digests.fixtures, digests.report
    );
    Ok(())
}

// An invocation owns one schema, role, package and account. Within that scope
// only the platform order ID varies. Actions execute serially.
#[derive(Default)]
struct OrderStates(BTreeMap<String, String>);
impl OrderStates {
    fn prepare(&self, input: &mut Value) -> Result<Option<String>> {
        let order = if input.get("order").is_some() {
            &mut input["order"]
        } else {
            input
        };
        let id = order
            .get("order_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        ensure!(order.get("state").is_none());
        if let Some(state) = id.as_ref().and_then(|id| self.0.get(id)) {
            order["state"] = state.clone().into();
        }
        Ok(id)
    }
    fn advance(
        &mut self,
        order: Option<&str>,
        actual: &Value,
        public: Option<&str>,
        writable: bool,
    ) -> Result<()> {
        if let Some(next) = actual["result"].get("state") {
            let state = next.as_str().context("state")?;
            ensure!(writable && actual["category"] == "completed" && public == Some(state));
            self.0.insert(order.context("state")?.into(), state.into());
        }
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn only_declared_public_state_advances_and_empty_is_present() {
    let mut states = OrderStates::default();
    let outcome = |v: &str| json!({"category":"completed","result":{"state":v}});
    let prepare = |s: &OrderStates, id: &str| {
        let mut i = json!({"order":{"order_id":id}});
        s.prepare(&mut i).unwrap();
        i["order"].get("state").cloned()
    };
    assert!(prepare(&states, "a").is_none());
    assert!(
        states
            .advance(Some("a"), &outcome("YQ=="), None, true)
            .is_err()
    );
    assert!(
        states
            .advance(Some("a"), &outcome("YQ=="), Some("YQ=="), false)
            .is_err()
    );
    states
        .advance(Some("a"), &outcome(""), Some(""), true)
        .unwrap();
    for category in ["unknown", "rejected", "not_sent", "completed"] {
        states
            .advance(Some("a"), &json!({"category":category}), None, true)
            .unwrap();
    }
    assert_eq!(prepare(&states, "a"), Some(json!("")));
    assert!(prepare(&states, "b").is_none());
    assert!(
        states
            .prepare(&mut json!({"order_id":"a","state":"Yg=="}))
            .is_err()
    );
}
