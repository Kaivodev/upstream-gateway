use super::gate::CapturedSet;
use super::*;

pub(super) fn record(
    mut r: recipe::Recipe,
    mut shapes: BTreeMap<String, Value>,
    package: &RolePackage,
    peer: SocketAddr,
    dest: gate::Destination,
) -> Result<()> {
    let RolePackage {
        admitted,
        host,
        loaded,
        ..
    } = package;
    let inventory = Replay::recording_inventory();
    let mut capture = || -> Result<_> {
        let needs_control = !r.public_identities.is_empty()
            || r.credentials
                .values()
                .any(|s| matches!(s, Source::Sim { .. }))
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
        let protect = |s: &str| inventory.credential(s);
        let (keys, specs) = credentials::acquire(
            &mut r,
            &mut shapes,
            admitted.manifest(),
            peer,
            token,
            &protect,
            &|id| inventory.disjoint_identity(id),
        )?;
        for bytes in &r.documents {
            inventory.check("recipe", bytes)?;
        }
        let args = canonical(&json!({"arguments":std::env::args().skip(1).collect::<Vec<_>>()}));
        inventory.check("arguments", &args)?;
        let keys = Arc::new(keys);
        let callback_keys = keys.clone();
        let callback_inventory = inventory.clone();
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
        let origins = r
            .endpoints
            .keys()
            .map(|name| {
                let ep = &admitted.manifest().endpoints[name];
                let base = match ep {
                    plugin_package::Endpoint::Fixed { fixed } => fixed,
                    plugin_package::Endpoint::Config { config, .. } => {
                        r.config.get(config).context("endpoint")?
                    }
                };
                let (scheme, tail) = base.split_once("://").context("endpoint")?;
                Ok(format!(
                    "{scheme}://{}",
                    tail.split('/').next().context("endpoint")?
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut set = Fixtures::new();
        let mut shapes_match = true;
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
                        input["callback_url"] = listener
                            .register(
                                url,
                                input["order"]["order_id"].as_str().context("order")?,
                                input["refund_id"].as_str(),
                                content_routing,
                            )?
                            .into();
                    }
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
                        config: r.config.clone(),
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
                    ensure!(expect.matches(actual, &input), "classification");
                    let responses = xs
                        .iter_mut()
                        .filter_map(|x| x.get_mut("response"))
                        .collect::<Vec<_>>();
                    if !responses.is_empty() {
                        let shape = recipe::resolve(shape.ok_or(UnresolvedSlot)?, &shapes)?;
                        let shapes = shape
                            .as_array()
                            .map_or_else(|| vec![shape], |v| v.iter().collect());
                        ensure!(responses.len() == shapes.len(), UnresolvedSlot);
                        for (n, (resp, spec)) in responses.into_iter().zip(shapes).enumerate() {
                            let original_body = resp["body"].clone();
                            let wire = inbound::template(spec);
                            let matched = if spec.get("wire").is_some() {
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
                                .map_err(|e| located(e, index, action_index, Some(n)))?;
                                for (old, new) in p.sanitized_hashes {
                                    ensure!(
                                        hashes.insert(old, new.clone()).is_none_or(|v| v == new)
                                    );
                                }
                                slots.extend(p.slots);
                                witnesses.extend(p.witnesses);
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
                                matched
                            } else {
                                check_response(resp, wire).is_ok()
                            };
                            shapes_match &= matched;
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
                    let bytes = canonical(
                        &json!({"name":name,"operation":op,"source":"loopback-recorder","time":plugin_host::time::format(now),"random_seed":BASE64_STANDARD.encode(seed),
                        "config":r.config,"credentials":specs,"slots":slots,"signatures":signatures,"unplaced_signatures":projection["unplaced_signatures"],
                        "input":input,"expected":actual,"exchanges":xs}),
                    );
                    if !slots.is_empty() {
                        Replay::check_recorded_fixture(admitted.manifest(), &bytes)?;
                    }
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
                if e.is::<RecipeLocation>() {
                    e
                } else if e.is::<UnresolvedSlot>() {
                    anyhow!(UnresolvedSlot)
                } else {
                    anyhow!(ScenarioFailure(index))
                }
            })?;
        }
        listener.finish()?;
        ensure!(!set.is_empty());
        Ok(CapturedSet {
            fixtures: set,
            shapes_match,
        })
    };
    let captured = capture().map_err(|e| {
        if let Some(ScenarioFailure(index)) = e.downcast_ref() {
            anyhow!("record: scenario {index}")
        } else {
            fixed(e, "capture failed")
        }
    })?;
    let scan = inventory
        .finish()
        .map_err(|_| anyhow!("record: scan failed"))?;
    let passed = captured.scan(scan)?.replay(package)?;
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
