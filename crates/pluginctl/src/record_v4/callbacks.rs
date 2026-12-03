use super::*;
use recipe::{Action, Recipe};
use std::{
    io::Write,
    net::TcpListener,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

pub struct Listener {
    pub origin: String,
    registered: Arc<Mutex<BTreeMap<String, Vec<Binding>>>>,
    rx: mpsc::Receiver<Result<(String, Received)>>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<Result<()>>>,
}
fn split_target(s: &str) -> (&str, &str) {
    s.split_once('?').unwrap_or((s, ""))
}
type Binding = (String, Option<String>);
pub struct Received {
    pub raw: Value,
    pub projected: inbound::Projection,
    bindings: Vec<Binding>,
}
impl Received {
    pub fn verify(&self, mut input: Value, subject: Option<Value>, content: bool) -> Result<Value> {
        let order = input["order"]["order_id"].as_str().context("bound order")?;
        let refund = input["refund"]["refund_id"].as_str();
        ensure!(
            self.bindings
                .iter()
                .any(|(id, r)| id == order && r.as_deref() == refund)
                && input.get("raw").is_none()
        );
        if content {
            ensure!(input.get("subject").is_none());
            let candidates = subject.context("routed subject")?;
            let mut matches = candidates
                .as_array()
                .context("routed subjects")?
                .iter()
                .filter(|s| s["order_id"] == order && s["refund_id"].as_str() == refund);
            let mut subject = matches.next().cloned().context("routed subject")?;
            ensure!(matches.next().is_none());
            let map = subject.as_object_mut().context("subject")?;
            map.remove("order_id");
            map.remove("refund_id");
            input["subject"] = subject;
        }
        input["raw"] = self.raw.clone();
        Ok(input)
    }
}
impl Listener {
    pub fn bind(
        r: &Recipe,
        shapes: &BTreeMap<String, Value>,
        project: impl Fn(&Value, &Value, bool) -> Result<(bool, inbound::Projection)> + Send + 'static,
    ) -> Result<Self> {
        let mut routes = BTreeMap::<String, std::collections::VecDeque<_>>::new();
        for (index, s) in r.scenarios.iter().enumerate() {
            for (action, a) in s.actions.iter().enumerate() {
                if let Action::Wait { wait_callback: w } = a {
                    let shape = recipe::resolve(&w.shape, shapes)?.clone();
                    ensure!(
                        w.path.starts_with("/callback")
                            && (w.path == "/callback"
                                || w.path.starts_with("/callback/")
                                || w.path.starts_with("/callback?"))
                    );
                    let media = w.ack.content_type.as_deref().unwrap_or("text/plain");
                    ensure!(media.bytes().all(|b| b.is_ascii_graphic() || b == b' '));
                    let ack = format!(
                        "HTTP/1.1 {} Callback\r\nContent-Type: {media}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        w.ack.status,
                        w.ack.body.len(),
                        w.ack.body
                    );
                    let (path, _) = split_target(&w.path);
                    let entries = routes.entry(path.into()).or_default();
                    entries.push_back((
                        shape,
                        ack,
                        index,
                        action,
                        s.name.ends_with("/signature_error"),
                    ));
                }
            }
        }
        let server = TcpListener::bind(("127.0.0.1", 0))?;
        server.set_nonblocking(true)?;
        let authority = server.local_addr()?.to_string();
        let origin = format!("http://{authority}");
        let stop = Arc::new(AtomicBool::default());
        let done = stop.clone();
        let (tx, rx) = mpsc::sync_channel(16);
        let registered = Arc::new(Mutex::new(BTreeMap::<String, Vec<Binding>>::new()));
        let bindings = registered.clone();
        let worker = thread::spawn(move || {
            loop {
                let stopping = done.load(Ordering::Acquire);
                let (mut s, addr) = match server.accept() {
                    Ok(p) => {
                        ensure!(!stopping, "unexpected callback");
                        p
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if stopping {
                            break;
                        }
                        thread::sleep(Duration::from_millis(3));
                        continue;
                    }
                    Err(_) => break,
                };
                let event = (|| -> Result<(String, Received)> {
                    let m = http::callback(&s, addr)?;
                    let fields: Vec<_> = m.first.split(' ').collect();
                    ensure!(fields.len() == 3 && fields[2] == "HTTP/1.1");
                    let (path, q) = split_target(fields[1]);
                    let subjects = bindings
                        .lock()
                        .unwrap()
                        .get(path)
                        .cloned()
                        .context("unregistered callback")?;
                    let entries = routes.get_mut(path).context("callback route")?;
                    let suffix = path
                        .strip_prefix("/callback")
                        .context("callback path")?
                        .trim_start_matches('/');
                    let body = BASE64_STANDARD.encode(&m.body);
                    let query = BASE64_STANDARD.encode(q);
                    let (spec, ack, index, action, negative) =
                        entries.pop_front().ok_or(UnresolvedSlot)?;
                    let shape = inbound::template(&spec);
                    let expected = shape["headers"].as_object().context("callback headers")?;
                    let mut headers = m.headers;
                    if !expected.contains_key("host") {
                        if !headers
                            .get("host")
                            .is_some_and(|v| v.as_slice() == std::slice::from_ref(&authority))
                        {
                            let mut d = Diagnosis::at(index, action, "shape");
                            d.detail = undeclared_header(&headers, "host");
                            return Err(anyhow!(UnresolvedSlot).context(d));
                        }
                        headers.remove("host");
                    }
                    framing(&mut headers, m.body.len(), expected).map_err(|e| {
                        let mut d = Diagnosis::at(index, action, "shape");
                        d.observe(&e);
                        e.context(d)
                    })?;
                    let raw = json!({"method":fields[0],"path_suffix":suffix,"raw_query":query,"headers":headers,"body":body});
                    let projected = if spec.get("wire").is_some() {
                        let (matched, p) = project(&raw, &spec, negative)
                            .map_err(|e| located(e, index, action, ShapeSite::Callback))?;
                        ensure!(
                            matched,
                            located(
                                anyhow!("shape").context(diagnosis::difference(&p.wire, shape)),
                                index,
                                action,
                                ShapeSite::Callback
                            )
                        );
                        p
                    } else {
                        if raw != *shape {
                            let mut diag = Diagnosis::at(index, action, "shape");
                            diag.detail = diagnosis::difference(&raw, shape);
                            return Err(anyhow!(UnresolvedSlot).context(diag));
                        }
                        inbound::Projection::literal(raw.clone())
                    };
                    s.set_write_timeout(Some(http::TIMEOUT))?;
                    s.write_all(ack.as_bytes())?;
                    Ok((
                        path.into(),
                        Received {
                            raw,
                            projected,
                            bindings: subjects,
                        },
                    ))
                })();
                tx.try_send(event)
                    .map_err(|_| anyhow!("unexpected callback"))?;
            }
            Ok(())
        });
        Ok(Self {
            origin,
            registered,
            rx,
            stop,
            worker: Some(worker),
        })
    }
    // Authenticated simulator controls can bind their sender before accepting a
    // business notification URL. Only the complete, reserved string is expanded.
    pub fn control_body(&self, body: Option<&Value>) -> Vec<u8> {
        fn expand(v: &mut Value, origin: &str) {
            match v {
                Value::String(s) if s == "{{callback}}" => *s = origin.to_owned(),
                Value::Object(o) => o.values_mut().for_each(|v| expand(v, origin)),
                Value::Array(a) => a.iter_mut().for_each(|v| expand(v, origin)),
                _ => (),
            }
        }
        body.map_or_else(Vec::new, |v| {
            let mut v = v.clone();
            expand(&mut v, &self.origin);
            canonical(&v)
        })
    }
    pub fn register(
        &self,
        s: &str,
        order: &str,
        refund: Option<&str>,
        content: bool,
    ) -> Result<String> {
        let path = s.strip_prefix("{{callback}}").context("callback url")?;
        http::business_path(path)?;
        let (route, _) = split_target(path);
        ensure!(route == "/callback" || route.starts_with("/callback/"));
        let mut registrations = self.registered.lock().unwrap();
        let ids = registrations.entry(route.to_owned()).or_default();
        let binding = (order.to_owned(), refund.map(str::to_owned));
        if !ids.contains(&binding) {
            ensure!(content || ids.is_empty());
            ids.push(binding);
        }
        Ok(format!("{}{path}", self.origin))
    }
    pub fn wait(&self, path: &str) -> Result<Received> {
        let (p, v) = self.rx.recv_timeout(http::TIMEOUT)??;
        ensure!(p == split_target(path).0);
        Ok(v)
    }
    pub fn finish(mut self) -> Result<()> {
        self.join()?;
        ensure!(self.rx.try_iter().next().is_none(), "unexpected callback");
        Ok(())
    }
    fn join(&mut self) -> Result<()> {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.worker.take() {
            t.join().map_err(|_| anyhow!("callback worker"))??;
        }
        Ok(())
    }
}
impl Drop for Listener {
    fn drop(&mut self) {
        let _ = self.join();
    }
}

#[cfg(test)]
#[path = "../../tests/support/record_callback.rs"]
mod test_sender;
#[cfg(test)]
#[test]
fn callback_wire_and_registered_order_are_bound_together() -> Result<()> {
    let shape = json!({"method":"POST","path_suffix":"test","raw_query":BASE64_STANDARD.encode("q=%2f"),"body":BASE64_STANDARD.encode(b"a\0b"),"headers":{"x-test":["one","two"]}});
    let recipe = serde_json::from_value(
        json!({"version":1,"role":"trade","account":"a","credentials":{},"endpoints":{},"scenarios":[{"name":"verify_callback/success","actions":[{"wait_callback":{"path":"/callback/test?q=%2f","shape":shape,"ack":{"status":200,"body":"ok"}}}]}]}),
    )?;
    let l = Listener::bind(&recipe, &BTreeMap::new(), |_, _, _| unreachable!())?;
    let url = l.register("{{callback}}/callback/test?q=%2f", "order", None, false)?;
    let addr = l.origin.strip_prefix("http://").unwrap().parse()?;
    assert!(test_sender::notify(addr, "http://127.0.0.1:1/callback/x", "two").is_err());
    test_sender::notify(addr, &url, "two")?;
    let received = l.wait("/callback/test?q=%2f")?;
    assert_eq!(received.raw, shape);
    assert!(
        received
            .verify(
                json!({"order":{"order_id":"other"},"subject":{"kind":"order"}}),
                None,
                false
            )
            .is_err()
    );
    let verify = received.verify(
        json!({"order":{"order_id":"order"}}),
        Some(json!([{"kind":"order","order_id":"other","wire_id":"other-002"},{"kind":"order","order_id":"order","wire_id":"routed-001"}])),
        true,
    )?;
    assert_eq!(
        verify["subject"],
        json!({"kind":"order","wire_id":"routed-001"})
    );
    assert!(
        l.register("{{callback}}/callback/test?q=%2f", "other", None, false)
            .is_err()
    );
    let mut key = [0; 32];
    getrandom::fill(&mut key).unwrap();
    let canary = plugin_host::package::hex(&key);
    assert!(test_sender::notify(addr, &url, &canary).is_err());
    assert!(l.wait("/callback/test?q=%2f").is_err());
    l.finish()
}
