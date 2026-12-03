use super::{http, *};
use plugin_host::{
    environment::{
        Cancellation, Connection, Environment, Incoming, MissingResponse, Transport, WireIncoming,
    },
    types::HttpRequest,
};
use std::{
    io::{Cursor, ErrorKind},
    net::{SocketAddr, TcpStream},
    sync::Mutex,
    time::Instant,
};

type Render = Box<dyn Fn(&HttpRequest) -> Result<Value> + Send + Sync>;
pub type Credentials = BTreeMap<String, Zeroizing<Vec<u8>>>;
pub struct Live {
    pub control_guard: Arc<plugin_host::abi::v4::OrderStateScan>,
    pub http: bool,
    pub peer: SocketAddr,
    pub origins: Vec<String>,
    pub keys: Arc<Credentials>,
    pub config: BTreeMap<String, String>,
    pub time: plugin_host::time::Timestamp,
    pub random: Mutex<plugin_host::replay::SeedStream>,
    pub render: Render,
    pub exchanges: Mutex<Vec<Value>>,
    pub failed: Mutex<bool>,
}
impl Environment for Live {
    fn config(&self, _: &Cancellation) -> BTreeMap<String, String> {
        self.config.clone()
    }
    fn secret(&self, n: &str, _: &Cancellation) -> Result<Zeroizing<Vec<u8>>> {
        self.keys.get(n).cloned().context("credential")
    }
    fn public_key_pem(&self, n: &str, _: Instant, c: &Cancellation) -> Result<String> {
        Ok(String::from_utf8(self.secret(n, c)?.to_vec())?)
    }
    fn now(&self, _: Instant, _: &Cancellation) -> Result<plugin_host::time::Timestamp> {
        Ok(self.time)
    }
    fn random(&self, b: &mut [u8], _: Instant, _: &Cancellation) -> Result<()> {
        self.random.lock().unwrap().fill(b);
        Ok(())
    }
    fn transport(&self) -> Option<&dyn Transport> {
        self.http.then_some(self)
    }
}
impl Live {
    fn fail<T>(&self) -> Result<T> {
        *self.failed.lock().unwrap() = true;
        bail!("invalid exchange")
    }
}
struct Open<'a> {
    live: &'a Live,
    stream: TcpStream,
}
impl Transport for Live {
    fn open(
        &self,
        t: &HttpRequest,
        until: Instant,
        c: &Cancellation,
    ) -> Result<Box<dyn Connection + '_>> {
        if c.cancelled() || http::target(&t.url, &self.origins).is_err() {
            return self.fail();
        }
        let Ok(template) = (self.render)(t) else {
            return self.fail();
        };
        let mut xs = self.exchanges.lock().unwrap();
        xs.push(json!({"request":template}));
        match TcpStream::connect_timeout(
            &self.peer,
            until
                .saturating_duration_since(Instant::now())
                .min(http::TIMEOUT),
        ) {
            Ok(stream) => Ok(Box::new(Open { live: self, stream })),
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                xs.last_mut().unwrap()["error"] = "connect".into();
                Err(e.into())
            }
            _ => self.fail(),
        }
    }
    fn send(
        &self,
        _: &HttpRequest,
        _: &HttpRequest,
        _: Instant,
        _: &Cancellation,
    ) -> Result<Incoming> {
        self.fail()
    }
}
impl Connection for Open<'_> {
    fn send_wire(
        self: Box<Self>,
        _: &HttpRequest,
        wire: &HttpRequest,
        until: Instant,
        c: &Cancellation,
    ) -> Result<WireIncoming> {
        let Ok((authority, path)) = http::target(&wire.url, &self.live.origins) else {
            return self.live.fail();
        };
        let guard = &self.live.control_guard;
        if guard.matches(wire.url.as_bytes())
            || guard.matches(&wire.body)
            || wire.headers.iter().any(|(k, vs)| {
                guard.matches(k.as_bytes()) || vs.iter().any(|v| guard.matches(v.as_bytes()))
            })
        {
            return self.live.fail();
        }
        let q = http::Outgoing {
            method: &wire.method,
            path,
            authority,
            headers: &wire.headers,
            body: &wire.body,
        };
        let sent = http::send(
            &self.stream,
            q,
            until.min(Instant::now() + http::TIMEOUT),
            c,
        );
        let mut xs = self.live.exchanges.lock().unwrap();
        let x = xs.last_mut().context("exchange")?;
        match sent {
            Ok((status, r)) => {
                x["response"] = json!({"status":status,"headers":r.headers,"body":BASE64_STANDARD.encode(&r.body)});
                Ok(WireIncoming {
                    status,
                    headers: r
                        .headers
                        .into_iter()
                        .map(|(k, vs)| (k, vs.into_iter().map(String::into_bytes).collect()))
                        .collect(),
                    body: Box::new(Cursor::new(r.body)),
                })
            }
            Err(e) if e.is::<MissingResponse>() => {
                x["error"] = "no_response".into();
                Err(e)
            }
            Err(e)
                if e.downcast_ref::<std::io::Error>().is_some_and(|e| {
                    matches!(
                        e.kind(),
                        ErrorKind::UnexpectedEof
                            | ErrorKind::ConnectionReset
                            | ErrorKind::BrokenPipe
                    )
                }) =>
            {
                x["error"] = "transport".into();
                Err(e)
            }
            Err(_) => self.live.fail(),
        }
    }
}

#[cfg(test)]
#[test]
fn business_wires_reject_the_control_token_before_sending_any_bytes() -> Result<()> {
    use std::{io::Read, net::TcpListener, time::Duration};
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let mut random = [0; 24];
    getrandom::fill(&mut random).unwrap();
    let token = plugin_host::package::hex(&random);
    let live = Live {
        control_guard: Arc::new(plugin_host::abi::v4::OrderStateScan::new(Some(
            token.as_bytes(),
        ))),
        http: true,
        peer: listener.local_addr()?,
        origins: vec!["https://shop.test".into()],
        keys: Arc::default(),
        config: BTreeMap::new(),
        time: (0, 0),
        random: Mutex::new(plugin_host::replay::SeedStream::new([0; 32])),
        render: Box::new(|_| Ok(json!({}))),
        exchanges: Mutex::default(),
        failed: Mutex::default(),
    };
    let request = HttpRequest {
        method: "GET".into(),
        url: "https://shop.test/pay".into(),
        headers: vec![],
        body: vec![],
    };
    for field in ["url", "header name", "header value", "body"] {
        let mut wire = request.clone();
        match field {
            "url" => wire.url.push_str(&format!("?id={token}")),
            "header name" => wire.headers.push((token.clone(), vec!["1".into()])),
            "header value" => wire.headers.push(("x-test".into(), vec![token.clone()])),
            _ => wire.body = token.as_bytes().to_vec(),
        }
        let c = Cancellation::default();
        let until = Instant::now() + Duration::from_secs(1);
        let open = live.open(&request, until, &c)?;
        let (mut socket, _) = listener.accept()?;
        let result = open.send_wire(&request, &wire, until, &c);
        ensure!(result.is_err(), "business wire accepted");
        ensure!(
            socket.read(&mut [0; 1])? == 0,
            "business bytes dispatched via {field}"
        );
    }
    Ok(())
}
