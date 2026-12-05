//! Conformance-only injection into an already admitted case. The recorder sees only the
//! marker. The operation receives the same synthetic credential as State::prepare.
use super::*;
use crate::environment::{Cancellation, Connection, Environment, Incoming, Transport};
use std::{
    io::{Cursor, Read},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use zeroize::{Zeroize, Zeroizing};

pub struct Reflection {
    pub category: String,
    pub code: Option<String>,
    pub exposed: bool,
}

impl Replay {
    /// Insert at a public byte offset in the first response or forwarded callback.
    /// The path selects an admitted fixture and the name selects a freshly generated key.
    pub fn reflect_credential(&self, path: &str, name: &str, offset: usize) -> Result<Reflection> {
        let manifest = self.loaded.manifest();
        ensure!(
            manifest
                .credentials
                .get(name)
                .is_some_and(|k| k == "shared"),
            "reflection requires a shared credential"
        );
        let (_, original) = self.cases.get(path).context("unknown reflection fixture")?;
        let mut f = original.clone();
        let field = match f.operation.as_str() {
            "route_callback" => forwarded_field(&mut f.input),
            "verify_callback" => forwarded_field(&mut f.input["raw"]),
            _ => f
                .exchanges
                .first_mut()
                .and_then(|x| x.response.as_mut())
                .and_then(|r| r.get_mut("body")),
        }
        .context("missing reflection target")?;
        let mut body = Vec::<u8>::read(field)?;
        ensure!(offset <= body.len(), "invalid reflection offset");
        body.splice(offset..offset, REFLECTION_MARKER.iter().copied());
        *field = body.write();

        let keys = keys::RunKeys::default()
            .case(manifest, &f.credentials)
            .map_err(|_| anyhow::anyhow!("could not generate reflection keys"))?;
        let secret = keys
            .secrets
            .get(name)
            .context("missing generated shared credential")?
            .clone();
        let (mut input, recorder, _) = Self::prepare_case(&f, keys)
            .map_err(|_| anyhow::anyhow!("could not prepare reflection case"))?;
        let mut scan = Scanner::default();
        scan.add(&secret);
        let env = Arc::new(ReflectionEnv {
            recorder: recorder.clone(),
            secret,
            scan,
            logs: Mutex::default(),
            first_response: AtomicBool::new(!f.exchanges.is_empty()),
        });
        let raw = match &mut input {
            Input::Route(raw) => Some(raw),
            Input::Verify(i) => Some(&mut i.raw),
            _ => None,
        };
        if let Some(raw) = raw {
            let bytes = if raw.body.is_empty() {
                &mut raw.raw_query
            } else {
                &mut raw.body
            };
            replace_marker(bytes, &env.secret)?;
        }
        let exec = self.execute_case(input, &recorder, env.clone());
        recorder.check_transport(&exec.result)?;
        let public_codes = self
            .cases
            .values()
            .filter_map(|(_, case)| case.expected.code.as_deref());
        Ok(summarize(
            exec,
            &env.scan,
            env.logs.lock().unwrap().exposed,
            public_codes,
        ))
    }
}

fn forwarded_field(raw: &mut Value) -> Option<&mut Value> {
    let key = if raw["body"].as_str()?.is_empty() {
        "raw_query"
    } else {
        "body"
    };
    raw.get_mut(key)
}

fn replace_marker(bytes: &mut Vec<u8>, secret: &[u8]) -> Result<()> {
    let mut occurrences = memchr::memmem::find_iter(bytes, REFLECTION_MARKER);
    let start = occurrences.next().context("missing reflection marker")?;
    ensure!(occurrences.next().is_none(), "ambiguous reflection marker");
    // Grow while this allocation still contains only the public marker.
    bytes.reserve(secret.len().saturating_sub(REFLECTION_MARKER.len()));
    bytes.splice(
        start..start + REFLECTION_MARKER.len(),
        secret.iter().copied(),
    );
    Ok(())
}

// Scan the projection directly in memory. Host codes are static. For guest codes,
// public fixture and registry strings bound the output even for arbitrary encodings.
fn summarize<'a>(
    exec: Execution,
    scanner: &Scanner,
    log_exposed: bool,
    mut public_codes: impl Iterator<Item = &'a str>,
) -> Reflection {
    let mut actual = project_fields(exec);
    let code_exposed = actual
        .code
        .as_ref()
        .is_some_and(|s| scanner.bytes(s.as_bytes()));
    let exposed = log_exposed
        || code_exposed
        || actual
            .diagnostic
            .as_ref()
            .is_some_and(|s| scanner.bytes(s.as_bytes()))
        || actual
            .result
            .as_ref()
            .is_some_and(|value| scanner.value(value));
    if code_exposed
        || actual.category == "rejected"
            && actual.code.as_ref().is_some_and(|code| {
                !plugin_package::Registry::codes("standard").contains(code)
                    && !public_codes.any(|s| s == code)
            })
    {
        actual.code.zeroize();
    }
    actual.diagnostic.zeroize();
    if let Some(value) = &mut actual.result {
        wipe_projection(value);
    }
    Reflection {
        category: actual.category,
        code: actual.code,
        exposed,
    }
}

fn wipe_projection(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe_projection),
        Value::Object(map) => {
            for (mut key, mut value) in std::mem::take(map) {
                key.zeroize();
                wipe_projection(&mut value);
            }
        }
        _ => (),
    }
}

/// The fixture transport and services stay with the ordinary replay recorder. Interpose
/// only at the delivered response and emitted log boundaries. Never forward a log.
struct ReflectionEnv {
    recorder: Arc<Recorder>,
    secret: Zeroizing<Vec<u8>>,
    scan: Scanner,
    logs: Mutex<LogAudit>,
    first_response: AtomicBool,
}
// Follow the host's log streams across event boundaries, including repeated fields.
#[derive(Default)]
struct LogAudit {
    messages: Zeroizing<String>,
    combined: Zeroizing<String>,
    fields: BTreeMap<String, Zeroizing<String>>,
    exposed: bool,
}
impl Environment for ReflectionEnv {
    fn config(&self, c: &Cancellation) -> Config {
        self.recorder.config(c)
    }
    fn secret(&self, n: &str, c: &Cancellation) -> Result<Zeroizing<Vec<u8>>> {
        self.recorder.secret(n, c)
    }
    fn private_key(&self, n: &str, c: &Cancellation) -> Option<Arc<rsa::PrivateKey>> {
        self.recorder.private_key(n, c)
    }
    fn public_key_pem(&self, n: &str, t: Instant, c: &Cancellation) -> Result<String> {
        self.recorder.public_key_pem(n, t, c)
    }
    fn now(&self, t: Instant, c: &Cancellation) -> Result<crate::time::Timestamp> {
        self.recorder.now(t, c)
    }
    fn random(&self, b: &mut [u8], t: Instant, c: &Cancellation) -> Result<()> {
        self.recorder.random(b, t, c)
    }
    fn transport(&self) -> Option<&dyn Transport> {
        Some(self)
    }
    fn log(&self, event: &Value) {
        let mut logs = self.logs.lock().unwrap();
        if logs.exposed || self.scan.value(event) {
            logs.exposed = true;
            return;
        }
        if let Some(message) = event["message"].as_str() {
            logs.messages.push_str(message);
            logs.combined.push_str(message);
        }
        for (name, value) in event["fields"].as_object().into_iter().flatten() {
            if let Some(value) = value.as_str() {
                logs.fields.entry(name.clone()).or_default().push_str(value);
                logs.combined.push_str(name);
                logs.combined.push_str(value);
            }
        }
        logs.exposed = self.scan.bytes(logs.messages.as_bytes())
            || self.scan.bytes(logs.combined.as_bytes())
            || logs.fields.values().any(|s| self.scan.bytes(s.as_bytes()));
    }
}
impl Transport for ReflectionEnv {
    fn open(
        &self,
        r: &crate::types::HttpRequest,
        t: Instant,
        c: &Cancellation,
    ) -> Result<Box<dyn Connection + '_>> {
        self.recorder.open(r, t, c)?;
        Ok(Box::new(self))
    }
    fn send(
        &self,
        r: &crate::types::HttpRequest,
        wire: &crate::types::HttpRequest,
        t: Instant,
        c: &Cancellation,
    ) -> Result<Incoming> {
        let mut incoming = self.recorder.send(r, wire, t, c)?;
        if self.first_response.swap(false, Ordering::Relaxed) {
            let mut bytes = Zeroizing::new(Vec::new());
            incoming.body.read_to_end(&mut bytes)?;
            replace_marker(&mut bytes, &self.secret)?;
            incoming.body = Box::new(Cursor::new(bytes));
        }
        Ok(incoming)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reflection_never_exports_an_unwitnessed_guest_code() {
        let keys = keys::RunKeys::default()
            .case(&super::super::tests::config_manifest(), &Default::default())
            .unwrap();
        let secret = &keys.secrets["shared"];
        let mut scan = Scanner::default();
        scan.add(secret);
        // A guest controls the complete rejection string. An arbitrary reversible
        // spelling can fall outside the scanner's finite set of representations.
        let code = secret.iter().map(|b| char::from(*b)).rev().collect();
        for (code, expected) in [(code, None), ("declined".into(), Some("declined"))] {
            let result = summarize(
                Execution {
                    result: Outcome::Rejected {
                        code,
                        diagnostic: None,
                    },
                    requests: 1,
                    responses: 1,
                    steps: 1,
                },
                &scan,
                false,
                ["declined"].into_iter(),
            );
            assert!(result.code.as_deref() == expected);
        }
    }

    #[test]
    fn reflection_withholds_strings_from_a_broken_projection() {
        let keys = keys::RunKeys::default()
            .case(&super::super::tests::config_manifest(), &Default::default())
            .unwrap();
        let secret = &keys.secrets["shared"];
        let mut scan = Scanner::default();
        scan.add(secret);
        let raw = std::str::from_utf8(secret).unwrap();
        for outcome in [
            Outcome::Rejected {
                code: BASE64_STANDARD.encode(secret),
                diagnostic: None,
            },
            Outcome::Unknown {
                code: "upstream_unknown",
                diagnostic: Some(raw.to_owned()),
            },
            Outcome::Completed(Completed::Route {
                subjects: vec![],
                ack: Some(plugin_package::Ack {
                    status: 200,
                    body: hex(secret),
                    content_type: None,
                }),
            }),
        ] {
            let result = summarize(
                Execution {
                    result: outcome,
                    requests: 0,
                    responses: 0,
                    steps: 0,
                },
                &scan,
                false,
                std::iter::empty(),
            );
            assert!(result.exposed);
            assert!(
                result
                    .code
                    .as_ref()
                    .is_none_or(|code| !scan.bytes(code.as_bytes()))
            );
        }
    }
}
