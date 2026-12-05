pub use super::scan::screen_views_match;
use super::{Check, Config, Loaded, runtime, scan::Scanner, types};
use crate::environment::{Cancellation, Environment};
use plugin_package::{
    Manifest, PlacementCredential,
    json::{canonical, object},
};
use rsa::{
    PrivateKey, PublicKey,
    pkcs8::{DecodePrivateKey, DecodePublicKey},
    traits::PublicKeyParts,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::Ordering},
    time::Instant,
};
use wasmtime::{Error, ResourceLimiter, Result};
use zeroize::Zeroizing;

#[derive(Default)]
pub(super) struct Secrets {
    pub(super) shared: BTreeMap<String, Zeroizing<Vec<u8>>>,
    digests: BTreeMap<PlacementCredential, Zeroizing<Vec<u8>>>,
}

impl Secrets {
    pub(super) fn placement(&self, key: &PlacementCredential) -> Option<&[u8]> {
        let value = if key.transform.is_some() {
            self.digests.get(key)
        } else {
            self.shared.get(&key.name)
        };
        value.map(|v| v.as_slice())
    }
}

pub(crate) struct State {
    pub(super) manifest: Arc<Manifest>,
    pub(super) env: Arc<dyn Environment>,
    pub(super) cancel: Cancellation,
    pub(super) clock: fn() -> Instant,
    pub(super) deadline: Instant,
    config: Option<BTreeMap<String, String>>,
    pub(super) private: Scanner,
    pub(super) scan: Scanner,
    pub(super) secrets: Secrets,
    pub(super) private_keys: BTreeMap<String, Arc<PrivateKey>>,
    pub(super) public_keys: BTreeMap<String, BTreeMap<String, PublicKey>>,
    pub(super) replay: Option<Arc<super::replay::Recorder>>,
    pub(super) compute_results: Vec<Zeroizing<Vec<u8>>>,
    pub(super) unretained_secret_result: bool,
    pub(super) opened_plaintext: bool,
    pub(super) wire_id: String,
    pub(super) saw_wire_id: bool,
    pub(super) wire_refund_id: String,
    pub(super) saw_wire_refund_id: bool,
    pub(super) route: bool,
    calls: u32,
    random_bytes: usize,
    logs: Vec<Value>,
    log_bytes: usize,
    pub(super) memory: usize,
    pub(super) fault: Option<&'static str>,
}
impl State {
    pub(crate) fn new(
        loaded: &Loaded,
        env: Arc<dyn Environment>,
        cancel: Cancellation,
        buyer_values: &[String],
    ) -> Self {
        let mut private = Scanner::default();
        for value in buyer_values {
            private.add(value.as_bytes())
        }
        Self {
            manifest: loaded.manifest.clone(),
            env,
            cancel,
            clock: Instant::now,
            config: None,
            private,
            scan: Scanner::default(),
            secrets: Secrets::default(),
            private_keys: BTreeMap::new(),
            public_keys: BTreeMap::new(),
            replay: None,
            compute_results: Vec::new(),
            unretained_secret_result: false,
            opened_plaintext: false,
            wire_id: String::new(),
            saw_wire_id: false,
            wire_refund_id: String::new(),
            saw_wire_refund_id: false,
            route: false,
            deadline: Instant::now(),
            calls: 0,
            random_bytes: 0,
            logs: vec![],
            log_bytes: 0,
            memory: 0,
            fault: None,
        }
    }

    pub(super) fn prepare(&mut self, route: bool) -> Check<()> {
        self.route = route;
        if !route {
            for (name, kind) in &self.manifest.credentials {
                self.active()?;
                match kind.as_str() {
                    "shared" => {
                        let result = self.env.secret(name, &self.cancel);
                        self.active()?;
                        let value = result.map_err(|_| "credential_unavailable")?;
                        if !valid_shared(&value) {
                            return Err("credential_unavailable");
                        }
                        self.scan.add(&value);
                        self.secrets.shared.insert(name.clone(), value);
                    }
                    "rsa-private" => {
                        let typed = self.env.private_key(name, &self.cancel);
                        self.active()?;
                        let key = if let Some(key) = typed {
                            key
                        } else {
                            let pem = self.env.secret(name, &self.cancel);
                            self.active()?;
                            let pem = pem.map_err(|_| "credential_unavailable")?;
                            let key = std::str::from_utf8(&pem)
                                .ok()
                                .and_then(|text| PrivateKey::from_pkcs8_pem(text).ok())
                                .ok_or("credential_unavailable")?;
                            self.scan.add(&pem);
                            Arc::new(key)
                        };
                        if !private_key_valid(&key) {
                            return Err("credential_unavailable");
                        }
                        self.private_keys.insert(name.clone(), key);
                    }
                    "rsa-public" | "rsa-public-set" => (),
                    _ => return Err("credential_unavailable"),
                }
            }
            for placement in &self.manifest.secret_placements {
                let credential = placement.credential();
                if let Some(steps) = &credential.transform
                    && !self.secrets.digests.contains_key(credential)
                {
                    let mut value = Zeroizing::new(self.shared_secret(&credential.name)?.to_vec());
                    for step in steps {
                        self.active()?;
                        let raw = super::crypto::hash(&step.digest, &value, None)?;
                        if let Some(observer) = &self.replay {
                            observer.protect(&raw)?;
                        }
                        if raw.len() >= 16 {
                            self.scan.add(&raw);
                        }
                        value = super::crypto::encode(raw, &step.encoding)?;
                        if let Some(observer) = &self.replay {
                            observer.protect(&value)?;
                        }
                        if value.len() >= 16 {
                            self.scan.add(&value);
                        }
                    }
                    self.secrets.digests.insert(credential.clone(), value);
                }
            }
        }
        self.active()?;
        let config = self.env.config(&self.cancel);
        self.active()?;
        if config
            .iter()
            .any(|(k, v)| self.scan.bytes(k.as_bytes()) || self.scan.bytes(v.as_bytes()))
        {
            return Err("secret_leak");
        }
        if self
            .manifest
            .config
            .iter()
            .any(|(k, f)| f.required && !config.contains_key(k))
        {
            return Err("config_unavailable");
        }
        self.manifest
            .check_config(&config, true)
            .map_err(|_| "config_invalid")?;
        self.config = Some(config);
        Ok(())
    }
    pub(super) fn shared_secret(&self, name: &str) -> Check<&[u8]> {
        self.secrets
            .shared
            .get(name)
            .map(|v| v.as_slice())
            .ok_or("crypto_key")
    }

    pub(super) fn verification_keys(
        &mut self,
        name: &str,
        id: Option<&str>,
    ) -> Check<&BTreeMap<String, PublicKey>> {
        let set = match (self.manifest.credentials.get(name).map(String::as_str), id) {
            (Some("rsa-public"), None) => false,
            (Some("rsa-public-set"), _) => true,
            _ => return Err("crypto_key"),
        };
        if !self.public_keys.contains_key(name) {
            let pem = self
                .env
                .public_key_pem(name, self.deadline, &self.host_cancel());
            self.step_active()?;
            let text = pem.map_err(|_| "credential_unavailable")?;
            self.public_keys
                .insert(name.to_owned(), public_keys(&text, set)?);
        }
        Ok(&self.public_keys[name])
    }

    pub(super) fn config_values(&self) -> &Config {
        self.config.as_ref().expect("operation prepared")
    }
    pub(super) fn observe(&mut self, bytes: &[u8]) {
        for (id, saw) in [
            (&self.wire_id, &mut self.saw_wire_id),
            (&self.wire_refund_id, &mut self.saw_wire_refund_id),
        ] {
            if !*saw && !id.is_empty() {
                *saw = super::identifiers::sighted(bytes, id.as_bytes());
            }
        }
    }
    pub(super) fn active(&self) -> Check<()> {
        if self.cancel.flag.load(Ordering::Acquire)
            || self.cancel.deadline.is_some_and(|d| (self.clock)() >= d)
        {
            Err("cancelled")
        } else {
            Ok(())
        }
    }
    pub(super) fn logs_match(&self, scanner: &Scanner) -> bool {
        if scanner.is_empty() || self.logs.is_empty() {
            return false;
        }
        let mut messages = Zeroizing::new(String::new());
        let mut fields = BTreeMap::<&str, Zeroizing<String>>::new();
        let mut combined = Zeroizing::new(String::new());
        for log in &self.logs {
            if scanner.value(log) {
                return true;
            }
            let message = log["message"].as_str().unwrap();
            messages.push_str(message);
            combined.push_str(message);
            if let Some(map) = log["fields"].as_object() {
                for (k, v) in map {
                    let v = v.as_str().unwrap();
                    fields.entry(k).or_default().push_str(v);
                    combined.push_str(k);
                    combined.push_str(v);
                }
            }
        }
        scanner.bytes(messages.as_bytes())
            || scanner.bytes(combined.as_bytes())
            || fields.values().any(|v| scanner.bytes(v.as_bytes()))
    }
    pub(crate) fn finish(mut self) {
        if self.route
            || self.opened_plaintext
            || self.unretained_secret_result
            || self.logs.is_empty()
        {
            return;
        }
        for bytes in &self.compute_results {
            if (8..=self.log_bytes).contains(&bytes.len()) {
                self.private.add(bytes);
            }
        }
        if self.logs_match(&self.private) {
            return;
        }
        for log in &self.logs {
            self.env.log(log)
        }
    }

    pub(super) fn fail<T>(&mut self, code: &'static str) -> Result<T> {
        self.fault = Some(code);
        Err(Error::msg(code))
    }
    pub(super) fn step_active(&self) -> Check<()> {
        if self.cancel.flag.load(Ordering::Acquire) {
            Err("cancelled")
        } else if (self.clock)() >= self.deadline {
            // A late host return may observe both deadlines; the earlier one owns the error.
            if self.cancel.deadline == Some(self.deadline) {
                Err("cancelled")
            } else {
                Err("sandbox_timeout")
            }
        } else {
            Ok(())
        }
    }
    pub(super) fn checked(&mut self) -> Result<()> {
        match self.step_active() {
            Ok(()) => Ok(()),
            Err(code) => self.fail(code),
        }
    }
    pub(super) fn host_cancel(&self) -> Cancellation {
        Cancellation {
            flag: self.cancel.flag.clone(),
            deadline: Some(self.deadline),
        }
    }
    pub(super) fn enter(&mut self) -> Result<()> {
        self.checked()?;
        self.calls += 1;
        if self.calls > 128 {
            return self.fail("host_call_limit");
        }
        Ok(())
    }
}

fn valid_shared(value: &[u8]) -> bool {
    use rsa::{
        pkcs1::{RsaPrivateKeyRef, RsaPublicKeyRef},
        pkcs8::{PrivateKeyInfoRef, SubjectPublicKeyInfoRef},
    };
    (16..=16384).contains(&value.len())
        && memchr::memmem::find(value, b"-----BEGIN ").is_none()
        && PrivateKeyInfoRef::try_from(value).is_err()
        && RsaPrivateKeyRef::try_from(value).is_err()
        && RsaPublicKeyRef::try_from(value).is_err()
        && SubjectPublicKeyInfoRef::try_from(value).is_err()
}

fn private_key_valid(key: &PrivateKey) -> bool {
    (2048..=8192).contains(&key.n().bit_width()) && key.validate().is_ok()
}

/// Check a declared credential before the gateway seals its immutable version.
pub fn valid_credential(kind: &str, value: &str) -> bool {
    match kind {
        "shared" => valid_shared(value.as_bytes()),
        "rsa-private" => PrivateKey::from_pkcs8_pem(value).is_ok_and(|key| private_key_valid(&key)),
        "rsa-public" => public_keys(value, false).is_ok(),
        "rsa-public-set" => public_keys(value, true).is_ok(),
        _ => false,
    }
}

fn public_keys(text: &str, set: bool) -> Check<BTreeMap<String, PublicKey>> {
    let invalid = "credential_unavailable";
    let parse = |pem: &str| {
        let pem = pem.trim_ascii();
        if !pem.starts_with("-----BEGIN PUBLIC KEY-----") {
            return Err(invalid);
        }
        PublicKey::from_public_key_pem(pem)
            .ok()
            .filter(|k| k.n().bit_width() >= 2048)
            .ok_or(invalid)
    };
    if !set {
        return Ok(BTreeMap::from([(String::new(), parse(text)?)]));
    }
    let obj = object(text.as_bytes()).map_err(|_| invalid)?;
    let map = obj.as_object().ok_or(invalid)?;
    if !(1..=4).contains(&map.len()) || canonical(&obj) != text.as_bytes() {
        return Err(invalid);
    }
    map.iter()
        .map(|(id, pem)| {
            if !(1..=128).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(invalid);
            }
            Ok((id.clone(), parse(pem.as_str().ok_or(invalid)?)?))
        })
        .collect()
}

impl types::Host for State {}
impl runtime::Host for State {
    fn config(&mut self, name: String) -> Result<Option<String>> {
        self.enter()?;
        if self.scan.bytes(name.as_bytes()) {
            return self.fail("secret_leak");
        }
        if !self.manifest.config.contains_key(&name) {
            return self.fail("undeclared_config");
        }
        if self.config.is_none() {
            self.config = Some(self.env.config(&self.host_cancel()));
            self.checked()?;
        }
        Ok(self.config.as_ref().and_then(|map| map.get(&name).cloned()))
    }

    fn now(&mut self) -> Result<types::UtcTime> {
        self.enter()?;
        let result = self.env.now(self.deadline, &self.host_cancel());
        self.checked()?;
        match result {
            Ok((seconds, nanos)) if crate::time::valid((seconds, nanos)) => {
                Ok(types::UtcTime { seconds, nanos })
            }
            _ => self.fail("host_service"),
        }
    }

    fn random(&mut self, len: u32) -> Result<Vec<u8>> {
        self.enter()?;
        let len = len as usize;
        if len > 64 << 10 || self.random_bytes + len > 256 << 10 {
            return self.fail("random_limit");
        }
        self.random_bytes += len;
        let mut bytes = vec![0; len];
        let result = self
            .env
            .random(&mut bytes, self.deadline, &self.host_cancel());
        self.checked()?;
        if result.is_err() {
            return self.fail("host_service");
        }
        if self.scan.bytes(&bytes) {
            return self.fail("secret_leak");
        }
        Ok(bytes)
    }

    fn log(&mut self, level: String, message: String, fields: Vec<(String, String)>) -> Result<()> {
        self.enter()?;
        if self.scan.bytes(level.as_bytes())
            || self.scan.bytes(message.as_bytes())
            || fields
                .iter()
                .any(|(k, v)| self.scan.bytes(k.as_bytes()) || self.scan.bytes(v.as_bytes()))
        {
            return self.fail("secret_leak");
        }
        if !matches!(level.as_str(), "debug" | "info" | "warn" | "error") {
            return self.fail("log_level");
        }
        if self.logs.len() == 32 {
            return self.fail("log_rate_limit");
        }
        let mut bytes = level.len() + message.len();
        let mut map = BTreeMap::new();
        for (k, v) in fields {
            bytes += k.len() + v.len();
            if map.insert(k, v).is_some() {
                return self.fail("log_fields");
            }
        }
        if self.log_bytes + bytes > 8192 {
            return self.fail("log_limit");
        }
        self.log_bytes += bytes;
        let mut event = json!({"level": level, "message": message});
        if !map.is_empty() {
            event["fields"] = json!(map)
        }
        self.logs.push(event);
        if self.logs_match(&self.scan) {
            return self.fail("secret_leak");
        }
        self.checked()
    }
}

impl ResourceLimiter for State {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool> {
        let total = self.memory.saturating_add(desired.saturating_sub(current));
        if total > super::Limits::MEMORY_BYTES || maximum.is_some_and(|m| desired > m) {
            return self.fail("memory_limit");
        }
        self.memory = total;
        Ok(true)
    }
    fn memory_grow_failed(&mut self, _: Error) -> Result<()> {
        self.fail("memory_limit")
    }
    fn table_growing(&mut self, _: usize, desired: usize, maximum: Option<usize>) -> Result<bool> {
        Ok(desired <= 8192 && maximum.is_none_or(|m| desired <= m))
    }
    fn instances(&self) -> usize {
        16
    }
    fn tables(&self) -> usize {
        8
    }
    fn memories(&self) -> usize {
        8
    }
}
