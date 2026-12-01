use super::{Check, Config, Loaded, runtime, scan::Scanner, types};
use crate::environment::{Cancellation, Environment};
use plugin_package::Manifest;
use rsa::{PrivateKey, pkcs8::DecodePrivateKey, traits::PublicKeyParts};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::Ordering},
    time::Instant,
};
use wasmtime::{Error, ResourceLimiter, Result};
use zeroize::Zeroizing;

pub(crate) struct State {
    pub(super) manifest: Arc<Manifest>,
    pub(super) env: Arc<dyn Environment>,
    pub(super) cancel: Cancellation,
    pub(super) clock: fn() -> Instant,
    pub(super) deadline: Instant,
    config: Option<BTreeMap<String, String>>,
    pub(super) private: Scanner,
    pub(super) scan: Scanner,
    pub(super) secrets: BTreeMap<String, Zeroizing<Vec<u8>>>,
    private_keys: BTreeMap<String, Arc<PrivateKey>>,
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
            secrets: BTreeMap::new(),
            private_keys: BTreeMap::new(),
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
        if !route {
            for (name, kind) in &self.manifest.credentials {
                self.active()?;
                match kind.as_str() {
                    "shared" => {
                        let result = self.env.secret(name, &self.cancel);
                        self.active()?;
                        let value = result.map_err(|_| "credential_unavailable")?;
                        if !(16..=16384).contains(&value.len()) {
                            return Err("credential_unavailable");
                        }
                        self.scan.add(&value);
                        self.secrets.insert(name.clone(), value);
                    }
                    "rsa-private" => {
                        let mut key = self.env.private_key(name, &self.cancel);
                        self.active()?;
                        if key.is_none() {
                            let pem = self.env.secret(name, &self.cancel);
                            self.active()?;
                            key = pem
                                .ok()
                                .and_then(|pem| {
                                    PrivateKey::from_pkcs8_pem(std::str::from_utf8(&pem).ok()?).ok()
                                })
                                .map(Arc::new);
                        }
                        let key = key
                            .filter(|k| k.n().bit_width() >= 2048 && k.validate().is_ok())
                            .ok_or("credential_unavailable")?;
                        self.private_keys.insert(name.clone(), key);
                    }
                    "rsa-public" | "rsa-public-set" => (),
                    _ => return Err("credential_unavailable"),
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
        if config.keys().any(|k| !self.manifest.config.contains_key(k)) {
            return Err("undeclared_config");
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
    pub(super) fn config_values(&self) -> &Config {
        self.config.as_ref().expect("operation prepared")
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
    fn logs_match(&self, scanner: &Scanner) -> bool {
        if scanner.is_empty() || self.logs.is_empty() {
            return false;
        }
        let mut messages = String::new();
        let mut fields = BTreeMap::<&str, String>::new();
        let mut combined = String::new();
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
    pub(crate) fn finish(self) {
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
    pub(super) fn checked(&mut self) -> Result<()> {
        if self.cancel.flag.load(Ordering::Acquire) {
            self.fail("cancelled")
        } else if (self.clock)() >= self.deadline {
            // A late host return may observe both deadlines; the earlier one owns the error.
            if self.cancel.deadline == Some(self.deadline) {
                self.fail("cancelled")
            } else {
                self.fail("sandbox_timeout")
            }
        } else {
            Ok(())
        }
    }
    fn host_cancel(&self) -> Cancellation {
        Cancellation {
            flag: self.cancel.flag.clone(),
            deadline: Some(self.deadline),
        }
    }
    fn enter(&mut self) -> Result<()> {
        self.checked()?;
        self.calls += 1;
        if self.calls > 128 {
            return self.fail("host_call_limit");
        }
        Ok(())
    }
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
        if total > 32 << 20 || maximum.is_some_and(|m| desired > m) {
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
