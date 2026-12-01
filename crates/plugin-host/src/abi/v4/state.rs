use super::{Loaded, runtime, types};
// S3c replaces the v3 scanner with the v4 log scanner.
use crate::abi::v3::replay::Scanner;
use crate::environment::{Cancellation, Environment};
use plugin_package::Manifest;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::Ordering},
    time::Instant,
};
use wasmtime::{Error, ResourceLimiter, Result};

pub(crate) struct State {
    pub(super) manifest: Arc<Manifest>,
    env: Arc<dyn Environment>,
    pub(super) cancel: Cancellation,
    pub(super) deadline: Instant,
    config: Option<BTreeMap<String, String>>,
    private: Scanner,
    calls: u32,
    random_bytes: usize,
    logs: Vec<Value>,
    log_bytes: usize,
    pub(super) memory: usize,
    pub(super) fault: Option<&'static str>,
}
impl State {
    #[allow(dead_code)] // The v4 operation driver will construct one state per operation.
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
            config: None,
            private,
            deadline: Instant::now(),
            calls: 0,
            random_bytes: 0,
            logs: vec![],
            log_bytes: 0,
            memory: 0,
            fault: None,
        }
    }

    /// Consume the operation's buffer once, after the last step (including failure).
    #[allow(dead_code)]
    pub(crate) fn finish(self) {
        let mut messages = String::new();
        let mut fields = BTreeMap::<&str, String>::new();
        let mut combined = String::new();
        for log in &self.logs {
            if self.private.value(log) {
                return;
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
        if self.private.bytes(messages.as_bytes())
            || self.private.bytes(combined.as_bytes())
            || fields.values().any(|v| self.private.bytes(v.as_bytes()))
        {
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
        } else if Instant::now() >= self.deadline {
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
        Ok(bytes)
    }

    fn log(&mut self, level: String, message: String, fields: Vec<(String, String)>) -> Result<()> {
        self.enter()?;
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
