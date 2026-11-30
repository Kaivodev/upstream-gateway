use crate::{ConfigField, Manifest, manifest::syntax::base_url_host};
use anyhow::{Result, ensure};
use std::collections::BTreeMap;

impl Manifest {
    pub fn check_config(&self, values: &BTreeMap<String, String>, allow_http: bool) -> Result<()> {
        ensure!(
            values.keys().all(|n| self.config.contains_key(n)),
            "unknown config member"
        );
        for (name, field) in &self.config {
            if let Some(value) = values.get(name) {
                ensure!(field.accepts(value, allow_http), "invalid config value");
            } else {
                ensure!(!field.required, "missing required config member");
            }
        }
        Ok(())
    }
}

impl ConfigField {
    fn accepts(&self, s: &str, allow_http: bool) -> bool {
        let within_max = || self.max.is_some_and(|max| s.len() as i64 <= max);
        match self.r#type.as_str() {
            "string" => {
                !s.is_empty()
                    && within_max()
                    && !s
                        .chars()
                        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
            }
            "digits" => within_max() && !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()),
            "integer" => s.parse::<i64>().is_ok_and(|n| {
                n.to_string() == s
                    && self
                        .min
                        .zip(self.max)
                        .is_some_and(|(min, max)| (min..=max).contains(&n))
            }),
            "boolean" => matches!(s, "true" | "false"),
            "enum" => self
                .values
                .as_ref()
                .is_some_and(|v| v.iter().any(|x| x == s)),
            "base_url" => base_url_host(s, allow_http).is_some(),
            "timezone" => timezone(s),
            _ => false,
        }
    }
}

fn timezone(s: &str) -> bool {
    if s == "Z" {
        return true;
    }
    let [b'+' | b'-', h1, h2, b':', m1, m2] = *s.as_bytes() else {
        return false;
    };
    if ![h1, h2, m1, m2].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let hours = (h1 - b'0') * 10 + h2 - b'0';
    let minutes = (m1 - b'0') * 10 + m2 - b'0';
    hours < 14 && minutes < 60 || hours == 14 && minutes == 0
}
