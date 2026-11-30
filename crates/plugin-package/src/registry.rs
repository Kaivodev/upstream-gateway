use crate::json;
use anyhow::{Result, anyhow, ensure};
use serde::Deserialize;
use std::{collections::BTreeMap, sync::LazyLock};

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Implemented,
    Stub,
    Reserved,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
pub enum Risk {
    R0,
    R1,
    R2,
    R3,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReviewKind {
    Human,
    Session,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub id: String,
    pub reviewer: String,
    pub kind: ReviewKind,
    pub date: String,
    pub commit: String,
    pub text: String,
}

impl Review {
    fn valid(&self) -> bool {
        let d = self.date.as_bytes();
        !self.id.trim().is_empty()
            && !self.reviewer.trim().is_empty()
            && !self.text.trim().is_empty()
            && self.commit.len() == 40
            && self
                .commit
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            && d.len() == 10
            && d.iter().enumerate().all(|(i, b)| {
                if matches!(i, 4 | 7) {
                    *b == b'-'
                } else {
                    b.is_ascii_digit()
                }
            })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    pub name: String,
    pub tier: Tier,
    pub risk: Risk,
    pub summary: String,
    pub review: Option<Review>,
    pub frozen_generation: Option<bool>,
}

impl Capability {
    /// ABI v3 is an existing frozen generation: it has no review record and stays enabled by
    /// default although its packages can create refunds. No other name can set the flag.
    pub(crate) fn frozen(&self) -> bool {
        self.frozen_generation == Some(true)
    }
    pub(crate) fn cleared(&self) -> bool {
        self.review.is_some() || self.frozen()
    }
}

pub(crate) fn capability_name(s: &str) -> bool {
    if s.len() > 64 {
        return false;
    }
    let Some((name, major)) = s.split_once('@') else {
        return false;
    };
    let Some((namespace, parts)) = name.split_once('.') else {
        return false;
    };
    let segment = |s: &str, hyphens| {
        s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            && s.bytes().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || hyphens && c == b'-'
            })
    };
    segment(namespace, false)
        && parts.split('.').all(|s| segment(s, true))
        && (1..=4).contains(&major.len())
        && !major.starts_with('0')
        && major.bytes().all(|c| c.is_ascii_digit())
}

#[derive(Debug)]
pub struct Registry {
    capabilities: BTreeMap<String, Capability>,
}

type Lists = BTreeMap<String, Vec<String>>;
static VALUES: LazyLock<Lists> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../registry/values.json")).expect("embedded values")
});
static CODES: LazyLock<Lists> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../registry/codes.json")).expect("embedded codes")
});

impl Registry {
    pub fn host() -> &'static Self {
        static HOST: LazyLock<Registry> = LazyLock::new(|| {
            Registry::parse(include_str!("../registry/capabilities.json"))
                .expect("embedded capabilities")
        });
        &HOST
    }

    pub fn parse(source: &str) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Data {
            capabilities: Vec<Capability>,
        }
        let value = json::object(source.as_bytes())?;
        let data: Data = serde_json::from_value(value)
            .map_err(|_| anyhow!("invalid capability registry fields"))?;
        let mut capabilities = BTreeMap::new();
        for c in data.capabilities {
            ensure!(capability_name(&c.name), "invalid capability name");
            ensure!(!c.summary.trim().is_empty(), "empty capability summary");
            ensure!(
                c.frozen_generation.is_none()
                    || c.frozen_generation == Some(true) && c.name == "abi.v3@1",
                "invalid frozen generation"
            );
            ensure!(
                c.review.as_ref().is_none_or(Review::valid),
                "invalid capability review"
            );
            if capabilities.insert(c.name.clone(), c).is_some() {
                return Err(anyhow!("duplicate capability"));
            }
        }
        Ok(Self { capabilities })
    }

    pub fn capabilities(&self) -> &BTreeMap<String, Capability> {
        &self.capabilities
    }
    pub fn values(kind: &str) -> &[String] {
        VALUES.get(kind).map_or(&[], Vec::as_slice)
    }
    pub fn codes(kind: &str) -> &[String] {
        CODES.get(kind).map_or(&[], Vec::as_slice)
    }
}
