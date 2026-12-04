use crate::json;
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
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

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReviewKind {
    Human,
    Session,
}

/// `commit` identifies the docs repository revision holding the review at `text`.
/// A gateway commit cannot name its own hash.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub id: String,
    pub reviewer: String,
    pub kind: ReviewKind,
    pub date: String,
    pub commit: String,
    pub text: String,
    pub files: Vec<String>,
}

impl Review {
    fn valid(&self) -> bool {
        let d = self.date.as_bytes();
        !self.id.trim().is_empty()
            && !self.reviewer.trim().is_empty()
            && !self.text.trim().is_empty()
            && (1..=64).contains(&self.files.len())
            && self.files.windows(2).all(|pair| pair[0] < pair[1])
            && self.files.iter().all(|path| {
                path.is_ascii()
                    && !path.contains("..")
                    && !path.contains(['\0', '\\'])
                    && !matches!(path.as_bytes(), [b'a'..=b'z' | b'A'..=b'Z', b':', ..])
                    && path.split('/').all(|part| !matches!(part, "" | "."))
            })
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

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Promotion {
    pub work: String,
    pub person_days: f64,
}

impl std::fmt::Display for Promotion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let unit = if self.person_days == 1.0 {
            "person-day"
        } else {
            "person-days"
        };
        write!(f, "about {} {unit} for {}", self.person_days, self.work)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    pub name: String,
    pub tier: Tier,
    pub risk: Risk,
    pub summary: String,
    pub promotion: Option<Promotion>,
    pub review: Option<Review>,
    pub frozen_generation: Option<bool>,
}

impl Capability {
    /// ABI v3 is an existing frozen generation: it has no review record and stays enabled by
    /// default although its packages can create refunds. No other name can set the flag.
    pub(crate) fn frozen(&self) -> bool {
        self.frozen_generation == Some(true)
    }
    pub fn cleared(&self) -> bool {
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
            capabilities: Vec<serde_json::Value>,
        }
        let value = json::strict_object::<true>(source.as_bytes())?;
        let data: Data = serde_json::from_value(value)
            .map_err(|_| anyhow!("invalid capability registry fields"))?;
        let mut capabilities = BTreeMap::new();
        let mut estimates = BTreeMap::new();
        for row in data.capabilities {
            ensure!(
                row.is_object() && row.get("promotion").is_none_or(|p| p.is_object()),
                "expected named capability and promotion fields"
            );
            let c: Capability = serde_json::from_value(row)
                .map_err(|_| anyhow!("invalid capability registry fields"))?;
            ensure!(
                c.promotion.is_some() == (c.tier == Tier::Stub),
                "only stubs require promotion"
            );
            if let Some(p) = &c.promotion {
                ensure!(
                    (1..=120).contains(&p.work.len())
                        && p.work.bytes().all(|b| (b' '..=b'~').contains(&b)),
                    "invalid promotion work"
                );
                let days = p.person_days;
                ensure!(
                    days > 0.0 && days <= 20.0 && (days * 2.0).fract() == 0.0,
                    "invalid promotion person-days"
                );
                ensure!(
                    estimates
                        .insert(p.work.clone(), days)
                        .is_none_or(|prev| prev == days),
                    "inconsistent promotion estimate"
                );
            }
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
