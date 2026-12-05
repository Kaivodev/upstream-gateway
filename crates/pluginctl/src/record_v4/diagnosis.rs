//! Only reviewed names, fixed field names and numeric coordinates cross the stderr boundary.
use super::*;
use std::fmt::{self, Display};

#[derive(Clone, Debug, Default)]
pub(super) enum Detail {
    #[default]
    None,
    Header(String),
    HeaderPrefix(String),
    UndeclaredHeader(usize),
    BodyOffset(usize),
    Selector {
        site: ShapeSite,
        slot: Option<usize>,
        field: SelectorField,
    },
}

#[derive(Clone, Copy, Debug)]
pub(super) enum ShapeSite {
    Callback,
    Response { index: usize, array: bool },
}
impl ShapeSite {
    pub fn response_index(self) -> Option<usize> {
        match self {
            Self::Callback => None,
            Self::Response { index, .. } => Some(index),
        }
    }
}
impl Display for ShapeSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Callback => f.write_str(".wait_callback.shape"),
            Self::Response { index, array: true } => write!(f, ".response_shape[{index}]"),
            Self::Response { .. } => f.write_str(".response_shape"),
        }
    }
}

impl Display for Detail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeaderPrefix(name) => {
                write!(f, "header {name} does not start with the declared prefix")
            }
            _ => f.write_str("shape"),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum SelectorField {
    At,
    Part(usize),
    Nonce,
    Aad,
    Buyer(usize),
    PlaintextBuyer(usize),
}
impl Display for SelectorField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::At => f.write_str(".at"),
            Self::Part(i) => write!(f, ".parts_from[{i}]"),
            Self::Nonce => f.write_str(".nonce_from"),
            Self::Aad => f.write_str(".aad_from"),
            Self::Buyer(i) => write!(f, ".buyer_fields[{i}].at"),
            Self::PlaintextBuyer(i) => write!(f, ".plaintext_buyer_fields[{i}].at"),
        }
    }
}

// Compare normalized headers first. A wire-only name can contribute only an ordinal.
pub(super) fn difference(actual: &Value, expected: &Value) -> Detail {
    if let (Some(h), Some(reviewed)) = (
        actual["headers"].as_object(),
        expected["headers"].as_object(),
    ) {
        let declared = reviewed.iter().find(|(k, v)| h.get(*k) != Some(*v));
        let extra = h
            .keys()
            .enumerate()
            .find(|(_, k)| !reviewed.contains_key(*k));
        if let Some((i, name)) = extra
            && declared.is_none_or(|(k, _)| name < k)
        {
            return Detail::UndeclaredHeader(i);
        }
        if let Some((name, _)) = declared {
            return Detail::Header(name.to_ascii_lowercase());
        }
    }
    if actual["body"] != expected["body"] {
        let decode = |v: &Value| BASE64_STANDARD.decode(v["body"].as_str()?).ok();
        if let (Some(a), Some(b)) = (decode(actual), decode(expected)) {
            return Detail::BodyOffset(a.iter().zip(&b).take_while(|(x, y)| x == y).count());
        }
    }
    Detail::None
}

#[derive(Clone, Debug)]
pub(super) struct Diagnosis {
    pub check: &'static str,
    pub scenario: Option<usize>,
    pub action: Option<usize>,
    pub detail: Detail,
}
impl Diagnosis {
    pub fn global(check: &'static str) -> Self {
        Self {
            check,
            scenario: None,
            action: None,
            detail: Detail::None,
        }
    }
    pub fn at(scenario: usize, action: usize, check: &'static str) -> Self {
        Self {
            scenario: Some(scenario),
            action: Some(action),
            ..Self::global(check)
        }
    }
    pub fn observe(&mut self, error: &anyhow::Error) {
        if let Some(d) = error.downcast_ref::<Self>() {
            self.clone_from(d);
        } else if let Some(detail) = error.downcast_ref::<Detail>() {
            self.check = "shape";
            self.detail = detail.clone();
        } else if error.is::<UnresolvedSlot>() {
            self.check = "slot";
        }
    }
    pub fn guard_header(&mut self, safe: impl FnOnce(&str) -> bool) {
        if let Detail::Header(name) | Detail::HeaderPrefix(name) = &self.detail
            && !safe(name)
        {
            self.detail = Detail::None;
        }
    }
}
impl Display for Diagnosis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let index = |n: Option<usize>| n.map_or_else(|| "-".into(), |n| n.to_string());
        write!(
            f,
            "record: diagnose scenario={} action={} check={}",
            index(self.scenario),
            index(self.action),
            self.check
        )?;
        match &self.detail {
            Detail::None => Ok(()),
            Detail::Header(name) | Detail::HeaderPrefix(name) => write!(f, " header={name}"),
            Detail::UndeclaredHeader(i) => write!(f, " undeclared-header={i}"),
            Detail::BodyOffset(i) => write!(f, " body-offset={i}"),
            Detail::Selector { site, slot, field } => {
                write!(
                    f,
                    " path=scenarios[{}].actions[{}]",
                    index(self.scenario),
                    index(self.action)
                )?;
                write!(f, "{site}")?;
                if let Some(i) = slot {
                    write!(f, ".slots[{i}]")?;
                }
                write!(f, "{field}")
            }
        }
    }
}
