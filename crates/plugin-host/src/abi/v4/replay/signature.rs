//! Stable descriptions of successful host compute calls. Only public fragments are hashed.
use super::super::common::kaivo::crypto::crypto::{Node, Operand};
use super::*;
use serde::Deserialize;

#[derive(Clone, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Atom {
    Secret(String),
    Value(usize),
    Node(usize),
    Sha256(String),
}

#[derive(Clone, Deserialize, PartialEq)]
#[serde(untagged)]
pub(super) enum Part {
    Atom(Atom),
    // One data operand can contain public bytes on either side of a previous result.
    Fragments(Vec<Atom>),
}

#[derive(Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Compute {
    op: String,
    algorithm: String,
    encoding: String,
    key: Option<Atom>,
    parts: Vec<Part>,
}

#[derive(Clone, PartialEq)]
pub(super) struct Descriptor(Vec<Compute>);

impl Descriptor {
    pub fn read(v: &Value, m: &Manifest, previous: usize) -> Result<Self> {
        let mut fields = v
            .as_object()
            .context("expected signature descriptor")?
            .clone();
        let prefix = match fields.remove("prefix") {
            Some(Value::Array(nodes)) if (1..16).contains(&nodes.len()) => nodes,
            None => Vec::new(),
            _ => bail!("invalid compute prefix"),
        };
        let mut nodes = Vec::new();
        for v in prefix.into_iter().chain([Value::Object(fields)]) {
            ensure!(v.is_object(), "expected compute node");
            let n: Compute = serde_json::from_value(v)?;
            n.validate(m, previous, nodes.len())?;
            nodes.push(n);
        }
        Ok(Self(nodes))
    }

    pub fn matches(&self, nodes: &[Node], data: impl Fn(&[u8]) -> Part) -> bool {
        if nodes.len() != self.0.len() {
            return false;
        }
        let operand = |op: &Operand| match op {
            Operand::Secret(s) => Part::Atom(Atom::Secret(s.clone())),
            Operand::Node(i) => Part::Atom(Atom::Node(*i as usize)),
            Operand::Data(d) => data(d),
        };
        self.0.iter().zip(nodes).all(|(expected, node)| {
            expected.op == node.op
                && expected.algorithm == node.algorithm
                && expected.encoding == node.encoding
                && match (&expected.key, &node.key) {
                    (None, None) => true,
                    (Some(key), Some(op)) => operand(op) == Part::Atom(key.clone()),
                    _ => false,
                }
                && expected.parts.len() == node.operands.len()
                && expected
                    .parts
                    .iter()
                    .zip(&node.operands)
                    .all(|(part, op)| *part == operand(op))
        })
    }
}

impl Compute {
    fn validate(&self, m: &Manifest, previous: usize, index: usize) -> Result<()> {
        let valid = |a: &Atom, credential: &str| match a {
            Atom::Secret(s) => m.credentials.get(s).is_some_and(|v| v == credential),
            Atom::Value(n) => (1..=previous).contains(n),
            Atom::Node(n) => *n < index,
            Atom::Sha256(h) => {
                h.len() == 64
                    && h.bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            }
        };
        let kind = match self.op.as_str() {
            "digest" | "hmac" => self.op.as_str(),
            "sign" => "rsa_sign",
            "concat" | "encode" | "decode" => "",
            _ => bail!("invalid compute operation"),
        };
        ensure!(
            if kind.is_empty() {
                self.algorithm.is_empty()
            } else {
                plugin_package::Registry::values(kind).contains(&self.algorithm)
            },
            "invalid compute algorithm"
        );
        ensure!(
            matches!(
                self.encoding.as_str(),
                "raw" | "hex" | "hex-upper" | "base64" | "base64url"
            ) && (self.op != "concat" || self.encoding == "raw")
                && (self.op != "decode"
                    || matches!(self.encoding.as_str(), "hex" | "base64" | "base64url")),
            "invalid compute encoding"
        );
        ensure!(
            match (&self.key, self.op.as_str()) {
                (Some(a @ Atom::Secret(_)), "sign") => valid(a, "rsa-private"),
                (Some(a), "hmac") => !matches!(a, Atom::Sha256(_)) && valid(a, "shared"),
                (None, op) => !matches!(op, "hmac" | "sign"),
                _ => false,
            },
            "invalid compute key"
        );
        ensure!(
            self.parts.iter().all(|p| match p {
                Part::Atom(a) => valid(a, "shared"),
                Part::Fragments(parts) =>
                    parts.len() >= 2
                        && parts
                            .iter()
                            .all(|a| matches!(a, Atom::Value(_) | Atom::Sha256(_))
                                && valid(a, "shared"))
                        && !parts
                            .windows(2)
                            .any(|w| matches!(w, [Atom::Sha256(_), Atom::Sha256(_)])),
            }),
            "invalid compute operand"
        );
        Ok(())
    }
}
