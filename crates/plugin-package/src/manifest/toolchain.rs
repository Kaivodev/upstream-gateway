use super::{Build, syntax::valid_version};
use anyhow::{Result, ensure};
use serde::Deserialize;
use std::sync::LazyLock;

#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Toolchain {
    pub builder: String,
    pub sdk: String,
    pub rust: String,
    pub wasm_tools: String,
}

pub static PINNED_TOOLCHAIN: LazyLock<Toolchain> = LazyLock::new(|| Toolchain {
    builder: "pluginctl/4".into(),
    sdk: "0.1.0".into(),
    rust: "1.99.1".into(),
    wasm_tools: "1.263.0".into(),
});

pub(super) fn validate_toolchain(
    builder: &str,
    sdk: &str,
    rust: &str,
    wasm_tools: &str,
) -> Result<()> {
    ensure!(
        builder
            .split_once('/')
            .is_some_and(|(name, revision)| !name.is_empty()
                && name
                    .bytes()
                    .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase() || c == b'-')
                && !revision.is_empty()
                && revision.bytes().all(|c| c.is_ascii_digit())),
        "invalid build.builder"
    );
    ensure!(
        [sdk, rust, wasm_tools].into_iter().all(valid_version),
        "invalid build toolchain"
    );
    Ok(())
}

impl Toolchain {
    pub fn matches(&self, build: &Build) -> bool {
        self.builder == build.builder
            && self.sdk == build.sdk
            && self.rust == build.rust
            && self.wasm_tools == build.wasm_tools
    }
}

/// Registration always accepts the pinned tuple in addition to these configured tuples.
#[derive(Default)]
pub struct ToolchainAllowlist(Vec<Toolchain>);

impl ToolchainAllowlist {
    pub fn with_additions(additions: Vec<Toolchain>) -> Result<Self> {
        ensure!(
            additions.len() <= 16,
            "v4_toolchains allows at most 16 additions"
        );
        for (index, tuple) in additions.iter().enumerate() {
            validate_toolchain(&tuple.builder, &tuple.sdk, &tuple.rust, &tuple.wasm_tools)?;
            ensure!(
                tuple != &*PINNED_TOOLCHAIN && !additions[..index].contains(tuple),
                "duplicate v4_toolchains entry"
            );
        }
        Ok(Self(additions))
    }

    pub fn allows(&self, build: &Build) -> bool {
        PINNED_TOOLCHAIN.matches(build) || self.0.iter().any(|toolchain| toolchain.matches(build))
    }
}
