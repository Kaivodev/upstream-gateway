use super::conformance::Options;
use anyhow::Result;
use serde_json::Value;

pub fn run(opts: &Options) -> Result<Value> {
    let role = opts.path("--plugin");
    plugin_conformance::lint::run(
        role.or(opts.path("--dir")).unwrap(),
        role.is_some(),
        opts.path("--previous"),
    )
}
