use super::conformance::Options;
use anyhow::Result;
use serde_json::Value;

pub fn run(opts: &Options) -> Result<Value> {
    plugin_conformance::inspect::run(
        opts.path("--dir").unwrap(),
        opts.path("--previous"),
        opts.path("--declarations"),
        opts.path("--previous-declarations"),
    )
}
