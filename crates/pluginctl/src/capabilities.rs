use super::conformance::Options;
use anyhow::Result;
use serde_json::Value;

pub fn run(opts: &Options) -> Result<Value> {
    plugin_conformance::coverage::listing(
        opts.get("--tier"),
        opts.get("--risk"),
        opts.get("--reviewer"),
        opts.get("--unreviewed").is_some(),
        opts.repo.as_deref(),
    )
}
