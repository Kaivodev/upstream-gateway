//! Declarative loopback recording. Capture has no filesystem writer.
mod buyer;
mod callbacks;
mod credentials;
mod diagnosis;
mod gate;
mod http;
mod identity;
mod inbound;
mod recipe;
mod session;
mod transport;
mod wire;
use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::prelude::*;
use diagnosis::{Detail, Diagnosis, SelectorField, ShapeSite};
use plugin_host::{
    abi::v4::replay::Replay,
    engine::{Host, Options},
    environment::Environment,
    package::Fixtures,
};
use plugin_package::{
    Enabled, Mode, Registry, Tier,
    json::{canonical, object},
};
use recipe::{Action, Source};
use rustix::fs::{Mode as FileMode, OFlags, open, openat};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
    net::SocketAddr,
    os::{fd::OwnedFd, unix::fs::MetadataExt},
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

fn directory(path: &Path) -> Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut fd = open(
        if path.is_absolute() { "/" } else { "." },
        flags,
        FileMode::empty(),
    )?;
    for part in path.components() {
        match part {
            Component::RootDir | Component::CurDir => (),
            Component::Normal(p) => fd = openat(fd, p, flags, FileMode::empty())?,
            _ => bail!("invalid path"),
        }
    }
    Ok(fd)
}
fn read(root: &Path, relative: &Path, max: usize) -> Result<Vec<u8>> {
    ensure!(
        !relative.as_os_str().is_empty()
            && relative
                .components()
                .all(|s| matches!(s, Component::Normal(_)))
    );
    let dir = directory(&root.join(relative.parent().context("path")?))?;
    let name = relative.file_name().context("path")?;
    let before = rustix::fs::statat(&dir, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)?;
    ensure!(
        rustix::fs::FileType::from_raw_mode(before.st_mode) == rustix::fs::FileType::RegularFile
            && before.st_nlink == 1
    );
    let fd = openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        FileMode::empty(),
    )?;
    let f = File::from(fd);
    let m = f.metadata()?;
    ensure!(
        m.is_file()
            && m.nlink() == 1
            && m.ino() == before.st_ino as u64
            && m.dev() == before.st_dev as u64
            && m.len() <= max as u64
    );
    let mut b = vec![];
    f.take(max as u64 + 1).read_to_end(&mut b)?;
    ensure!(b.len() <= max);
    Ok(b)
}
fn named(path: &Path) -> Result<&str> {
    path.file_name().and_then(|v| v.to_str()).context("path")
}
#[derive(Debug)]
struct UnresolvedSlot;
impl std::fmt::Display for UnresolvedSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("unresolved slot")
    }
}
impl std::error::Error for UnresolvedSlot {}
fn fixed(e: anyhow::Error, stage: &'static str, diag: &Diagnosis) -> anyhow::Error {
    if let Some(location) = e.downcast_ref::<RecipeLocation>() {
        if matches!(diag.detail, Detail::HeaderPrefix(_)) {
            return anyhow!("record: {location}: {}", diag.detail);
        }
        return anyhow!("record: {location}");
    }
    if e.is::<UnresolvedSlot>() {
        anyhow!("record: unresolved slot")
    } else {
        anyhow!("record: {stage}")
    }
}
pub struct RecordOptions {
    pub check_recipe: bool,
    pub allow_uncommitted: bool,
    pub diagnose: bool,
}
pub fn dispatch_options(
    plugin: &Path,
    recipe: Option<String>,
    sim: Option<String>,
    out: Option<String>,
    options: RecordOptions,
) -> Result<()> {
    let mut diag = Diagnosis::global("config");
    let result = dispatch_inner(plugin, recipe, sim, out, &options, &mut diag);
    if options.diagnose && result.is_err() {
        eprintln!("{diag}");
    }
    result
}

fn dispatch_inner(
    plugin: &Path,
    recipe: Option<String>,
    sim: Option<String>,
    out: Option<String>,
    options: &RecordOptions,
    diag: &mut Diagnosis,
) -> Result<()> {
    let plugin = std::path::absolute(plugin).map_err(|_| anyhow!("record: invalid role"))?;
    let generation = (|| -> Result<_> {
        let family = plugin.parent().context("role")?;
        ensure!(
            (family.ends_with("plugins") && family.parent().is_some_and(|p| p.ends_with("guest")))
                || (matches!(named(&plugin)?, "trade" | "verify")
                    && family.parent().is_some_and(|p| p.ends_with("plugins")))
        );
        let src = read(&plugin, Path::new("manifest.json"), 65536)?;
        Ok((plugin_package::generation(&src)?, src))
    })()
    .map_err(|_| anyhow!("record: invalid role"))?;
    if generation.0 == 3 {
        ensure!(
            recipe.is_none()
                && !options.allow_uncommitted
                && !options.check_recipe
                && !options.diagnose,
            "unknown v3 option"
        );
        return super::record::run(
            &plugin,
            &sim.context("missing --sim")?,
            Path::new(&out.context("missing --out")?),
        );
    }
    ensure!(generation.0 == 4, "record: invalid generation");
    // Install before reading declarations or acquiring any protected material.
    protected_process()?;
    let role = named(&plugin)?;
    let family = plugin.parent().context("record: invalid role")?;
    let root = family
        .parent()
        .and_then(Path::parent)
        .context("record: invalid role")?;
    let recipes = family.join("record");
    let source = object(&generation.1).map_err(|_| anyhow!("record: invalid role"))?;
    let (r, shapes, code) =
        declarations(family, role, &source, recipe, &recipes, diag).map_err(|e| {
            diag.observe(&e);
            fixed(e, "invalid recipe", diag)
        })?;
    *diag = Diagnosis::global("config");
    if options.check_recipe {
        if let Some(s) = sim {
            http::peer(&s).map_err(|_| anyhow!("record: invalid simulator origin"))?;
        }
        return Ok(());
    }
    let peer = http::peer(&sim.context("record: missing simulator")?)
        .map_err(|_| anyhow!("record: invalid simulator origin"))?;
    diag.check = "publish";
    let dest = gate::Destination::new(Path::new(&out.context("record: missing destination")?))
        .map_err(|_| anyhow!("record: invalid destination"))?;
    diag.check = "config";
    let package = (|| -> Result<_> {
        let dir = root.join("dist/build").join(code);
        let bytes = read(&dir, Path::new("manifest.json"), 65536)?;
        let mut built = object(&bytes)?;
        let provenance = built
            .as_object_mut()
            .unwrap()
            .remove("build")
            .context("build")?;
        ensure!(
            built == source
                && (options.allow_uncommitted || provenance["source_commit"] != "uncommitted")
        );
        let registry = Registry::host();
        let caps = registry
            .capabilities()
            .values()
            .filter(|c| c.tier == Tier::Implemented)
            .map(|c| c.name.clone())
            .collect::<Vec<_>>();
        let enabled = Enabled::explicit(registry, &caps, Mode::Development)?;
        let m = plugin_package::admit(&bytes, registry, &enabled, Mode::Development)
            .map_err(|_| anyhow!("admission"))?;
        let wasm = read(&dir, Path::new("plugin.wasm"), 4 << 20)?;
        let host = Host::new(Options::replay(&m.manifest().r#type))?;
        let loaded = host.load_v4(&m, &wasm)?;
        Ok(RolePackage {
            admitted: m,
            wasm,
            host,
            loaded,
        })
    })()
    .map_err(|_| anyhow!("record: invalid role package"))?;

    session::record(r, shapes, &package, peer, dest, diag)
}

struct RolePackage {
    admitted: plugin_package::Admitted,
    wasm: Vec<u8>,
    host: Host,
    loaded: Arc<plugin_host::abi::v4::Loaded>,
}
fn declarations(
    family: &Path,
    role: &str,
    source: &Value,
    recipe: Option<String>,
    recipes: &Path,
    diag: &mut Diagnosis,
) -> Result<(recipe::Recipe, BTreeMap<String, Value>, String)> {
    let (trade, verify) = super::new::codes(named(family)?)?;
    let code = match role {
        "trade" => trade,
        "verify" => verify,
        _ => bail!("role"),
    };
    ensure!(
        source["code"] == code
            && source.get("build").is_none()
            && source["type"]
                == if role == "trade" {
                    "payment"
                } else {
                    "verification"
                }
    );
    // Source manifests omit build provenance. This sentinel is used only for
    // declaration validation. Execution admits the exact built manifest.
    let mut declared = source.clone();
    declared["build"] = json!({"builder":"recipe/1","sdk":"0.0.0","rust":"0.0.0","wasm_tools":"0.0.0","target":"wasm32-unknown-unknown","source_commit":"uncommitted","source_tree_sha256":"0".repeat(64)});
    let manifest = plugin_package::Manifest::parse(&canonical(&declared))?;
    let path = std::path::absolute(recipe.context("recipe")?)?;
    let bytes = read(recipes, path.strip_prefix(recipes)?, 1 << 20)?;
    let (r, s) = recipe::load(&bytes, |p| read(recipes, p, 1 << 20), &manifest, role, diag)?;
    Ok((r, s, code))
}

fn undeclared_header(headers: &BTreeMap<String, Vec<String>>, name: &str) -> Detail {
    headers
        .keys()
        .position(|k| k == name)
        .map_or(Detail::None, Detail::UndeclaredHeader)
}
fn framing(
    headers: &mut BTreeMap<String, Vec<String>>,
    length: usize,
    expected: &serde_json::Map<String, Value>,
) -> Result<()> {
    for name in ["content-length", "connection"] {
        if expected.contains_key(name) {
            continue;
        }
        if let Some(values) = headers.get(name) {
            let valid = values.len() == 1
                && if name == "content-length" {
                    values[0] == length.to_string()
                } else {
                    values[0].eq_ignore_ascii_case("close")
                };
            if !valid {
                return Err(anyhow!("framing").context(undeclared_header(headers, name)));
            }
            headers.remove(name);
        }
    }
    Ok(())
}
fn response_difference(actual: &Value, shape: &Value) -> Result<Option<Detail>> {
    let mut headers = serde_json::from_value(actual["headers"].clone())?;
    let len = BASE64_STANDARD
        .decode(actual["body"].as_str().context("body")?)?
        .len();
    framing(
        &mut headers,
        len,
        shape["headers"].as_object().context("headers")?,
    )?;
    let mut normalized = actual.clone();
    normalized["headers"] = json!(headers);
    Ok((normalized != *shape).then(|| diagnosis::difference(&normalized, shape)))
}
#[derive(Debug)]
struct ScenarioFailure(usize);
impl std::fmt::Display for ScenarioFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "scenario {}", self.0)
    }
}
impl std::error::Error for ScenarioFailure {}
fn protected_process() -> Result<()> {
    use rustix::process::{Resource, Rlimit, setrlimit};
    std::panic::set_hook(Box::new(|_| eprintln!("record: internal failure")));
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(|_| anyhow!("record: process protection failed"))
}

#[cfg(test)]
#[test]
fn protected_panic_has_fixed_output() {
    const CHILD: &str = "S4A2_PANIC_TEST";
    if let Ok(canary) = std::env::var(CHILD) {
        protected_process().unwrap();
        panic!("{canary}");
    }
    let mut key = [0; 24];
    getrandom::fill(&mut key).unwrap();
    let value = plugin_host::package::hex(&key);
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "record_v4::protected_panic_has_fixed_output",
            "--nocapture",
        ])
        .env(CHILD, &value)
        .env("RUST_BACKTRACE", "full")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        output.stderr == b"record: internal failure\n",
        "panic diagnostic changed"
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains(&value));
}

#[derive(Debug)]
struct RecipeLocation {
    scenario: usize,
    action: usize,
    response: Option<usize>,
    slot: Option<usize>,
}
impl std::fmt::Display for RecipeLocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "scenario {} action {}", self.scenario, self.action)?;
        if let Some(n) = self.response {
            write!(f, " response {n}")?;
        } else {
            write!(f, " callback")?;
        }
        if let Some(n) = self.slot {
            write!(f, " slot {n}")?;
        }
        Ok(())
    }
}
impl std::error::Error for RecipeLocation {}
fn located(e: anyhow::Error, scenario: usize, action: usize, site: ShapeSite) -> anyhow::Error {
    let slot = e.downcast_ref::<inbound::SlotError>().map(|s| s.0);
    let selector = e.downcast_ref::<SelectorField>();
    let check = if slot.is_some() || selector.is_some() || e.is::<UnresolvedSlot>() {
        "slot"
    } else {
        "shape"
    };
    let mut diagnosis = Diagnosis::at(scenario, action, check);
    if let Some(field) = selector {
        diagnosis.detail = Detail::Selector {
            site,
            slot,
            field: *field,
        };
    }
    if let Some(detail) = e.downcast_ref::<Detail>() {
        diagnosis.detail = detail.clone();
    }
    let legacy = if e.is::<UnresolvedSlot>() {
        anyhow!(UnresolvedSlot)
    } else {
        anyhow!(RecipeLocation {
            scenario,
            action,
            response: site.response_index(),
            slot
        })
    };
    legacy.context(diagnosis)
}
#[cfg(test)]
#[path = "../../tests/support/record_slots.rs"]
mod slot_tests;
