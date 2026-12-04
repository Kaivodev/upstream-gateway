use crate::{Finding, Internal, at};
use anyhow::{Context, Result, anyhow, ensure};
use plugin_host::{
    abi::v4::{Limits, replay::Replay},
    engine::{Host, Options},
    package::{Fixtures, entry_path, file, fixtures, safe_path},
};
use plugin_package::{
    Admitted, Enabled, Mode, Registry, Tier, admit,
    json::{canonical, object},
};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};

fn raw_manifest(dir: &Path) -> Result<Vec<u8>> {
    file(
        dir,
        &dir.join("manifest.json"),
        plugin_package::MANIFEST_BYTES,
    )
}

fn development(bytes: &[u8]) -> Result<Admitted> {
    let registry = Registry::host();
    let names = registry
        .capabilities()
        .values()
        .filter(|c| c.tier == Tier::Implemented)
        .map(|c| c.name.clone())
        .collect::<Vec<_>>();
    let enabled = Enabled::explicit(registry, &names, Mode::Development)?;
    admit(bytes, registry, &enabled, Mode::Development).map_err(|r| {
        let path = if r.names.first().is_some_and(|n| n.starts_with("op.")) {
            "/operations"
        } else if !r.names.is_empty() {
            "/requires"
        } else {
            ""
        };
        let message = r.promotion_message(registry).unwrap_or_else(|| {
            format!("{} {}", r.code.as_str(), r.names.join(" "))
                .trim_end()
                .to_owned()
        });
        Finding::error(path, message).into()
    })
}

pub struct Material {
    pub dir: PathBuf,
    pub admitted: Admitted,
    pub wasm: Vec<u8>,
}
impl Material {
    pub fn read(dir: &Path) -> Result<Self> {
        let dir = entry_path(dir)?;
        for e in fs::read_dir(&dir)? {
            ensure!(
                matches!(
                    e?.file_name().to_str(),
                    Some("manifest.json" | "plugin.wasm" | "fixtures" | "conformance.json")
                ),
                "unexpected package entry"
            );
        }
        let admitted = development(&raw_manifest(&dir)?)?;
        let wasm = at(
            file(&dir, &dir.join("plugin.wasm"), Limits::COMPONENT_BYTES),
            "/component",
        )?;
        Ok(Self {
            dir,
            admitted,
            wasm,
        })
    }
    fn host(&self) -> Result<Host> {
        Host::new(Options::replay(&self.admitted.manifest().r#type)).context(Internal)
    }
    pub fn structure(&self) -> Result<Host> {
        let host = self.host()?;
        at(
            host.load_v4(&self.admitted, &self.wasm)
                .map(|_| ())
                .map_err(Into::into),
            "/component",
        )?;
        Ok(host)
    }
    pub fn fixtures(&self) -> Result<Option<Fixtures>> {
        let path = self.dir.join("fixtures");
        safe_path(&self.dir, &path)?;
        if !path.try_exists()? {
            return Ok(None);
        }
        if !fs::metadata(&path)?.is_dir() {
            return Err(Finding::error("/fixtures", "expected a fixture directory").into());
        }
        at(fixtures(&self.dir), "/fixtures").map(Some)
    }
    pub fn replay(&self, host: Host, f: &Fixtures) -> Result<Replay> {
        at(
            Replay::with_host(host, &self.admitted, &self.wasm, f),
            "/fixtures",
        )
    }
    pub fn value(&self) -> Result<Value> {
        object(self.admitted.original_bytes())
    }
}

fn crate_toml(root: &Path, path: &Path) -> Result<Option<toml::Value>> {
    safe_path(root, path)?;
    if !path.try_exists()? {
        return Ok(None);
    }
    let bytes = file(root, path, plugin_package::MANIFEST_BYTES)?;
    Ok(Some(
        toml::from_str(std::str::from_utf8(&bytes)?).map_err(|_| anyhow!("invalid crate TOML"))?,
    ))
}

pub fn source(dir: &Path) -> Result<Value> {
    let dir = entry_path(dir)?;
    let family_dir = dir.parent().context("missing family")?;
    let family = family_dir
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid family")?;
    let role = dir
        .file_name()
        .and_then(|s| s.to_str())
        .context("missing role")?;
    ensure!(
        family_dir.parent().is_some_and(|p| p.ends_with("plugins"))
            && matches!(role, "trade" | "verify"),
        "expected plugins/<family>/<trade|verify>"
    );
    ensure!(
        (2..=25).contains(&family.len())
            && family.as_bytes()[0].is_ascii_lowercase()
            && family.split('-').all(|s| !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())),
        "invalid family name"
    );
    let trade = family.replace('-', "_");
    let (code, kind) = if role == "trade" {
        (trade, "payment")
    } else {
        (format!("{trade}_verify"), "verification")
    };
    let mut raw = object(&raw_manifest(&dir)?)?;
    for (key, expected) in [("code", code.as_str()), ("type", kind)] {
        if raw[key] != expected {
            return Err(Finding::error(
                &format!("/{key}"),
                format!("expected {expected} for source role"),
            )
            .into());
        }
    }
    if raw.get("build").is_some() {
        return Err(Finding::error("/build", "source must omit build").into());
    }
    raw["build"] = json!({"builder":"lint/1","sdk":"0.0.0","rust":"0.0.0","wasm_tools":"0.0.0","target":"wasm32-unknown-unknown","source_commit":"uncommitted","source_tree_sha256":"0".repeat(64)});
    let admitted = development(&canonical(&raw))?;
    let m = admitted.manifest();
    if let Some(t) = crate_toml(family_dir, &dir.join("Cargo.toml"))? {
        let dep = t
            .get("dependencies")
            .context("missing crate dependencies")?;
        ensure!(
            t.get("package")
                .and_then(|p| p.get("name"))
                .and_then(|s| s.as_str())
                == Some(&format!("{family}-{role}"))
                && dep
                    .get("protocol")
                    .and_then(|p| p.get("package"))
                    .and_then(|s| s.as_str())
                    == Some(&format!("{family}-protocol")),
            "unexpected role or protocol crate name"
        );
        let sdk = dep
            .get("kaivo-upstream-sdk")
            .context("missing SDK dependency")?;
        let features = sdk
            .get("features")
            .and_then(|v| v.as_array())
            .context("missing SDK operation features")?;
        let mut actual = features
            .iter()
            .map(|v| v.as_str().context("invalid SDK feature"))
            .collect::<Result<Vec<_>>>()?;
        let mut expected: Vec<_> = m.operations.iter().map(|s| s.replace('_', "-")).collect();
        actual.sort_unstable();
        expected.sort();
        ensure!(
            actual == expected,
            "SDK features disagree with declared operations"
        );
    }
    if let Some(t) = crate_toml(family_dir, &family_dir.join("protocol/Cargo.toml"))? {
        ensure!(
            t.get("package")
                .and_then(|p| p.get("name"))
                .and_then(|s| s.as_str())
                == Some(&format!("{family}-protocol")),
            "unexpected protocol crate name"
        );
    }
    raw.as_object_mut().unwrap().remove("build");
    Ok(raw)
}

pub fn previous(dir: &Path) -> Result<Value> {
    let path = entry_path(dir)?;
    if path.join("plugin.wasm").try_exists()?
        || object(&raw_manifest(&path)?)?.get("build").is_some()
    {
        let p = Material::read(&path)?;
        p.structure()?;
        let mut v = p.value()?;
        v.as_object_mut().unwrap().remove("build");
        Ok(v)
    } else {
        source(&path)
    }
}
