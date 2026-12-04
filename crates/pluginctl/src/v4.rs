//! Development admission and exact-byte packaging of v4 family components.
use anyhow::{Context, Result, anyhow, ensure};
use plugin_host::{
    abi::v4::replay::{Digests, Replay},
    engine::{Host, Options},
    package::{Fixtures, entry_path, file, fixtures, safe_path},
};
use plugin_package::{Admitted, Enabled, Mode, Registry, Tier, admit, json};
use std::{
    fs,
    path::{Component, Path, PathBuf},
    process::Command,
};

pub fn generation(dir: &Path) -> Result<u64> {
    let dir = entry_path(dir)?;
    let version = plugin_package::generation(&file(
        &dir,
        &dir.join("manifest.json"),
        plugin_package::MANIFEST_BYTES,
    )?)?;
    ensure!(matches!(version, 3 | 4), "unknown ABI generation");
    Ok(version)
}

fn development(bytes: &[u8]) -> Result<Admitted> {
    let registry = Registry::host();
    let implemented = registry
        .capabilities()
        .values()
        .filter(|c| c.tier == Tier::Implemented)
        .map(|c| c.name.clone())
        .collect::<Vec<_>>();
    let enabled = Enabled::explicit(registry, &implemented, Mode::Development)?;
    admit(bytes, registry, &enabled, Mode::Development).map_err(|r| {
        match r.promotion_message(registry) {
            Some(message) => anyhow!(message),
            None => anyhow!("{}: {:?}", r.code.as_str(), r.names),
        }
    })
}

pub struct Material {
    pub(super) manifest: Admitted,
    pub(super) wasm: Vec<u8>,
}
impl Material {
    fn read(dir: &Path) -> Result<Self> {
        let bytes = file(
            dir,
            &dir.join("manifest.json"),
            plugin_package::MANIFEST_BYTES,
        )?;
        Self::admitted(dir, &bytes)
    }
    fn admitted(dir: &Path, bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            manifest: development(bytes)?,
            wasm: file(dir, &dir.join("plugin.wasm"), 4 << 20)?,
        })
    }
    fn publish(&self, samples: &Fixtures, out: &Path, source: &Path) -> Result<()> {
        super::build::write_bytes(
            self.manifest.original_bytes(),
            &self.wasm,
            samples,
            out,
            source,
        )
    }
}

fn source(plugin: &Path) -> Result<(PathBuf, String, String)> {
    ensure!(
        !plugin.components().any(|c| c == Component::ParentDir),
        "parent traversal"
    );
    let abs = std::path::absolute(plugin)?;
    let parts = abs.ancestors().take(4).collect::<Vec<_>>();
    ensure!(
        parts.len() == 4 && parts[2].ends_with("plugins"),
        "expected plugins/<family>/<role>"
    );
    let root = parts[3].canonicalize()?;
    let rel = abs.strip_prefix(parts[3])?;
    safe_path(&root, &root.join(rel))?;
    let name = |p: &Path| {
        p.file_name()
            .and_then(|n| n.to_str())
            .map(str::to_owned)
            .context("invalid family path")
    };
    let (family, role) = (name(parts[1])?, name(parts[0])?);
    super::new::codes(&family)?;
    ensure!(
        matches!(role.as_str(), "trade" | "verify"),
        "invalid family role"
    );
    Ok((root, family, role))
}

const BUILDER: &str = include_str!("../../../scripts/build-v4.py");
fn helper(root: &Path, args: &[&std::ffi::OsStr]) -> Result<()> {
    let mut cmd = Command::new("python3");
    cmd.args(["-I", "-B", "-c", BUILDER])
        .arg(root)
        .args(args)
        .env(
            "KAIVO_PINNED_CONFIG",
            include_str!("../../../build-config.json"),
        )
        .env(
            "KAIVO_VALIDATOR_SHA256",
            plugin_host::package::digest(BUILDER.as_bytes()),
        );
    let result = cmd.output()?;
    ensure!(
        result.status.success(),
        "v4 builder: {}",
        String::from_utf8_lossy(&result.stderr).trim()
    );
    Ok(())
}

// Recorder entry point. Does not need a fixture directory.
pub fn component(plugin: &Path, commit: &str) -> Result<Material> {
    let (root, family, role) = source(plugin)?;
    let tmp = tempfile::tempdir()?;
    helper(
        &root,
        &[
            "build".as_ref(),
            family.as_ref(),
            role.as_ref(),
            tmp.path().as_os_str(),
            commit.as_ref(),
        ],
    )?;
    let generated = file(
        tmp.path(),
        &tmp.path().join("manifest.json"),
        plugin_package::MANIFEST_BYTES,
    )?;
    let material = Material::admitted(tmp.path(), &json::canonical(&json::object(&generated)?))?;
    let m = material.manifest.manifest();
    let (trade, verify) = super::new::codes(&family)?;
    let (code, kind) = if role == "trade" {
        (trade, "payment")
    } else {
        (verify, "verification")
    };
    ensure!(
        m.code == code && m.r#type == kind,
        "role manifest disagrees with source path"
    );
    Host::new(Options::replay(kind))?.load_v4(&material.manifest, &material.wasm)?;
    Ok(material)
}

fn build_fixtures(plugin: &Path) -> Result<Fixtures> {
    let dir = plugin.join("fixtures");
    safe_path(plugin, &dir)?;
    if !dir.try_exists()? || fs::read_dir(&dir)?.next().transpose()?.is_none() {
        return Ok(Fixtures::new());
    }
    fixtures(plugin)
}

pub fn build(plugin: &Path, out: &Path, allow: bool) -> Result<()> {
    let (root, _, _) = source(plugin)?;
    let dest = entry_path(out)?;
    for name in [
        "plugins",
        "sdk",
        "third_party",
        "crates",
        "guest",
        "scripts",
        "wit",
        ".git",
    ] {
        ensure!(!dest.starts_with(root.join(name)), "output overlaps source");
    }
    let commit = super::build::source_commit(&root).or_else(|_| {
        ensure!(allow, "uncommitted source requires --allow-uncommitted");
        Ok::<_, anyhow::Error>("uncommitted".into())
    })?;
    let m = component(plugin, &commit)?;
    let samples = build_fixtures(plugin)?;
    if commit != "uncommitted" {
        ensure!(
            super::build::source_commit(&root)? == commit,
            "sources changed during build"
        );
        // Ignored fixtures are absent from a clean checkout even when git status is empty.
        for path in samples
            .keys()
            .map(|s| plugin.join(s))
            .chain([plugin.join("manifest.json")])
        {
            super::build::checked(
                Command::new("git")
                    .arg("-C")
                    .arg(&root)
                    .args(["ls-files", "--error-unmatch", "--"])
                    .arg(path.canonicalize()?),
            )?;
        }
    }
    m.publish(&samples, out, plugin)
}

pub struct Package {
    component: Material,
    samples: Fixtures,
}
impl Package {
    pub fn read(dir: &Path) -> Result<Self> {
        let dir = entry_path(dir)?;
        for entry in fs::read_dir(&dir)? {
            ensure!(
                matches!(
                    entry?.file_name().to_str(),
                    Some("manifest.json" | "plugin.wasm" | "fixtures")
                ),
                "unexpected package entry"
            );
        }
        Ok(Self {
            component: Material::read(&dir)?,
            samples: fixtures(&dir)?,
        })
    }
    fn run(&self) -> Result<(Vec<u8>, Digests)> {
        let report = Replay::new(
            &self.component.manifest,
            &self.component.wasm,
            &self.samples,
        )?
        .run()?;
        let digests = report.digests().context("fixture regression failed")?;
        Ok((report.bytes().to_vec(), digests))
    }
    pub fn package(&self, dir: &Path, out: &Path) -> Result<()> {
        self.run()?;
        self.component.publish(&self.samples, out, dir)
    }
    pub fn replay(&self, out: &Path) -> Result<()> {
        let (bytes, d) = self.run()?;
        fs::write(out, bytes)?;
        println!(
            "package_sha256 {}\nfixtures_sha256 {}\nregression_sha256 {}",
            d.package, d.fixtures, d.report
        );
        Ok(())
    }
    pub fn verify(&self, repo: &Path) -> Result<()> {
        let m = self.component.manifest.manifest();
        let commit = &m.build.source_commit;
        ensure!(commit != "uncommitted", "uncommitted package");
        let (base, role) = if m.r#type == "verification" {
            (
                m.code
                    .strip_suffix("_verify")
                    .context("invalid verification code")?,
                "verify",
            )
        } else {
            (m.code.as_str(), "trade")
        };
        let family = base.replace('_', "-");
        super::new::codes(&family)?;
        let tmp = tempfile::tempdir()?;
        helper(
            &repo.canonicalize()?,
            &[
                "checkout".as_ref(),
                family.as_ref(),
                role.as_ref(),
                tmp.path().as_os_str(),
                commit.as_ref(),
            ],
        )?;
        let path = tmp.path().join("plugins").join(&family).join(role);
        let rebuilt = Self {
            component: component(&path, commit)?,
            samples: fixtures(&path)?,
        };
        ensure!(
            self.component.manifest.original_bytes() == rebuilt.component.manifest.original_bytes(),
            "clean-commit manifest differs (closure {} vs {})",
            m.build.source_tree_sha256,
            rebuilt
                .component
                .manifest
                .manifest()
                .build
                .source_tree_sha256
        );
        ensure!(
            self.component.wasm == rebuilt.component.wasm,
            "clean-commit wasm differs"
        );
        ensure!(
            self.samples == rebuilt.samples,
            "clean-commit fixtures differ"
        );
        let (_, a) = self.run()?;
        let (_, b) = rebuilt.run()?;
        ensure!(
            (a.package, a.fixtures, a.report) == (b.package, b.fixtures, b.report),
            "replay digests differ"
        );
        println!("verified {}", m.code);
        Ok(())
    }
}
