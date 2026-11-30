//! Re-run the release's recorded packages through the current public host API.
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
    sync::Mutex,
    thread,
    time::Instant,
};
use upstream_host::{
    json,
    package::{Manifest, Package, digest, file},
    replay::Replay,
};

fn corpus_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(env::var_os("KAIVO_CORPUS_DIR").unwrap_or_else(|| "testdata/corpus".into()))
}

fn is_digest(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    code: String,
    version: String,
    source_commit: String,
    origins: Vec<String>,
    manifest: String,
    wasm: String,
    report: String,
    fixtures: BTreeMap<String, String>,
    fixtures_sha256: String,
    component_sha256: String,
    regression_sha256: String,
}

impl Record {
    fn label(&self) -> String {
        format!(
            "{} {} [{}]",
            self.code,
            self.version,
            self.origins.join(", ")
        )
    }

    fn blobs(&self) -> impl Iterator<Item = &String> {
        [&self.manifest, &self.wasm, &self.report]
            .into_iter()
            .chain(self.fixtures.values())
    }
}

fn names(dir: &Path) -> Result<BTreeSet<String>> {
    ensure!(
        fs::symlink_metadata(dir)?.is_dir(),
        "expected directory {}",
        dir.display()
    );
    fs::read_dir(dir)?
        .map(|entry| {
            entry?
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("invalid UTF-8 filename"))
        })
        .collect()
}

fn read(root: &Path, relative: &Path) -> Result<Vec<u8>> {
    file(root, &root.join(relative), usize::MAX - 1).with_context(|| relative.display().to_string())
}

fn blob(root: &Path, key: &str) -> Result<Vec<u8>> {
    ensure!(is_digest(key), "invalid blob name: {key}");
    let raw = read(root, &Path::new("blobs").join(key))?;
    ensure!(digest(&raw) == key, "blob hash mismatch: {key}");
    Ok(raw)
}

fn report_difference(expected: &Value, actual: &Value) -> String {
    let cases = |v: &Value| v["cases"].as_array().map_or(0, Vec::len);
    for i in 0..cases(expected).max(cases(actual)) {
        let (old, new) = (&expected["cases"][i], &actual["cases"][i]);
        if old != new {
            if let Some(path) = old["path"].as_str()
                && new["path"] == path
            {
                return format!("first differing case: {path}");
            }
            return format!(
                "first differing case at index {i}: expected {}, got {}",
                old["path"].as_str().unwrap_or("<missing>"),
                new["path"].as_str().unwrap_or("<missing>")
            );
        }
    }
    "report metadata differs".to_owned()
}

fn replay(root: &Path, key: &str, rec: &Record) -> Result<()> {
    ensure!(
        !rec.origins.is_empty()
            && rec.origins.iter().all(|s| !s.is_empty())
            && rec.origins.windows(2).all(|pair| pair[0] < pair[1]),
        "expected sorted unique origins"
    );
    let raw = blob(root, &rec.manifest).context("manifest")?;
    let manifest = Manifest::parse(&raw)?;
    ensure!(
        json::canonical(&serde_json::to_value(&manifest)?) == raw,
        "noncanonical manifest"
    );
    ensure!(
        manifest.code == rec.code
            && manifest.version == rec.version
            && manifest.build.source_commit == rec.source_commit
            && rec.source_commit != "uncommitted",
        "manifest identity mismatch"
    );
    let package = Package {
        manifest,
        wasm: blob(root, &rec.wasm).context("component")?,
        fixtures: rec
            .fixtures
            .iter()
            .map(|(path, key)| {
                ensure!(!path.contains('\0'), "invalid fixture path");
                Ok((path.clone(), blob(root, key).with_context(|| path.clone())?))
            })
            .collect::<Result<_>>()?,
    };
    ensure!(package.hash() == key, "package_sha256 mismatch");
    ensure!(
        package.fixture_hash() == rec.fixtures_sha256,
        "fixtures_sha256 mismatch"
    );
    ensure!(
        digest(&package.wasm) == rec.component_sha256,
        "component_sha256 mismatch"
    );
    let raw = blob(root, &rec.report).context("report")?;
    ensure!(
        digest(&raw) == rec.regression_sha256,
        "regression_sha256 mismatch"
    );
    let expected: Value = serde_json::from_slice(&raw)?;
    ensure!(json::canonical(&expected) == raw, "noncanonical report");
    let actual = Replay::new(&package)?.run()?;
    ensure!(
        json::canonical(&actual) == raw,
        "{}",
        report_difference(&expected, &actual)
    );
    ensure!(
        actual["passed"] == true,
        "failed case: {}",
        actual["cases"]
            .as_array()
            .and_then(|cases| cases.iter().find(|c| c["passed"] != true))
            .and_then(|c| c["path"].as_str())
            .unwrap_or("<unknown>")
    );
    Ok(())
}

// Collect index and package failures independently so a broken release cannot hide a later one.
fn verify(root: &Path) -> Result<()> {
    let directory = fs::File::open(root)?;
    directory.lock_shared()?;
    let top = names(root)?;
    ensure!(
        top.contains("packages") || top.contains("blobs") || top.contains("corpus.lock"),
        "empty corpus"
    );
    let mut errors = Vec::new();
    for name in &top {
        if !matches!(
            name.as_str(),
            "README.md" | "packages" | "blobs" | "corpus.lock"
        ) {
            errors.push(format!("unexpected corpus entry: {name}"));
        }
    }
    let mut lock = Vec::new();
    let mut references = BTreeSet::new();
    let mut jobs = Vec::new();
    for name in names(&root.join("packages")).context("packages")? {
        let result = (|| -> Result<()> {
            let key = name
                .strip_suffix(".json")
                .filter(|s| is_digest(s))
                .context("invalid package name")?;
            let raw = read(root, &Path::new("packages").join(&name))?;
            let value: Value = serde_json::from_slice(&raw)?;
            let canonical = json::canonical(&value);
            let rec: Record = serde_json::from_value(value)?;
            ensure!(
                canonical == raw,
                "{}: noncanonical package record",
                rec.label()
            );
            lock.push((format!("{}  packages/{name}\n", digest(&raw)), rec.label()));
            references.extend(rec.blobs().cloned());
            jobs.push((key.to_owned(), rec));
            Ok(())
        })();
        if let Err(err) = result {
            errors.push(format!("{name}: {err:#}"));
        }
    }
    if jobs.is_empty() {
        errors.push("empty corpus (no readable packages)".into());
    }
    match read(root, Path::new("corpus.lock")) {
        Ok(bytes) => {
            let lines = bytes.split_inclusive(|&b| b == b'\n');
            if !lines
                .clone()
                .eq(lock.iter().map(|(line, _)| line.as_bytes()))
            {
                errors.push("corpus.lock mismatch".into());
                let present: BTreeSet<_> = lines.collect();
                for (line, label) in lock {
                    if !present.contains(line.as_bytes()) {
                        errors.push(format!("{label}: missing lock line {}", line.trim_end()));
                    }
                }
            }
        }
        Err(err) => errors.push(format!("{err:#}")),
    }
    match names(&root.join("blobs")) {
        Ok(available) => {
            for key in available.difference(&references) {
                errors.push(format!("unreferenced blob: {key}"));
            }
        }
        Err(err) => errors.push(format!("blobs: {err:#}")),
    }

    let workers = jobs.len().min(4);
    let queue = Mutex::new(jobs.into_iter());
    let failures = Mutex::new(errors);
    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let Some((key, rec)) = queue.lock().unwrap().next() else {
                        break;
                    };
                    let start = Instant::now();
                    let result = replay(root, &key, &rec);
                    eprintln!(
                        "corpus {} {key} {:.3}s",
                        rec.label(),
                        start.elapsed().as_secs_f64()
                    );
                    if let Err(err) = result {
                        failures
                            .lock()
                            .unwrap()
                            .push(format!("{} {key}: {err:#}", rec.label()));
                    }
                }
            });
        }
    });
    let mut errors = failures.into_inner().unwrap();
    errors.sort();
    ensure!(errors.is_empty(), "{}", errors.join("\n"));
    Ok(())
}

#[test]
fn released_packages_replay() -> Result<()> {
    verify(&corpus_root())
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self> {
        loop {
            let path = env::temp_dir().join(format!("kaivo-corpus-{:016x}", getrandom::u64()?));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err.into()),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn detects_tampered_corpus() -> Result<()> {
    let source = corpus_root();
    let scratch = Scratch::new()?;
    let root = &scratch.0;
    let name = names(&source.join("packages"))
        .context("empty or unreadable corpus")?
        .pop_first()
        .context("empty corpus")?;
    let entry = Path::new("packages").join(&name);
    let raw = read(&source, &entry)?;
    let rec: Record = serde_json::from_slice(&raw)?;
    fs::create_dir(root.join("blobs"))?;
    fs::create_dir(root.join("packages"))?;
    fs::write(root.join(&entry), &raw)?;
    let lock = |raw: &[u8]| format!("{}  packages/{name}\n", digest(raw));
    fs::write(root.join("corpus.lock"), lock(&raw))?;
    for key in rec.blobs() {
        fs::write(root.join("blobs").join(key), blob(&source, key)?)?;
    }
    let rejects = |reason: &str| -> Result<()> {
        let Err(err) = verify(root) else {
            bail!("tampering was accepted: {reason}")
        };
        ensure!(
            format!("{err:#}").contains(reason),
            "expected {reason}, got {err:#}"
        );
        Ok(())
    };
    for (key, kind) in [(&rec.wasm, "component"), (&rec.report, "report")] {
        let path = root.join("blobs").join(key);
        let original = fs::read(&path)?;
        let mut corrupt = original.clone();
        corrupt[0] ^= 1;
        fs::write(&path, corrupt)?;
        rejects(&format!("{kind}: blob hash mismatch: {key}"))?;
        fs::write(path, original)?;
    }
    let missing = root.join("blobs").join(&rec.manifest);
    fs::remove_file(&missing)?;
    rejects(&format!("manifest: blobs/{}", rec.manifest))?;
    fs::write(missing, blob(&source, &rec.manifest)?)?;

    let extra = root.join("blobs").join(digest(b"extra"));
    fs::write(&extra, b"extra")?;
    rejects("unreferenced blob")?;
    fs::remove_file(extra)?;
    fs::write(root.join("corpus.lock"), [])?;
    rejects("corpus.lock mismatch")?;
    fs::write(root.join("corpus.lock"), lock(&raw))?;

    // Even internally consistent replacement hashes cannot bless a changed case.
    let mut report: Value = serde_json::from_slice(&blob(root, &rec.report)?)?;
    let case = report["cases"][0]["path"]
        .as_str()
        .context("missing case path")?
        .to_owned();
    report["cases"][0]["actual"]["steps"] = Value::from(-1);
    let changed = json::canonical(&report);
    let key = digest(&changed);
    fs::remove_file(root.join("blobs").join(&rec.report))?;
    fs::write(root.join("blobs").join(&key), changed)?;
    let mut record: Value = serde_json::from_slice(&raw)?;
    record["report"] = Value::from(key.clone());
    record["regression_sha256"] = Value::from(key);
    let raw = json::canonical(&record);
    fs::write(root.join(entry), &raw)?;
    fs::write(root.join("corpus.lock"), lock(&raw))?;
    rejects(&format!("first differing case: {case}"))
}
