use super::*;
use plugin_host::abi::v4::{OrderStateScan, replay::Digests};
use rustix::fs::{
    AtFlags, Mode, OFlags, RenameFlags, fsync, mkdirat, openat, renameat_with, unlinkat,
};
use std::{fs::File, io::Write, os::fd::OwnedFd};

pub(super) struct CapturedSet {
    pub(super) fixtures: Fixtures,
    pub(super) first_shape_failure: Option<Diagnosis>,
    pub(super) positions: BTreeMap<String, (usize, usize)>,
}

// The session can construct CapturedSet. The checked types have module-private
// fields. Only scan and replay, respectively, construct them in production.
pub(super) struct ScannedSet {
    fixtures: Fixtures,
    scan: OrderStateScan,
    positions: BTreeMap<String, (usize, usize)>,
}
pub(super) struct ReplayPassedSet(Fixtures, Digests);

impl CapturedSet {
    pub(super) fn scan(self, scan: OrderStateScan, diag: &mut Diagnosis) -> Result<ScannedSet> {
        for (path, bytes) in &self.fixtures {
            Replay::check_recording_document(&scan, path, bytes).map_err(|_| {
                if let Some(&(s, a)) = self.positions.get(path) {
                    *diag = Diagnosis::at(s, a, "scan");
                }
                anyhow!("record: scan failed")
            })?;
        }
        if let Some(mut failure) = self.first_shape_failure {
            failure.guard_header(|name| {
                Replay::check_recording_document(
                    &scan,
                    "header",
                    &canonical(&json!({"header":name})),
                )
                .is_ok()
            });
            *diag = failure;
            bail!("record: unresolved slot");
        }
        Ok(ScannedSet {
            fixtures: self.fixtures,
            positions: self.positions,
            scan,
        })
    }
}
impl ScannedSet {
    pub(super) fn replay(
        self,
        package: &RolePackage,
        diag: &mut Diagnosis,
    ) -> Result<ReplayPassedSet> {
        *diag = Diagnosis::global("replay");
        let locate = |diag: &mut Diagnosis, path: &str| {
            if let Some(&(s, a)) = self.positions.get(path) {
                *diag = Diagnosis::at(s, a, "replay");
            }
        };
        // Replay attaches the fixture path as an outer String context. Only a lookup in
        // the recorder's own index can turn that context into diagnostic coordinates.
        let rejection = |diag: &mut Diagnosis, error: anyhow::Error, prefix: &str| {
            if let Some(path) = error
                .downcast_ref::<String>()
                .and_then(|c| c.strip_prefix(prefix))
            {
                locate(diag, path);
            }
            anyhow!("record: replay failed")
        };
        let replay = Replay::new(&package.admitted, &package.wasm, &self.fixtures)
            .map_err(|e| rejection(diag, e, "invalid sample "))?;
        let report = replay
            .run()
            .map_err(|e| rejection(diag, e, "replay failed at "))?;
        let digests = report.digests().ok_or_else(|| {
            if let Ok(doc) = serde_json::from_slice::<Value>(report.bytes())
                && let Some(cases) = doc["cases"].as_array()
                && let Some(path) = cases
                    .iter()
                    .find(|c| c["passed"] == false)
                    .and_then(|c| c["path"].as_str())
            {
                locate(diag, path);
            }
            anyhow!("record: replay failed")
        })?;
        *diag = Diagnosis::global("scan");
        Replay::check_recording_document(&self.scan, "report", report.bytes())
            .map_err(|_| anyhow!("record: report scan failed"))?;
        Ok(ReplayPassedSet(self.fixtures, digests))
    }
}
impl ReplayPassedSet {
    pub(super) fn digests(&self) -> &Digests {
        &self.1
    }
}

fn create_stage_file(dir: &OwnedFd, name: &str) -> Result<File> {
    Ok(File::from(openat(
        dir,
        name,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW,
        Mode::RUSR | Mode::WUSR,
    )?))
}
fn write_and_sync(mut file: File, bytes: &[u8]) -> Result<()> {
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub struct Destination {
    parent: OwnedFd,
    name: String,
}
impl Destination {
    pub fn new(path: &Path) -> Result<Self> {
        let abs = std::path::absolute(path)?;
        let parent = super::directory(abs.parent().context("parent")?)?;
        let name = abs
            .file_name()
            .and_then(|v| v.to_str())
            .context("destination")?
            .to_owned();
        ensure!(matches!(
            rustix::fs::statat(&parent, name.as_str(), AtFlags::SYMLINK_NOFOLLOW),
            Err(rustix::io::Errno::NOENT)
        ));
        Ok(Self { parent, name })
    }
    pub(super) fn publish(&self, set: &ReplayPassedSet) -> Result<()> {
        self.publish_fixtures(&set.0)
    }

    fn publish_fixtures(&self, fixtures: &Fixtures) -> Result<()> {
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|_| anyhow!("entropy"))?;
        let stage = format!(".record-{}", plugin_host::package::hex(&random));
        mkdirat(&self.parent, stage.as_str(), Mode::RWXU)?;
        let result = (|| -> Result<()> {
            let fd = openat(
                &self.parent,
                stage.as_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
                Mode::empty(),
            )?;
            let mut names = vec![];
            let result = (|| -> Result<()> {
                for (path, bytes) in fixtures {
                    let name = path.strip_prefix("fixtures/").context("path")?;
                    ensure!(name.ends_with(".json") && !name.contains('/'));
                    let file = create_stage_file(&fd, name)?;
                    names.push(name);
                    write_and_sync(file, bytes)?;
                }
                fsync(&fd)?;
                renameat_with(
                    &self.parent,
                    stage.as_str(),
                    &self.parent,
                    self.name.as_str(),
                    RenameFlags::NOREPLACE,
                )?;
                Ok(())
            })();
            if result.is_err() {
                for name in names {
                    let _ = unlinkat(&fd, name, AtFlags::empty());
                }
            }
            result
        })();
        if result.is_err() {
            let _ = unlinkat(&self.parent, stage.as_str(), AtFlags::REMOVEDIR);
        }
        result?;
        fsync(&self.parent)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn approved() -> Fixtures {
        BTreeMap::from([("fixtures/query.json".into(), b"approved".to_vec())])
    }
    #[test]
    fn staging_refuses_an_existing_file_without_truncating_it() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = directory(&tmp.path().canonicalize()?)?;
        let path = tmp.path().join("case.json");
        std::fs::write(&path, b"winner")?;
        ensure!(
            create_stage_file(&dir, "case.json").is_err(),
            "staged name reused"
        );
        ensure!(std::fs::read(path)? == b"winner");
        Ok(())
    }

    #[test]
    fn a_successful_write_still_propagates_a_file_sync_error() -> Result<()> {
        use std::os::unix::net::UnixStream;
        let (writer, mut reader) = UnixStream::pair()?;
        // A socket accepts the complete write but cannot satisfy fsync.
        let result = write_and_sync(File::from(OwnedFd::from(writer)), b"checked");
        let mut received = Vec::new();
        reader.read_to_end(&mut received)?;
        ensure!(
            received == b"checked" && result.is_err(),
            "sync failure lost"
        );
        Ok(())
    }
    #[test]
    fn error_before_rename_cleans_every_staged_file() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = Destination::new(&tmp.path().canonicalize().unwrap().join("set")).unwrap();
        let mut set = approved();
        set.insert("fixtures/z/invalid.json".into(), vec![]);
        assert!(dest.publish_fixtures(&set).is_err());
        assert_eq!(tmp.path().read_dir().unwrap().count(), 0);
    }
    #[test]
    fn empty_directory_created_after_validation_is_preserved() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().canonicalize().unwrap().join("set");
        let dest = Destination::new(&out).unwrap();
        std::fs::create_dir(&out).unwrap();
        assert!(dest.publish_fixtures(&approved()).is_err());
        assert!(std::fs::read_dir(out).unwrap().next().is_none());
    }
    #[test]
    fn racing_publisher_preserves_the_winner() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().canonicalize().unwrap().join("set");
        let a = Destination::new(&out).unwrap();
        let b = Destination::new(&out).unwrap();
        a.publish_fixtures(&approved()).unwrap();
        std::fs::write(out.join("query.json"), b"winner").unwrap();
        assert!(b.publish_fixtures(&approved()).is_err());
        assert_eq!(std::fs::read(out.join("query.json")).unwrap(), b"winner");
        assert_eq!(tmp.path().read_dir().unwrap().count(), 1);
    }
    fn set(tag: &str) -> Fixtures {
        BTreeMap::from([
            ("fixtures/a.json".into(), format!("a-{tag}").into_bytes()),
            ("fixtures/b.json".into(), format!("b-{tag}").into_bytes()),
        ])
    }
    #[test]
    fn many_racing_publishers_leave_one_complete_winner_and_no_stage() {
        for round in 0..20 {
            let tmp = tempfile::tempdir().unwrap();
            let out = tmp.path().canonicalize().unwrap().join("set");
            let barrier = Arc::new(std::sync::Barrier::new(8));
            let handles: Vec<_> = (0..8)
                .map(|i| {
                    let d = Destination::new(&out).unwrap();
                    let b = barrier.clone();
                    std::thread::spawn(move || {
                        b.wait();
                        (i, d.publish_fixtures(&set(&i.to_string())).is_ok())
                    })
                })
                .collect();
            let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            assert_eq!(results.iter().filter(|r| r.1).count(), 1, "round {round}");
            let winner = results.iter().find(|r| r.1).unwrap().0;
            assert_eq!(
                std::fs::read(out.join("a.json")).unwrap(),
                format!("a-{winner}").into_bytes()
            );
            assert_eq!(
                std::fs::read(out.join("b.json")).unwrap(),
                format!("b-{winner}").into_bytes()
            );
            let mut top: Vec<_> = tmp
                .path()
                .read_dir()
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            top.sort();
            assert_eq!(top, [std::ffi::OsString::from("set")], "stage left behind");
        }
    }
    #[test]
    fn symlink_planted_at_the_destination_is_never_followed_or_replaced() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let out = root.join("set");
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let d = Destination::new(&out).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &out).unwrap();
        assert!(d.publish_fixtures(&set("x")).is_err());
        assert!(std::fs::read_dir(&elsewhere).unwrap().next().is_none());
        assert!(
            std::fs::symlink_metadata(&out)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        // A symlink already present when the destination is declared is refused up front.
        assert!(Destination::new(&out).is_err());
        let mut names: Vec<_> = root
            .read_dir()
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["elsewhere", "set"]);
    }
    #[test]
    fn a_non_empty_directory_created_after_validation_is_preserved() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().canonicalize().unwrap().join("set");
        let d = Destination::new(&out).unwrap();
        std::fs::create_dir(&out).unwrap();
        std::fs::write(out.join("keep.json"), b"mine").unwrap();
        assert!(d.publish_fixtures(&set("x")).is_err());
        assert_eq!(std::fs::read(out.join("keep.json")).unwrap(), b"mine");
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 1);
        assert_eq!(tmp.path().read_dir().unwrap().count(), 1);
    }
}
