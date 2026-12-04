// Registration and restart share generation selection and environment admission.
use super::*;
use crate::{Mode, Role, config::RuntimeSettings};
use plugin_host::{abi::v4, engine::Host};
use plugin_package::{Admitted, Enabled, Registry, admit, package_sha256};

pub(crate) struct Packages {
    pub host: Host,
    pub enabled: Enabled,
    v4_toolchains: plugin_package::ToolchainAllowlist,
    role: Role,
    mode: Mode,
    options: plugin_host::engine::Options,
}

#[derive(Clone)]
pub(crate) enum LoadedPackage {
    V3(Arc<plugin_host::engine::Loaded>),
    V4(Arc<v4::Loaded>),
}

// Bind public kind metadata to an immutable, opaque credential reference. The table
// and the envelope AAD both contain that exact reference, including across restarts.
pub(crate) fn credential_kind_digest<'a>(
    kinds: impl Iterator<Item = (&'a str, &'a str)>,
) -> String {
    let mut e = Encoder::default();
    for (name, kind) in kinds {
        e.string(name);
        e.string(kind);
    }
    plugin_host::package::hex(&hash(&e.0))
}

pub(crate) fn v4_credentials_match(
    declared: &BTreeMap<String, String>,
    names: &[String],
    reference: &str,
) -> bool {
    names.iter().eq(declared.keys())
        && reference.split_once(":kinds:").is_none_or(|(_, stored)| {
            stored
                == credential_kind_digest(
                    declared
                        .iter()
                        .map(|(name, kind)| (name.as_str(), kind.as_str())),
                )
        })
}

pub(crate) enum PackageManifest {
    V3(Box<Manifest>),
    V4(Admitted),
}

pub(super) enum Material {
    V3(Box<Package>),
    V4 {
        admitted: Admitted,
        fixtures: BTreeMap<String, Vec<u8>>,
    },
}

fn invalid_manifest() -> Status {
    Status::failed_precondition("manifest_invalid")
}

fn rejection(error: plugin_package::Rejection) -> Status {
    if let Some(message) = error.promotion_message(Registry::host()) {
        return Status::failed_precondition(message);
    }
    status(error.code.as_str(), &error.names)
}

fn status(code: &str, names: &[String]) -> Status {
    Status::failed_precondition(if names.is_empty() {
        code.to_owned()
    } else {
        format!("{code}: {}", names.join(", "))
    })
}

fn load_error(error: &v4::LoadError) -> Status {
    // Component import/export names are controlled by the component, and can contain private data.
    if error.code == "capability_undeclared" {
        status(error.code, &error.names)
    } else {
        status(error.code, &[])
    }
}

fn fixtures(v: &PluginPackage) -> Result<BTreeMap<String, Vec<u8>>, Status> {
    let mut files = BTreeMap::new();
    let mut total = 0;
    if !(1..=256).contains(&v.fixtures.len()) {
        return Err(replay_failed());
    }
    for f in &v.fixtures {
        total += f.content.len();
        if !f.path.starts_with("fixtures/")
            || !f.path.ends_with(".json")
            || f.path.contains(['\\', ':'])
            || f.path.split('/').any(|s| matches!(s, "" | "." | ".."))
            || f.content.len() > 1 << 20
            || total > 3 << 20
            || files.insert(f.path.clone(), f.content.clone()).is_some()
        {
            return Err(replay_failed());
        }
    }
    Ok(files)
}

fn replay_failed() -> Status {
    Status::failed_precondition("replay_failed")
}

impl Packages {
    pub fn new(role: Role, mode: Mode, settings: RuntimeSettings) -> anyhow::Result<Self> {
        // Configuration refuses this too; keep the rule for every other constructor path.
        anyhow::ensure!(
            !matches!(mode, Mode::Production) || settings.development_hosts.is_empty(),
            "development_hosts requires development mode"
        );
        let mut options = mode.host_options(role);
        options.development_hosts = settings.development_hosts;
        Ok(Self {
            host: Host::new(options.clone())?,
            enabled: settings.enabled,
            v4_toolchains: settings.v4_toolchains,
            role,
            mode,
            options,
        })
    }

    pub(crate) fn admit(
        generation: u64,
        bytes: &[u8],
        role: Role,
        mode: Mode,
        enabled: &Enabled,
    ) -> Result<PackageManifest, Status> {
        match generation {
            3 if !enabled.contains("abi.v3@1") => Err(Status::failed_precondition(
                "capability_not_enabled: abi.v3@1",
            )),
            3 => {
                let m = Manifest::parse(bytes).map_err(|_| invalid_manifest())?;
                if plugin_host::json::canonical(&serde_json::json!(m)) != bytes {
                    return Err(invalid_manifest());
                }
                if m.r#type != role.world()
                    || !mode.allow_uncommitted() && m.build.source_commit == "uncommitted"
                {
                    return Err(Status::failed_precondition("plugin_role"));
                }
                Ok(PackageManifest::V3(Box::new(m)))
            }
            4 => {
                let a = admit(bytes, Registry::host(), enabled, mode.into()).map_err(rejection)?;
                let m = a.manifest();
                if m.r#type != role.world()
                    || !mode.allow_uncommitted() && m.build.source_commit == "uncommitted"
                {
                    return Err(Status::failed_precondition("plugin_role"));
                }
                Ok(PackageManifest::V4(a))
            }
            _ => Err(invalid_manifest()),
        }
    }

    pub(super) fn manifest(&self, bytes: &[u8]) -> Result<PackageManifest, Status> {
        let generation = plugin_package::generation(bytes).map_err(|_| invalid_manifest())?;
        Self::admit(generation, bytes, self.role, self.mode, &self.enabled)
    }

    pub(super) fn unpack(&self, wire: &PluginPackage) -> Result<Material, Status> {
        match self.manifest(&wire.manifest_json)? {
            PackageManifest::V3(m) => super::unpack_v3(wire, *m).map(Box::new).map(Material::V3),
            PackageManifest::V4(a) => {
                if wire.encoded_len() > MESSAGE_LIMIT
                    || wire.plugin_wasm.is_empty()
                    || wire.plugin_wasm.len() > COMPONENT_BYTES
                {
                    return Err(Status::failed_precondition("component_size"));
                }
                if package_sha256(a.original_bytes(), &wire.plugin_wasm).as_slice()
                    != wire.package_sha256
                {
                    return Err(Status::failed_precondition("package_digest_mismatch"));
                }
                Ok(Material::V4 {
                    admitted: a,
                    fixtures: fixtures(wire)?,
                })
            }
        }
    }

    pub(super) fn load(
        &self,
        material: &Material,
        wire: &PluginPackage,
    ) -> Result<LoadedPackage, Status> {
        match material {
            Material::V3(p) => self
                .host
                .load(p)
                .map(LoadedPackage::V3)
                .map_err(|_| Status::failed_precondition("component_invalid")),
            Material::V4 { admitted: a, .. } => self
                .host
                .load_v4(a, &wire.plugin_wasm)
                .map(LoadedPackage::V4)
                .map_err(|e| load_error(&e)),
        }
    }

    pub(super) fn replay(
        &self,
        wire: &PluginPackage,
    ) -> Result<(Material, PackageDescriptor, PackageDigests), Status> {
        let material = self.unpack(wire)?;
        let (descriptor, digests) = match &material {
            Material::V3(p) => {
                p.manifest
                    .validate_toolchain()
                    .map_err(|_| invalid_manifest())?;
                let report = Replay::new(p)
                    .and_then(|r| r.run())
                    .map_err(|_| replay_failed())?;
                if report["passed"] != true {
                    return Err(replay_failed());
                }
                (
                    v3_descriptor(&p.manifest),
                    PackageDigests {
                        package_sha256: wire.package_sha256.clone(),
                        fixtures_sha256: unhex(&p.fixture_hash())?,
                        regression_report_sha256: hash(&plugin_host::json::canonical(&report)),
                    },
                )
            }
            Material::V4 {
                admitted: a,
                fixtures: samples,
            } => {
                if !self.v4_toolchains.allows(&a.manifest().build) {
                    return Err(Status::failed_precondition("toolchain_not_allowed"));
                }
                // An unsuccessful replay must not grow the serving host's component cache.
                let host = Host::new(self.options.clone())
                    .map_err(|_| Status::failed_precondition("host_service"))?;
                let replay = v4::replay::Replay::with_host(host, a, &wire.plugin_wasm, samples)
                    .map_err(|error| {
                        error
                            .downcast_ref::<v4::LoadError>()
                            .map_or_else(replay_failed, load_error)
                    })?;
                let report = replay.run().map_err(|_| replay_failed())?;
                let d = report.digests().ok_or_else(replay_failed)?;
                (
                    v4_descriptor(a),
                    PackageDigests {
                        package_sha256: unhex(&d.package)?,
                        fixtures_sha256: unhex(&d.fixtures)?,
                        regression_report_sha256: unhex(&d.report)?,
                    },
                )
            }
        };
        Ok((material, descriptor, digests))
    }
}

fn unhex(digest: &str) -> Result<Vec<u8>, Status> {
    (0..digest.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digest[i..i + 2], 16).map_err(|_| precondition()))
        .collect()
}

pub(super) fn v3_descriptor(m: &Manifest) -> PackageDescriptor {
    PackageDescriptor {
        abi_version: m.abi_version,
        r#type: m.r#type.clone(),
        code: m.code.clone(),
        version: m.version.clone(),
        operations: m.capabilities.clone(),
        credentials: m
            .secrets
            .keys()
            .map(|n| CredentialKind {
                name: n.clone(),
                kind: String::new(),
            })
            .collect(),
        callback_headers: if m.callback.is_some() {
            vec!["content-type".into(), "x-signature".into()]
        } else {
            vec![]
        },
        ..Default::default()
    }
}

fn v4_descriptor(admitted: &Admitted) -> PackageDescriptor {
    use plugin_package::{Endpoint, Placement};
    let m = admitted.manifest();
    PackageDescriptor {
        abi_version: m.abi_version,
        abi_rc: Some(m.abi_rc),
        r#type: m.r#type.clone(),
        code: m.code.clone(),
        version: m.version.clone(),
        operations: m.operations.clone(),
        requires: m.requires.clone(),
        resource_class: m.resource_class.clone(),
        critical: m.critical.clone(),
        endpoints: m
            .endpoints
            .iter()
            .map(|(name, e)| {
                let (source, value, hosts) = match e {
                    Endpoint::Fixed { fixed } => ("fixed", fixed, vec![]),
                    Endpoint::Config { config, hosts } => ("config", config, hosts.clone()),
                };
                DescriptorEndpoint {
                    name: name.clone(),
                    source: source.into(),
                    value: value.clone(),
                    hosts,
                }
            })
            .collect(),
        credentials: m
            .credentials
            .iter()
            .map(|(n, k)| CredentialKind {
                name: n.clone(),
                kind: k.clone(),
            })
            .collect(),
        secret_placements: m
            .secret_placements
            .iter()
            .map(|p| DescriptorSecretPlacement {
                location: match p {
                    Placement::Header { .. } => "header",
                    Placement::Query { .. } => "query",
                    Placement::Form { .. } => "form",
                    Placement::Json { .. } => "json",
                }
                .into(),
                target: p.field().into(),
                credential: p.credential().name.clone(),
                transform: p
                    .credential()
                    .transform
                    .iter()
                    .flatten()
                    .map(|step| TransformStep {
                        digest: step.digest.clone(),
                        encoding: step.encoding.clone(),
                    })
                    .collect(),
            })
            .collect(),
        attributes: m
            .attributes
            .iter()
            .map(|(n, a)| DescriptorAttribute {
                name: n.clone(),
                r#type: a.r#type.clone(),
                required: a.required,
                privacy: a.privacy.clone().unwrap_or_default(),
            })
            .collect(),
        callback_headers: m
            .callback
            .as_ref()
            .map(|c| c.headers.clone())
            .unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::tests::v4::{CAPS, HISTORICAL_RUST, HISTORICAL_TOOLCHAIN_CONFIG, package_with_rust};

    fn packages_with_toolchains(extra: &str) -> Packages {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gateway.toml");
        let template = include_str!("../../../../config/development.example.toml");
        let caps = serde_json::to_string(CAPS).unwrap();
        std::fs::write(
            &path,
            format!("{extra}\nenabled_capabilities={caps}\n{template}"),
        )
        .unwrap();
        let (config, mode) = crate::config::Config::read(&path).unwrap();
        Packages::new(config.role, mode, config.runtime).unwrap()
    }

    #[test]
    fn v4_registration_refuses_historical_toolchain() {
        let packages = packages_with_toolchains("");
        let wire = package_with_rust(HISTORICAL_RUST);
        let material = packages.unpack(&wire).unwrap();
        assert!(matches!(
            packages.load(&material, &wire).unwrap(),
            LoadedPackage::V4(_)
        ));
        let error = packages.replay(&wire).err().unwrap();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert_eq!(error.message(), "toolchain_not_allowed");
    }

    #[test]
    fn v4_registration_accepts_configured_toolchain() {
        let packages = packages_with_toolchains(HISTORICAL_TOOLCHAIN_CONFIG);
        packages
            .replay(&package_with_rust(HISTORICAL_RUST))
            .unwrap();
        packages.replay(&crate::tests::v4::package()).unwrap();
    }

    fn assert_placeholder_refusals(startup: bool) {
        use crate::tests::v4::package;
        use plugin_package::{Tier, json::canonical};
        use serde_json::json;

        let registry = Registry::host();
        let mode = Mode::Development {
            allow_loopback_http: false,
            allow_private_http: false,
            allow_uncommitted: false,
        };
        let implemented = registry
            .capabilities()
            .values()
            .filter(|c| c.tier == Tier::Implemented)
            .map(|c| c.name.clone())
            .collect::<Vec<_>>();
        let settings = RuntimeSettings {
            enabled: Enabled::explicit(registry, &implemented, mode.into()).unwrap(),
            ..Default::default()
        };
        let packages = Packages::new(Role::Trade, mode, settings).unwrap();
        let mut wire = package();
        assert!(packages.unpack(&wire).is_ok());
        let base: serde_json::Value = serde_json::from_slice(&wire.manifest_json).unwrap();
        for cap in registry
            .capabilities()
            .values()
            .filter(|c| c.tier != Tier::Implemented)
        {
            let mut manifest = base.clone();
            let (name, _) = cap.name.split_once('@').unwrap();
            if let Some(op) = name.strip_prefix("op.") {
                manifest["operations"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!(op));
            } else if let Some(kind) = name.strip_prefix("type.") {
                manifest["type"] = json!(kind);
            } else {
                manifest["requires"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!(cap.name));
            }
            wire.manifest_json = canonical(&manifest);
            wire.package_sha256 = package_sha256(&wire.manifest_json, &wire.plugin_wasm).to_vec();
            let error = if startup {
                packages.unpack(&wire).err().unwrap()
            } else {
                packages.manifest(&wire.manifest_json).err().unwrap()
            };
            assert_eq!(error.code(), tonic::Code::FailedPrecondition);
            let detail = match cap.name.as_str() {
                "op.advance_payment@1" => {
                    "about 4.5 person-days for continue with collect and display instructions"
                        .to_owned()
                }
                "crypto.ed25519@1" => "reserved without a draft".to_owned(),
                _ => cap.promotion.as_ref().map_or_else(
                    || "reserved without a draft".to_owned(),
                    ToString::to_string,
                ),
            };
            let name = &cap.name;
            assert_eq!(
                error.message(),
                format!("capability_not_implemented: {name} (promotion: {name} {detail})")
            );
        }
    }

    #[test]
    fn registration_refuses_every_placeholder() {
        assert_placeholder_refusals(false);
    }

    #[test]
    fn startup_unpack_refuses_every_placeholder() {
        assert_placeholder_refusals(true);
    }

    // Samples share the v3 package limits: 256 files, 1 MiB each, 3 MiB together.
    #[test]
    fn samples_are_limited_in_number_size_and_total() {
        let package = |sizes: &[usize]| PluginPackage {
            fixtures: sizes
                .iter()
                .enumerate()
                .map(|(n, size)| PluginFixture {
                    path: format!("fixtures/{n}.json"),
                    content: vec![b'{'; *size],
                })
                .collect(),
            ..Default::default()
        };
        assert!(fixtures(&package(&[1 << 20, 1 << 20, 1 << 20])).is_ok());
        assert!(fixtures(&package(&[1 << 20, 1 << 20, 1 << 20, 1])).is_err());
        assert!(fixtures(&package(&[(1 << 20) + 1])).is_err());
        assert!(fixtures(&package(&[1; 256])).is_ok());
        assert!(fixtures(&package(&[1; 257])).is_err());
        assert!(fixtures(&package(&[])).is_err());
    }
}
