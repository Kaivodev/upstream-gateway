use super::*;
use crate::api::upstream_admin_service_server::UpstreamAdminService;
use plugin_host::abi::v4::Limits;
use plugin_package::{ABI_RC, Registry};
use tonic::Request;

fn gateway(role: Role, mode: Mode) -> Gateway {
    gateway_with_caps(role, mode, &["abi.v3@1"])
}
fn gateway_with_caps(role: Role, mode: Mode, caps: &[&str]) -> Gateway {
    let enabled = plugin_package::Enabled::explicit(
        Registry::host(),
        &caps.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        mode.into(),
    )
    .unwrap();
    let transport = egress::Egress::new(
        Handle::current(),
        mode,
        None,
        egress::Egress::public_roots(),
    )
    .unwrap();
    let mut key = [0; 32];
    getrandom::fill(&mut key).unwrap();
    Gateway(Arc::new(Inner {
        state_writers: tokio::sync::Semaphore::new(1),
        pool: pool(tokio_postgres::Config::new()).unwrap(),
        role,
        mode,
        transport: Arc::new(transport),
        events: Arc::new(server::Observer),
        vault: Vault(Arc::new(crypto::LocalKms::ephemeral())),
        fingerprints: callback::Fingerprints::new(&key),
        timing: Default::default(),
        workers: tokio::sync::watch::channel(0).0,
        lifecycle: tokio::sync::watch::channel(health::Lifecycle::Serving).0,
        packages: Arc::new(
            Packages::new(
                role,
                mode,
                crate::config::RuntimeSettings {
                    enabled,
                    ..Default::default()
                },
            )
            .unwrap(),
        ),
        cache: Default::default(),
        executor: Uuid::now_v7().to_string(),
        unconfirm: Default::default(),
    }))
}

async fn check_callback_boundaries(g: Gateway, digest: Vec<u8>, loaded: LoadedPackage) {
    use crate::tests::{callback_boundaries, callback_rpcs};
    use std::sync::atomic::Ordering;
    use tonic::Code;

    let v4 = matches!(loaded, LoadedPackage::V4(_));
    g.0.cache
        .write()
        .unwrap()
        .insert(digest.clone(), PackageState::Loaded(loaded));
    g.0.pool.close();
    let ctx = OperationContext {
        channel_account_id: Uuid::now_v7().to_string(),
        package_sha256: digest,
        credentials_ref: "ref".into(),
        credentials_sha256: vec![2; 32],
        config_json: b"{}".to_vec(),
        control_version: 1,
        ..Default::default()
    };
    for (name, raw, accepted) in callback_boundaries(v4) {
        // The pool is closed. Only an admitted request starts a worker and reaches claim.
        let workers = g.0.workers.subscribe();
        let codes = callback_rpcs(&g, &ctx, raw)
            .await
            .map(|r| r.unwrap_err().code());
        let code = if accepted {
            Code::Unavailable
        } else {
            Code::InvalidArgument
        };
        assert_eq!(codes, [code; 2], "{name}");
        assert_eq!(workers.has_changed().unwrap(), accepted, "{name}");
    }
    assert_eq!(g.0.fingerprints.screen_calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn v4_callback_boundaries_before_claim() {
    use crate::tests::v4::{EXEC_CAPS, execution_package};
    let mode = Mode::Development {
        allow_private_http: false,
        allow_loopback_http: false,
        allow_uncommitted: false,
    };
    let g = gateway_with_caps(Role::Trade, mode, EXEC_CAPS);
    let p = execution_package(true);
    let packages = &g.0.packages;
    let admitted = plugin_package::admit(
        &p.manifest_json,
        Registry::host(),
        &packages.enabled,
        mode.into(),
    )
    .unwrap();
    let loaded = packages.host.load_v4(&admitted, &p.plugin_wasm).unwrap();
    check_callback_boundaries(g, p.package_sha256, LoadedPackage::V4(loaded)).await;
}

#[tokio::test]
#[ignore = "requires the packaged sim_form_md5 component"]
async fn v3_callback_boundaries_before_claim() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join("dist/packages/sim_form_md5");
    let p = plugin_host::package::Package::read(&dir).unwrap();
    let g = gateway(
        Role::Trade,
        Mode::Development {
            allow_private_http: false,
            allow_loopback_http: false,
            allow_uncommitted: true,
        },
    );
    let loaded = g.0.packages.host.load(&p).unwrap();
    let digest =
        plugin_package::package_sha256(&std::fs::read(dir.join("manifest.json")).unwrap(), &p.wasm)
            .to_vec();
    check_callback_boundaries(g, digest, LoadedPackage::V3(loaded)).await;
}

#[tokio::test]
async fn get_host_info_reports_registry_and_runtime_limits() {
    let dev = Mode::Development {
        allow_private_http: false,
        allow_loopback_http: false,
        allow_uncommitted: false,
    };
    for (role, mode, role_name, mode_name) in [
        (Role::Trade, dev, "trade", "development"),
        (
            Role::Verification,
            Mode::Production,
            "verification",
            "production",
        ),
    ] {
        let active = if mode_name == "development" {
            "op.query_payment@1"
        } else {
            "abi.v3@1"
        };
        let g = gateway_with_caps(role, mode, &[active]);
        let mut req = Request::new(GetHostInfoRequest {});
        req.extensions_mut().insert(VerifiedCaller::for_test(
            role.caller(),
            Instant::now() + Duration::from_secs(10),
        ));
        let info = UpstreamAdminService::get_host_info(&g, req)
            .await
            .unwrap()
            .into_inner();
        assert_eq!(info.gateway_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(info.role, role_name);
        assert_eq!(info.mode, mode_name);
        assert_eq!(info.abi_versions, [3, 4]);
        assert_eq!(info.abi_rc, Some(ABI_RC));
        assert_eq!(
            info.interfaces,
            [
                "kaivo:upstream@3.0.0",
                "kaivo:upstream@4.0.0-rc.1",
                "kaivo:crypto@1.0.0-rc.1"
            ]
        );

        let registry = Registry::host().capabilities();
        assert_eq!(info.capabilities.len(), registry.len());
        for (cap, entry) in info.capabilities.iter().zip(registry.values()) {
            assert_eq!(cap.name, entry.name);
            assert_eq!(cap.tier, format!("{:?}", entry.tier).to_ascii_lowercase());
            assert_eq!(cap.risk, format!("{:?}", entry.risk));
            assert_eq!(cap.reviewed, entry.cleared());
            assert_eq!(cap.enabled, cap.name == active);
        }
        assert!(info.capabilities.iter().any(|cap| cap.enabled));
        let limits = info.limits.unwrap();
        assert_eq!(limits.requests_per_operation as usize, Limits::REQUESTS);
        assert_eq!(limits.steps_per_operation as usize, Limits::STEPS);
        assert_eq!(limits.request_body_bytes as usize, Limits::BODY_BYTES);
        assert_eq!(limits.response_body_bytes as usize, Limits::BODY_BYTES);
        assert_eq!(limits.response_header_bytes as usize, egress::HEAD_LIMIT);
        assert_eq!(
            limits.request_timeout_ms as u128,
            Limits::REQUEST_TIMEOUT.as_millis()
        );
        assert_eq!(
            limits.operation_timeout_ms as u128,
            Limits::OPERATION_TIMEOUT.as_millis()
        );
        assert_eq!(
            limits.manifest_bytes as usize,
            plugin_package::MANIFEST_BYTES
        );
        assert_eq!(limits.component_bytes as usize, Limits::COMPONENT_BYTES);
        assert_eq!(limits.url_bytes as usize, Limits::URL_BYTES);
        assert_eq!(limits.step_io_bytes as usize, Limits::STEP_IO_BYTES);
        assert_eq!(
            limits.callback_query_bytes as usize,
            Limits::CALLBACK_QUERY_BYTES
        );
        assert_eq!(
            limits.callback_body_bytes as usize,
            Limits::CALLBACK_BODY_BYTES
        );
        assert_eq!(limits.resource_classes.len(), 2);
        for (class, (name, fuel, wall)) in limits.resource_classes.iter().zip(Limits::CLASSES) {
            assert_eq!(class.name, name);
            assert_eq!(class.fuel_per_step, fuel);
            assert_eq!(class.step_wall_ms as u128, wall.as_millis());
            assert_eq!(class.memory_bytes, Limits::MEMORY_BYTES as u64);
        }
    }
}

#[tokio::test]
async fn store_credentials_rejects_mismatched_kinds_before_storage() {
    let g = gateway(
        Role::Trade,
        Mode::Development {
            allow_loopback_http: false,
            allow_private_http: false,
            allow_uncommitted: false,
        },
    );
    let status = g
        .store_credentials(
            VerifiedCaller::for_test("payment", Instant::now() + Duration::from_secs(5)),
            StoreCredentialsRequest {
                idempotency_key: "store".into(),
                channel_account_id: Uuid::now_v7().to_string(),
                channel_code: "sim".into(),
                credentials_json: serde_json::to_vec(
                    &serde_json::json!({"key": Uuid::now_v7().to_string()}),
                )
                .unwrap(),
                kinds: vec![CredentialKind {
                    name: "unknown".into(),
                    kind: "shared".into(),
                }],
            },
        )
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
}

#[tokio::test]
async fn replay_reports_generation_gates_without_echoing_package_data() {
    let dev = Mode::Development {
        allow_private_http: false,
        allow_loopback_http: false,
        allow_uncommitted: false,
    };
    for (mode, reason) in [
        (Mode::Production, "abi_not_frozen"),
        (
            dev,
            "capability_not_enabled: op.create_refund@1, op.query_refund@1",
        ),
    ] {
        let g = gateway(Role::Trade, mode);
        let package = PluginPackage {
            manifest_json: plugin_package::json::canonical(&serde_json::json!({
                "abi_version":4,"abi_rc":1,"type":"payment","code":"sensitive_sample","version":"1.0.0",
                "operations":["create_refund","query_refund"],"requires":[],"endpoints":{},"credentials":{},"secret_placements":[],"config":{},"attributes":{},
                "payment_methods":[],"instructions":[],"currencies":{"USD":2},"resource_class":"standard","critical":[],
                "build":{"builder":"probe/1","sdk":"1.0.0","rust":"1.99.1","wasm_tools":"1.263.0","target":"wasm32-unknown-unknown","source_commit":"a".repeat(40),"source_tree_sha256":"a".repeat(64)}
            })),
            package_sha256: vec![1; 32],
            plugin_wasm: vec![1],
            ..Default::default()
        };
        let status = g
            .replay_package(
                VerifiedCaller::for_test("payment", Instant::now() + Duration::from_secs(10)),
                ReplayPackageRequest {
                    package: Some(package),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert_eq!(status.message(), reason);
    }
}

#[tokio::test]
async fn v4_replay_projects_the_admitted_descriptor_and_only_passing_digests() {
    use crate::tests::v4::{CAPS, package};
    let g = gateway_with_caps(
        Role::Trade,
        Mode::Development {
            allow_private_http: false,
            allow_loopback_http: false,
            allow_uncommitted: false,
        },
        CAPS,
    );
    let replay = |pkg| {
        g.replay_package(
            VerifiedCaller::for_test("payment", Instant::now() + Duration::from_secs(30)),
            ReplayPackageRequest { package: Some(pkg) },
        )
    };
    let mut pkg = package();
    let result = replay(pkg.clone()).await.unwrap();
    let expected = PackageDescriptor {
        abi_version: 4,
        abi_rc: Some(1),
        r#type: "payment".into(),
        code: "offline_probe".into(),
        version: "1.0.0".into(),
        operations: vec!["create_payment".into()],
        requires: CAPS[1..].iter().map(|s| s.to_string()).collect(),
        resource_class: "standard".into(),
        critical: vec!["offline_operations".into()],
        endpoints: vec![
            DescriptorEndpoint {
                name: "api".into(),
                source: "fixed".into(),
                value: "https://api.example.com".into(),
                hosts: vec![],
            },
            DescriptorEndpoint {
                name: "other".into(),
                source: "config".into(),
                value: "base".into(),
                hosts: vec!["api.example.com".into()],
            },
        ],
        credentials: vec![CredentialKind {
            name: "key".into(),
            kind: "shared".into(),
        }],
        secret_placements: vec![DescriptorSecretPlacement {
            location: "query".into(),
            target: "token".into(),
            credential: "key".into(),
            transform: vec![TransformStep {
                digest: "sha256".into(),
                encoding: "hex".into(),
            }],
        }],
        attributes: vec![DescriptorAttribute {
            name: "buyer.tag".into(),
            r#type: "token".into(),
            required: false,
            privacy: "buyer".into(),
        }],
        callback_headers: vec![],
    };
    assert_eq!(result.descriptor.unwrap(), expected);
    let digests = result.digests.unwrap();
    assert_eq!(digests.package_sha256, pkg.package_sha256);
    assert_eq!(
        digests.fixtures_sha256,
        plugin_package::fixtures_sha256(
            &pkg.fixtures
                .iter()
                .map(|f| (f.path.clone(), f.content.clone()))
                .collect()
        )
    );
    assert_eq!(replay(pkg.clone()).await.unwrap().digests.unwrap(), digests);
    let mut wrong_path = pkg.clone();
    wrong_path.fixtures[0].path = "../sensitive sample.json".into();
    let mut duplicate = pkg.clone();
    duplicate.fixtures.push(duplicate.fixtures[0].clone());
    // Sample paths name report cases, so they stay plain paths under fixtures/.
    let segments = [
        "fixtures/../a.json",
        "fixtures/./a.json",
        "fixtures//a.json",
    ]
    .map(|path| {
        let mut p = pkg.clone();
        p.fixtures[0].path = path.into();
        p
    });
    // Each sample may be 1 MiB, but all of them together at most 3 MiB.
    let mut oversized = pkg.clone();
    for n in 0..4 {
        oversized.fixtures.push(PluginFixture {
            path: format!("fixtures/pad{n}.json"),
            content: vec![b' '; 800 << 10],
        });
    }
    let mut sample = plugin_package::json::object(&pkg.fixtures[0].content).unwrap();
    sample["expected"]["result"]["payment"]["instruction"]["value"] = "sensitive sample".into();
    pkg.fixtures[0].content = plugin_package::json::canonical(&sample);
    for bad in [pkg, wrong_path, duplicate, oversized]
        .into_iter()
        .chain(segments)
    {
        let status = replay(bad).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert_eq!(status.message(), "replay_failed");
    }
}

#[tokio::test]
async fn disabling_the_frozen_generation_refuses_v3_before_parsing() {
    let g = gateway_with_caps(Role::Trade, Mode::Production, &[]);
    let status = g
        .replay_package(
            VerifiedCaller::for_test("payment", Instant::now() + Duration::from_secs(5)),
            ReplayPackageRequest {
                package: Some(PluginPackage {
                    manifest_json: br#"{"abi_version":3}"#.to_vec(),
                    package_sha256: vec![1; 32],
                    plugin_wasm: vec![1],
                    ..Default::default()
                }),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    assert_eq!(status.message(), "capability_not_enabled: abi.v3@1");
}

#[tokio::test]
async fn malformed_v3_and_v4_packages_return_registered_failure_codes() {
    let g = gateway(Role::Trade, Mode::Production);
    let status = g
        .replay_package(
            VerifiedCaller::for_test("payment", Instant::now() + Duration::from_secs(5)),
            ReplayPackageRequest {
                package: Some(PluginPackage {
                    manifest_json: br#"{"abi_version":3,"sensitive":"value"}"#.to_vec(),
                    plugin_wasm: vec![1],
                    package_sha256: vec![0; 32],
                    ..Default::default()
                }),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    assert_eq!(status.message(), "manifest_invalid");
    let g = gateway_with_caps(
        Role::Trade,
        Mode::Development {
            allow_private_http: false,
            allow_loopback_http: false,
            allow_uncommitted: false,
        },
        crate::tests::v4::CAPS,
    );
    let mut wire = crate::tests::v4::package();
    wire.package_sha256[0] ^= 1;
    let status = g
        .replay_package(
            VerifiedCaller::for_test("payment", Instant::now() + Duration::from_secs(5)),
            ReplayPackageRequest {
                package: Some(wire),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(status.message(), "package_digest_mismatch");
}

#[test]
fn writers_can_reserve_only_half_the_pool() {
    for max_size in [1, 4, 5, 16, 63, 64] {
        let slots = writer_slots(max_size);
        let permits: Vec<_> = (0..max_size / 2)
            .map(|_| slots.try_acquire().unwrap())
            .collect();
        assert!(slots.try_acquire().is_err(), "pool of {max_size}");
        drop(permits);
        assert_eq!(slots.available_permits(), max_size / 2);
    }
}
