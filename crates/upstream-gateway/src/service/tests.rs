use super::*;
use crate::api::upstream_admin_service_server::UpstreamAdminService;
use plugin_host::abi::v4::Limits;
use plugin_package::{ABI_RC, Registry};
use tonic::Request;

fn gateway(role: Role, mode: Mode) -> Gateway {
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
        host: Arc::new(Host::new(mode.host_options(role)).unwrap()),
        cache: Default::default(),
        executor: Uuid::now_v7().to_string(),
        unconfirm: Default::default(),
    }))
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
        let g = gateway(role, mode);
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
            assert_eq!(cap.enabled, cap.name == "abi.v3@1");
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
