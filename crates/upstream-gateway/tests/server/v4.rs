use super::*;
use serde_json::json;

#[path = "../../src/tests/v4.rs"]
mod fixture;
use fixture::{CAPS, EXEC_CAPS, execution_package, package};

async fn credentials(
    rpc: &Rpc,
    pkg: &PluginPackage,
    code: &str,
    kind: Option<&str>,
    value: &str,
) -> Result<OperationContext> {
    let channel = uid();
    let stored: StoreCredentialsResponse = rpc
        .call(StoreCredentialsRequest {
            idempotency_key: uid(),
            channel_code: code.into(),
            channel_account_id: channel.clone(),
            credentials_json: serde_json::to_vec(&json!({"key":value}))?,
            kinds: kind
                .into_iter()
                .map(|k| CredentialKind {
                    name: "key".into(),
                    kind: k.into(),
                })
                .collect(),
        })
        .await?;
    Ok(OperationContext {
        idempotency_key: uid(),
        package_sha256: pkg.package_sha256.clone(),
        credentials_ref: stored.credentials_ref,
        credentials_sha256: stored.credentials_sha256,
        channel_account_id: channel,
        control_version: 1,
        ..Default::default()
    })
}
fn money(amount: &str) -> Option<Money> {
    Some(Money {
        amount: amount.into(),
        currency: "USD".into(),
    })
}
fn facts() -> Option<OrderFacts> {
    Some(OrderFacts {
        created_at: Some(prost_types::Timestamp {
            seconds: 42,
            nanos: 123,
        }),
        ..Default::default()
    })
}
fn create(ctx: OperationContext) -> CreatePaymentRequest {
    CreatePaymentRequest {
        context: Some(ctx),
        input: Some(CreatePaymentInput {
            order_id: "id".into(),
            method: "card".into(),
            money: money("73"),
            order_facts: facts(),
            ..Default::default()
        }),
    }
}
fn configure(i: &Instance, caps: &[&str], hosts: &[&str]) -> Result<()> {
    let conf = std::fs::read_to_string(i.config())?;
    let config = format!(
        "enabled_capabilities={}\ndevelopment_hosts={}\n",
        serde_json::to_string(caps)?,
        serde_json::to_string(hosts)?
    );
    std::fs::write(i.config(), config + &conf)?;
    Ok(())
}
fn key() -> String {
    uid() + &uid()
}

#[tokio::test]
#[ignore = "requires PostgreSQL and the v4 probe"]
async fn historical_v4_toolchain_serves_and_passes_check_but_cannot_register() -> Result<()> {
    instances(&["trade"], async |rows| {
        let i = &mut rows[0];
        configure(i, CAPS, &[])?;
        let config = std::fs::read_to_string(i.config())?;
        let addition = fixture::HISTORICAL_TOOLCHAIN_CONFIG;
        std::fs::write(i.config(), format!("{addition}\n{config}"))?;
        let pkg = fixture::package_with_rust(fixture::HISTORICAL_RUST);
        let rpc = i.start().await?;
        let replay: ReplayPackageResponse = rpc
            .call(ReplayPackageRequest {
                package: Some(pkg.clone()),
            })
            .await?;
        i.stop(true).await?;
        std::fs::write(i.config(), config)?;
        let approval = ApprovalReference {
            approval_request_id: uid(),
            request_digest: vec![7; 32],
        };
        i.db.get()
            .await?
            .execute(
                "INSERT INTO packages(digest,code,version,material,approval,binding,ready)
             VALUES ($1,'offline_probe','1.0.0',$2,$3,$4,true)",
                &[
                    &pkg.package_sha256,
                    &pkg.encode_to_vec(),
                    &approval.encode_to_vec(),
                    &vec![0u8; 32],
                ],
            )
            .await?;

        let rpc = i.start().await?;
        let mut ctx = credentials(&rpc, &pkg, "offline_probe", Some("shared"), &key()).await?;
        ctx.config_json = plugin_package::json::canonical(
            &json!({"mode":"transport-offline","base":"https://api.example.com"}),
        );
        let reply: CreatePaymentResponse = rpc.call(create(ctx)).await?;
        assert_eq!(
            succeeded(reply.execution)?.package_sha256,
            pkg.package_sha256
        );
        assert_eq!(
            reply.output.unwrap().url.as_deref(),
            Some("https://api.example.com/pay")
        );
        let status = rpc
            .call::<_, RegisterPackageResponse>(RegisterPackageRequest {
                idempotency_key: uid(),
                package: Some(pkg),
                approved_digests: replay.digests,
                publication: Some(approval),
            })
            .await
            .unwrap_err();
        assert_eq!(status.code(), Code::FailedPrecondition);
        assert_eq!(status.message(), "toolchain_not_allowed");
        let check = i.command(&["check"]).output()?;
        assert!(check.status.success() && check.stdout.is_empty());
        i.stop(true).await?;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and the v4 probe"]
async fn registered_v4_executes_before_and_after_restart_with_the_same_evidence() -> Result<()> {
    instances(&["trade"], async |rows| {
        let i = &mut rows[0];
        configure(i, CAPS, &[])?;
        let rpc = i.start().await?;
        let pkg = package();
        let replay: ReplayPackageResponse = rpc
            .call(ReplayPackageRequest {
                package: Some(pkg.clone()),
            })
            .await?;
        let _: RegisterPackageResponse = rpc
            .call(RegisterPackageRequest {
                idempotency_key: uid(),
                package: Some(pkg.clone()),
                approved_digests: replay.digests,
                publication: Some(ApprovalReference {
                    approval_request_id: uid(),
                    request_digest: vec![7; 32],
                }),
            })
            .await?;
        let mut ctx = credentials(&rpc, &pkg, "offline_probe", Some("shared"), &key()).await?;
        ctx.config_json = plugin_package::json::canonical(
            &json!({"mode":"transport-offline","base":"https://api.example.com"}),
        );
        let req = create(ctx.clone());
        let first: CreatePaymentResponse = rpc.call(req.clone()).await?;
        let x = succeeded(first.execution.clone())?;
        ensure!(
            x.package_sha256 == pkg.package_sha256
                && (x.requests, x.responses, x.steps) == (0, 0, 1)
        );
        ensure!(
            first.output.as_ref().unwrap().url.as_deref() == Some("https://api.example.com/pay")
        );
        i.stop(true).await?;
        let rpc = i.start().await?;
        let cached: CreatePaymentResponse = rpc.call(req.clone()).await?;
        ensure!(cached == first);
        let exchange: GetExchangeResponse = rpc
            .call(GetExchangeRequest {
                exchange_id: x.exchange_id,
            })
            .await?;
        ensure!(Sha256::digest(&exchange.canonical_record).as_slice() == x.evidence_sha256);
        let mut changed = req;
        changed.input.as_mut().unwrap().intent = Some("sale".into());
        ensure!(
            rpc.call::<_, CreatePaymentResponse>(changed)
                .await
                .unwrap_err()
                .code()
                == Code::AlreadyExists
        );
        ctx.idempotency_key = uid();
        let fresh: CreatePaymentResponse = rpc.call(create(ctx)).await?;
        ensure!(
            succeeded(fresh.execution)?.exchange_id != exchange.exchange_id
                && fresh.output == first.output
        );
        // A narrower instance still returns a previously journaled v4-shaped request.
        let mut saved = create(credentials(&rpc, &pkg, "offline_probe", None, &key()).await?);
        saved.context.as_mut().unwrap().config_json = plugin_package::json::canonical(
            &json!({"mode":"transport-offline","base":"https://api.example.com"}),
        );
        let previous: CreatePaymentResponse = rpc.call(saved.clone()).await?;
        succeeded(previous.execution.clone())?;
        i.stop(true).await?;
        let conf = std::fs::read_to_string(i.config())?;
        let narrow = conf
            .lines()
            .map(|line| {
                if line.starts_with("enabled_capabilities=") {
                    "enabled_capabilities=[]"
                } else {
                    line
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(i.config(), narrow)?;
        let rpc = i.start().await?;
        ensure!(rpc.call::<_, CreatePaymentResponse>(saved).await? == previous);
        i.stop(true).await?;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and the v4 probe"]
async fn seven_v4_rpcs_share_dispatch_evidence_and_trade_revocation_rules() -> Result<()> {
    instances(&["trade"], async |rows| {
        exercise_operations(&mut rows[0]).await
    })
    .await
}

async fn exercise_operations(i: &mut Instance) -> Result<()> {
    let server = ProbeServer::start().await?;
    configure(i, EXEC_CAPS, &[&server.authority])?;
    let rpc = i.start().await?;
    let pkg = execution_package(false);
    // Restore the all-export host probe through the normal package loader. The separate
    // registration test exercises replay, publication and restart with a complete sample set.
    i.db.get()
        .await?
        .execute(
            "INSERT INTO packages(digest,code,version,material,approval,binding,ready)
         VALUES ($1,'execution_probe','1.0.0',$2,$3,$4,true)",
            &[
                &pkg.package_sha256,
                &pkg.encode_to_vec(),
                &Vec::<u8>::new(),
                &vec![3u8; 32],
            ],
        )
        .await?;
    let secret = key();
    let base = credentials(&rpc, &pkg, "execution_probe", Some("shared"), &secret).await?;
    let ctx = |mode: &str| OperationContext {
        idempotency_key: uid(),
        config_json: plugin_package::json::canonical(
            &json!({"mode":mode,"base":format!("http://{}",server.authority),"prefix":"order-"}),
        ),
        ..base.clone()
    };
    let payment = PaymentInput {
        order_id: "id".into(),
        money: money("73"),
        order_facts: facts(),
    };
    let refund = RefundInput {
        order_id: "id".into(),
        refund_id: "rid".into(),
        money: money("24"),
        total: money("73"),
        order_facts: facts(),
        ..Default::default()
    };
    let raw = CallbackPayload {
        method: "POST".into(),
        ..Default::default()
    };
    // Route may read names and keyed markers, including from typed versions. It cannot
    // rely on the presence of a ciphertext column or a working KMS.
    i.db.get().await?.batch_execute("ALTER TABLE credentials RENAME TO saved_credentials;
            CREATE VIEW credentials AS SELECT ref,channel,code,digest,names,markers FROM saved_credentials").await?;
    let probe_route = RouteCallbackRequest {
        context: Some(ctx("callback-route")),
        input: Some(raw.clone()),
    };
    succeeded(
        rpc.call::<_, RouteCallbackResponse>(probe_route)
            .await?
            .execution,
    )?;
    i.db.get()
        .await?
        .batch_execute("DROP VIEW credentials; ALTER TABLE saved_credentials RENAME TO credentials")
        .await?;
    // A valid public PEM also fits the length limit of a shared key.
    use rsa::pkcs8::{EncodePublicKey, LineEnding};
    let public = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048)?
        .to_public_key()
        .to_public_key_pem(LineEnding::LF)?;
    let wrong = credentials(&rpc, &pkg, "execution_probe", Some("rsa-public"), &public).await?;
    let bad_ctx = OperationContext {
        config_json: ctx("callback-route").config_json,
        ..wrong
    };
    let bad: RouteCallbackResponse = rpc
        .call(RouteCallbackRequest {
            context: Some(bad_ctx),
            input: Some(raw.clone()),
        })
        .await?;
    ensure!(bad.execution.unwrap().error_code == "credential_unavailable" && bad.output.is_none());
    for revoked in [false, true] {
        if revoked {
            let _: RevokePackageResponse = rpc
                .call(RevokePackageRequest {
                    idempotency_key: uid(),
                    package_sha256: pkg.package_sha256.clone(),
                    owner_action_id: uid(),
                })
                .await?;
        }
        let mut request = create(ctx("transport"));
        let v = request.input.as_mut().unwrap();
        v.client_ip = Some("::1".into());
        v.attributes.push(Attribute {
            name: "buyer.ip".into(),
            value: "::1".into(),
        });
        let created: CreatePaymentResponse = rpc.call(request.clone()).await?;
        let refunded: RefundResponse = rpc
            .call(RefundRequest {
                context: Some(ctx("transport")),
                input: Some(refund.clone()),
            })
            .await?;
        if revoked {
            ensure!(created.output.is_none() && refunded.output.is_none());
            for execution in [created.execution, refunded.execution] {
                let x = execution.unwrap();
                ensure!(
                    x.category() == ExecutionCategory::NotSent && x.error_code == "package_revoked"
                );
            }
        } else {
            for x in [created.execution, refunded.execution] {
                let x = succeeded(x)?;
                ensure!((x.requests, x.responses, x.steps) == (1, 1, 2));
            }
            request.context.as_mut().unwrap().idempotency_key = uid();
            request.input.as_mut().unwrap().attributes[0].value = "::2".into();
            let conflict: CreatePaymentResponse = rpc.call(request).await?;
            ensure!(
                conflict.execution.unwrap().error_code == "attribute_invalid"
                    && conflict.output.is_none()
            );
            let full: RefundResponse = rpc
                .call(RefundRequest {
                    context: Some(ctx("transport")),
                    input: Some(RefundInput {
                        total: None,
                        ..refund.clone()
                    }),
                })
                .await?;
            succeeded(full.execution)?;
            let full = full.output.unwrap();
            ensure!(full.total == full.money && full.money == money("24"));
            let r = refunded.output.unwrap();
            ensure!(r.total == money("73") && r.money == money("24"));
        }
        let q: QueryPaymentResponse = rpc
            .call(QueryPaymentRequest {
                context: Some(ctx("transport")),
                input: Some(payment.clone()),
            })
            .await?;
        let c: ClosePaymentResponse = rpc
            .call(ClosePaymentRequest {
                context: Some(ctx("transport")),
                input: Some(payment.clone()),
            })
            .await?;
        let qr: QueryRefundResponse = rpc
            .call(QueryRefundRequest {
                context: Some(ctx("transport-refund:upstream:1")),
                input: Some(RefundInput {
                    upstream_refund_id: Some("up".into()),
                    ..refund.clone()
                }),
            })
            .await?;
        for x in [q.execution, c.execution, qr.execution] {
            let x = succeeded(x)?;
            ensure!(
                x.package_sha256 == pkg.package_sha256
                    && (x.requests, x.responses, x.steps) == (1, 1, 2)
            );
            let e: GetExchangeResponse = rpc
                .call(GetExchangeRequest {
                    exchange_id: x.exchange_id,
                })
                .await?;
            ensure!(Sha256::digest(&e.canonical_record).as_slice() == x.evidence_sha256);
        }
        ensure!(qr.output.unwrap().upstream_refund_id == "up");
        let route: RouteCallbackResponse = rpc
            .call(RouteCallbackRequest {
                context: Some(ctx("callback-route")),
                input: Some(raw.clone()),
            })
            .await?;
        succeeded(route.execution)?;
        let routed = route.output.unwrap();
        ensure!(routed.order_id == "id" && routed.wire_id.as_deref() == Some("order-id"));
        let verify = VerifyCallbackInput {
            order_id: routed.order_id,
            wire_id: routed.wire_id,
            raw: Some(raw.clone()),
            money: money("73"),
            order_facts: facts(),
        };
        let ok: VerifyCallbackResponse = rpc
            .call(VerifyCallbackRequest {
                context: Some(ctx("callback-route")),
                input: Some(verify.clone()),
            })
            .await?;
        ensure!(
            succeeded(ok.execution)?.requests == 0 && ok.output.unwrap().ack.unwrap().body == b"ok"
        );
        let bad: VerifyCallbackResponse = rpc
            .call(VerifyCallbackRequest {
                context: Some(ctx("callback-route")),
                input: Some(VerifyCallbackInput {
                    wire_id: Some("id".into()),
                    ..verify.clone()
                }),
            })
            .await?;
        ensure!(bad.execution.unwrap().error_code == "input_subject" && bad.output.is_none());
        let batch: VerifyCallbackResponse = rpc
            .call(VerifyCallbackRequest {
                context: Some(ctx("callback-batch")),
                input: Some(verify),
            })
            .await?;
        ensure!(
            batch.execution.unwrap().error_code == "route_unsupported" && batch.output.is_none()
        );
        let batch: RouteCallbackResponse = rpc
            .call(RouteCallbackRequest {
                context: Some(ctx("callback-batch")),
                input: Some(raw.clone()),
            })
            .await?;
        ensure!(
            batch.execution.unwrap().error_code == "route_unsupported" && batch.output.is_none()
        );
    }
    // A known refund number that the probe does not echo must fail the host identity check.
    let mismatch: QueryRefundResponse = rpc
        .call(QueryRefundRequest {
            context: Some(ctx("transport-refund:upstream:1")),
            input: Some(RefundInput {
                upstream_refund_id: Some("different".into()),
                ..refund
            }),
        })
        .await?;
    ensure!(
        mismatch.execution.unwrap().error_code == "output_identity" && mismatch.output.is_none()
    );
    i.stop(true).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_probe_exercises_all_five_dispatching_operations_over_loopback() -> Result<()> {
    use plugin_host::{
        abi::v4 as host,
        engine::{Host, Options},
        environment::{Cancellation, Environment, Transport},
    };
    use std::collections::BTreeMap;
    use upstream_gateway::{Mode, egress::Egress};
    use zeroize::Zeroizing;
    struct Env {
        transport: Egress,
        config: BTreeMap<String, String>,
        key: Zeroizing<Vec<u8>>,
    }
    impl Environment for Env {
        fn config(&self, _: &Cancellation) -> BTreeMap<String, String> {
            self.config.clone()
        }
        fn transport(&self) -> Option<&dyn Transport> {
            Some(&self.transport)
        }
        fn secret(&self, _: &str, _: &Cancellation) -> Result<Zeroizing<Vec<u8>>> {
            Ok(self.key.clone())
        }
    }
    let server = ProbeServer::start().await?;
    let h = Host::new(Options {
        development_hosts: [server.authority.clone()].into_iter().collect(),
        test_only_allow_http: true,
        ..Options::production("payment")
    })?;
    let pkg = execution_package(false);
    let registry = plugin_package::Registry::host();
    let mode = plugin_package::Mode::Development;
    let caps = plugin_package::Enabled::explicit(
        registry,
        &EXEC_CAPS.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
        mode,
    )?;
    let admitted = plugin_package::admit(&pkg.manifest_json, registry, &caps, mode)
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let loaded = h.load_v4(&admitted, &pkg.plugin_wasm)?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(Authority::new()?.cert.der().clone())?;
    let amount = |n: &str| host::Money {
        amount: n.into(),
        currency: "USD".into(),
    };
    let order = host::Order {
        order_id: "id".into(),
        wire_id: String::new(),
        money: amount("73"),
        created_at: host::UtcTime {
            seconds: 42,
            nanos: 123,
        },
        pay_before: None,
        upstream_id: None,
        references: vec![],
        facts: vec![],
        state: None,
    };
    let create = host::CreatePaymentInput {
        order: order.clone(),
        method: "card".into(),
        intent: "sale".into(),
        callback_url: None,
        attributes: vec![],
    };
    let refund = host::CreateRefundInput {
        order: order.clone(),
        refund_id: "rid".into(),
        wire_refund_id: String::new(),
        money: amount("24"),
        total: amount("73"),
        reason: None,
        callback_url: None,
        attributes: vec![],
    };
    let query = host::QueryRefundInput {
        order: order.clone(),
        refund_id: "rid".into(),
        wire_refund_id: String::new(),
        money: amount("24"),
        total: amount("73"),
        upstream_refund_id: Some("up".into()),
    };
    for (mode, input) in [
        ("transport", host::Input::CreatePayment(create)),
        ("transport", host::Input::QueryPayment(order.clone())),
        ("transport", host::Input::ClosePayment(order)),
        ("transport", host::Input::CreateRefund(refund)),
        (
            "transport-refund:upstream:1",
            host::Input::QueryRefund(query),
        ),
    ] {
        let transport = Egress::new(
            tokio::runtime::Handle::current(),
            Mode::Development {
                allow_loopback_http: true,
                allow_private_http: false,
                allow_uncommitted: false,
            },
            None,
            roots.clone(),
        )?;
        let env = Arc::new(Env {
            transport,
            config: BTreeMap::from([
                ("mode".into(), mode.into()),
                ("prefix".into(), "order-".into()),
                ("base".into(), format!("http://{}", server.authority)),
            ]),
            key: Zeroizing::new(key().into_bytes()),
        });
        input
            .check_input(&loaded, &env.config)
            .map_err(anyhow::Error::msg)?;
        let out =
            tokio::task::block_in_place(|| h.execute_v4(&loaded, input, env, Default::default()));
        match out.result {
            host::Outcome::Completed(host::Completed::Payment(p)) => {
                ensure!(p.payment.binding == "order-id")
            }
            host::Outcome::Completed(host::Completed::Refund { refund, .. }) => ensure!(
                refund.binding == "refund-id"
                    && refund.total.amount == "73"
                    && refund.money.amount == "24"
            ),
            host::Outcome::NotSent { code, .. } | host::Outcome::Unknown { code, .. } => {
                anyhow::bail!("probe failed with {code}")
            }
            _ => anyhow::bail!("unexpected probe outcome"),
        }
        ensure!((out.requests, out.responses, out.steps) == (1, 1, 2));
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL and the v0.9.0 gateway binary"]
async fn released_v090_serves_reads_with_003_application_grants() -> Result<()> {
    instances(&["trade"], async |rows| {
        let i = &mut rows[0];
        let (role, app_url) = i.create_application_login().await?;
        let cfg = std::fs::read_to_string(i.config())?.replace("migrate_on_start=true", "migrate_on_start=false");
        std::fs::write(i.config(), cfg)?;
        let stable = i.command(&["migrate"]).output()?;
        ensure!(stable.status.success() && String::from_utf8(stable.stderr)?.contains("migration 003 is a draft"));
        assert_eq!(stable.stdout, b"schema version 2, grants skipped\n");
        let m = i.command(&["migrate", "--include-draft", "--app-role", &role]).output()?;
        ensure!(m.status.success());
        let c = i.db.get().await?;
        let row = c.query_one("SELECT min_reader, has_table_privilege($1::name,'order_states','SELECT'),
            has_table_privilege($1::name,'order_states','INSERT'),
            has_table_privilege($1::name,'order_states','UPDATE'),
            has_table_privilege($1::name,'order_states','DELETE') FROM gateway_migrations WHERE version=3", &[&role]).await?;
        assert_eq!(row.get::<_, i32>(0), 2);
        assert!(row.get::<_,bool>(1) && row.get::<_,bool>(2) && !row.get::<_,bool>(3) && !row.get::<_,bool>(4));
        // start_binary waits for a real, authenticated GetExchange read to return NotFound.
        i.start_binary(std::env::var_os("GATEWAY_V090_BINARY").context("v0.9.0 binary is required")?.as_ref(), &app_url).await?;
        i.stop(true).await?;
        Ok(())
    }).await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and the v4 probe"]
async fn startup_and_check_require_both_order_state_grants() -> Result<()> {
    instances(&["trade"], async |rows| {
        let i = &mut rows[0];
        let (role, app_url) = i.create_application_login().await?;
        let cfg = std::fs::read_to_string(i.config())?
            .replace("migrate_on_start=true", "migrate_on_start=false");
        std::fs::write(i.config(), cfg)?;
        let mut caps = EXEC_CAPS.to_vec();
        caps.push("order.state@1");
        configure(i, &caps, &[])?;
        for args in [
            vec!["migrate", "--app-role", &role],
            vec!["migrate", "--include-draft"],
        ] {
            ensure!(i.command(&args).status()?.success());
        }
        let mut pkg = execution_package(false);
        let mut manifest: serde_json::Value = serde_json::from_slice(&pkg.manifest_json)?;
        manifest["requires"]
            .as_array_mut()
            .unwrap()
            .push(json!("order.state@1"));
        manifest["state"] = json!({"schema":1,"write":["close_payment"]});
        pkg.manifest_json = plugin_package::json::canonical(&manifest);
        pkg.package_sha256 =
            plugin_package::package_sha256(&pkg.manifest_json, &pkg.plugin_wasm).to_vec();
        let c = i.db.get().await?;
        c.execute(
            "INSERT INTO packages(digest,code,version,material,approval,binding,ready)
            VALUES ($1,'execution_probe','1.0.0',$2,$3,$4,true)",
            &[
                &pkg.package_sha256,
                &pkg.encode_to_vec(),
                &vec![0u8],
                &&[0u8; 32][..],
            ],
        )
        .await?;
        i.use_database_url(app_url);
        for (grants, enabled) in [
            ("", false),
            ("SELECT", false),
            ("INSERT", false),
            ("SELECT, INSERT", true),
        ] {
            c.batch_execute(&format!("REVOKE ALL ON order_states FROM {role}"))
                .await?;
            if !grants.is_empty() {
                c.batch_execute(&format!("GRANT {grants} ON order_states TO {role}"))
                    .await?;
            }
            let check = i.command(&["check"]).output()?;
            assert_eq!(check.status.success(), enabled, "{grants}");
            assert_eq!(
                String::from_utf8(check.stdout)?.contains("order.state@1"),
                !enabled
            );
            let rpc = i.start().await?;
            let info: GetHostInfoResponse = rpc.call(GetHostInfoRequest {}).await?;
            assert_eq!(
                info.capabilities
                    .iter()
                    .find(|c| c.name == "order.state@1")
                    .unwrap()
                    .enabled,
                enabled
            );
            i.stop(true).await?;
        }
        Ok(())
    })
    .await
}
