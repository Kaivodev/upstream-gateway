use super::*;
use crate::encoding::Encoder;
use crate::order_state::Key;
use crate::tests::v4::{EXEC_CAPS, execution_package};

async fn stateful_gateway(s: &Suite) -> Result<(Gateway, OperationContext)> {
    let mut pkg = execution_package(false);
    let mut manifest: Value = serde_json::from_slice(&pkg.manifest_json)?;
    manifest["requires"]
        .as_array_mut()
        .unwrap()
        .push(json!("order.state@1"));
    manifest["state"] = json!({"schema":1,"write":["create_payment","close_payment"]});
    pkg.manifest_json = plugin_package::json::canonical(&manifest);
    pkg.package_sha256 =
        plugin_package::package_sha256(&pkg.manifest_json, &pkg.plugin_wasm).to_vec();
    s.pool
        .get()
        .await?
        .execute(
            "INSERT INTO packages(digest,code,version,material,approval,binding,ready)
          VALUES ($1,'execution_probe','1.0.0',$2,$3,$4,true)",
            &[
                &pkg.package_sha256,
                &pkg.encode_to_vec(),
                &vec![0u8],
                &[0u8; 32].as_slice(),
            ],
        )
        .await?;
    let mut caps = EXEC_CAPS.to_vec();
    caps.extend(["order.state@1", "abi.v3@1"]);
    crate::schema::apply_draft(&s.pool, None, true).await?;
    let g = s.start_with_caps(&caps).await?;
    let channel = uid();
    let cr = g
        .store_credentials(
            s.caller(),
            StoreCredentialsRequest {
                idempotency_key: uid(),
                channel_code: "execution_probe".into(),
                channel_account_id: channel.clone(),
                credentials_json: serde_json::to_vec(&json!({"key":uid()}))?,
                ..Default::default()
            },
        )
        .await?;
    Ok((
        g,
        OperationContext {
            channel_account_id: channel,
            package_sha256: pkg.package_sha256,
            credentials_ref: cr.credentials_ref,
            credentials_sha256: cr.credentials_sha256,
            ..s.ctx.clone()
        },
    ))
}

fn context(base: &OperationContext, mode: &str) -> Option<OperationContext> {
    Some(OperationContext {
        idempotency_key: uid(),
        config_json: plugin_package::json::canonical(
            &json!({"base":"https://api.example.com","mode":mode,"prefix":"p-"}),
        ),
        ..base.clone()
    })
}

fn payment(order: &str) -> PaymentInput {
    PaymentInput {
        order_id: order.into(),
        money: Some(Money {
            amount: "7".into(),
            currency: "USD".into(),
        }),
        order_facts: Some(OrderFacts {
            created_at: Some(prost_types::Timestamp {
                seconds: 42,
                nanos: 0,
            }),
            ..Default::default()
        }),
    }
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn order_state_rows_require_trade_valid_schema_positive_version_and_sha256() -> Result<()> {
    with_schema(|pool| async move {
        crate::schema::apply_draft(&pool, None, true).await?;
        let c = pool.get().await?;
        let vault = crypto::Vault(Arc::new(LocalKms::ephemeral()));
        let key = Key {
            role: Role::Trade,
            channel: "ch".into(),
            order: "o".into(),
            code: "p".into(),
            schema: 1,
        };
        let sealed = vault.seal(b"x", &key.aad(1))?;
        let sql = "INSERT INTO order_states(role,channel,order_id,code,state_schema,version,sealed,state_sha256)
            VALUES ($1,'ch','o','p',$2,$3,$4,$5)";
        let digest = hash(b"x");
        // Control: the same row with legal values is accepted.
        c.execute(sql, &[&"trade", &1i32, &1i64, &sealed, &digest]).await?;
        for (name, role, schema, version, sha) in [
            ("verification role", "verification", 1i32, 2i64, digest.clone()),
            ("version zero", "trade", 1, 0, digest.clone()),
            ("negative version", "trade", 1, -1, digest.clone()),
            ("schema zero", "trade", 0, 2, digest.clone()),
            ("schema above u16", "trade", 65536, 2, digest.clone()),
            ("short digest", "trade", 1, 2, digest[..31].to_vec()),
            ("empty digest", "trade", 1, 2, vec![]),
        ] {
            assert!(
                c.execute(sql, &[&role, &schema, &version, &sealed, &sha]).await.is_err(),
                "{name} was accepted"
            );
        }
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires PostgreSQL and packaged components"]
async fn wire_evidence_protects_failed_writes_and_the_latest_locked_state() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let (g, base) = stateful_gateway(&s).await?;
        let ctx = |mode| context(&base, mode);
        let channel = &base.channel_account_id;
        let echo = |v: &[u8]| *s.up.echo.lock().unwrap() = Some((false, v.to_vec()));
        let has = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
        // 1. A writer that fails after the peer replied must not publish its candidate state.
        //    An oversized candidate is a structural failure that is not quarantined.
        let candidate = vec![b'q'; 4097];
        echo(&candidate);
        let failed = g
            .close_payment(
                s.caller(),
                ClosePaymentRequest {
                    context: ctx("transport-state-write"),
                    input: Some(payment("failing")),
                },
            )
            .await?
            .execution
            .unwrap();
        assert_eq!(failed.error_code, "output_structure");
        assert!(!has(&s.evidence(&failed).await?, &candidate[..64]));
        // 2. A reader whose response repeats the loaded state keeps only a commitment.
        let opaque = uid().into_bytes();
        echo(&opaque);
        success(
            g.close_payment(
                s.caller(),
                ClosePaymentRequest {
                    context: ctx("transport-state-write"),
                    input: Some(payment("id")),
                },
            )
            .await?
            .execution,
        )?;
        echo(&opaque);
        let read = success(
            g.query_payment(
                s.caller(),
                QueryPaymentRequest {
                    context: ctx("transport-state-read"),
                    input: Some(payment("id")),
                },
            )
            .await?
            .execution,
        )?;
        assert_eq!(read.upstream_code.as_deref(), Some("state_matches"));
        assert!(!has(&s.evidence(&read).await?, &opaque));
        // 3. A writer queued behind another lock holder reads that holder's committed version.
        let mut holder = s.pool.get().await?;
        let guard = holder.transaction().await?;
        let lock = Key {
            role: Role::Trade,
            channel: channel.clone(),
            order: "id".into(),
            code: "another_package".into(),
            schema: 2,
        };
        assert!(lock.lock(&guard, &Cancellation::default()).await?);
        let newer = uid().into_bytes();
        Key {
            role: Role::Trade,
            channel: channel.clone(),
            order: "id".into(),
            code: "execution_probe".into(),
            schema: 1,
        }
        .append(&guard, &g.0.vault, &newer)
        .await?;
        let reads = s.kms.credential_reads.load(Ordering::SeqCst);
        let waiting = tokio::spawn({
            let g = g.clone();
            let caller = s.caller();
            let req = ClosePaymentRequest {
                context: ctx("transport-state-read"),
                input: Some(payment("id")),
            };
            async move { g.close_payment(caller, req).await }
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            while s.kms.credential_reads.load(Ordering::SeqCst) == reads {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        echo(&newer);
        guard.commit().await?;
        let done = success(waiting.await??.execution)?;
        assert_eq!(done.upstream_code.as_deref(), Some("state_matches"));
        assert!(!has(&s.evidence(&done).await?, &newer));
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn verification_instances_never_advertise_order_state() -> Result<()> {
    schema(Role::Verification, |s| async move {
        crate::schema::apply_draft(&s.pool, None, true).await?;
        let mut caps = EXEC_CAPS.to_vec();
        caps.push("order.state@1");
        let enabled = plugin_package::Enabled::explicit(
            plugin_package::Registry::host(),
            &caps.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
            s.g.0.mode.into(),
        )?;
        assert!(enabled.contains("order.state@1"));
        let mut narrowed = enabled.clone();
        let client = s.pool.get().await?;
        crate::schema::restrict_state(&**client, Role::Verification, &mut narrowed).await?;
        assert!(!narrowed.contains("order.state@1"));
        let g = s.start_with_caps(&caps).await?;
        assert!(!g.0.packages.enabled.contains("order.state@1"));
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires PostgreSQL and packaged components"]
async fn one_unreadable_state_row_does_not_fence_the_executor() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let (g, base) = stateful_gateway(&s).await?;
        let ctx = |mode| context(&base, mode);
        let channel = &base.channel_account_id;
        // A row whose digest disagrees with its sealed value (the existing test shows it is stored).
        let key = Key { role: Role::Trade, channel: channel.clone(), order: "id".into(),
            code: "execution_probe".into(), schema: 1 };
        let forged = g.0.vault.seal(b"forged", &key.aad(1))?;
        s.pool.get().await?.execute(
            "INSERT INTO order_states(role,channel,order_id,code,state_schema,version,sealed,state_sha256)
             VALUES ('trade',$1,'id','execution_probe',1,1,$2,$3)",
            &[channel, &forged, &hash(b"other")]).await?;
        let opens = s.up.opens.load(Ordering::SeqCst);
        let req = QueryPaymentRequest {
            context: ctx("transport-state-read"), input: Some(payment("id")),
        };
        let first = g.query_payment(s.caller(), req.clone()).await?;
        assert_eq!(first, g.query_payment(s.caller(), req).await?);
        assert_failure(first.execution, "state_unavailable");
        assert_failure(g.close_payment(s.caller(), ClosePaymentRequest {
            context: ctx("transport-state-read"), input: Some(payment("id")),
        }).await?.execution, "state_unavailable");
        // Exercise a SQL read error inside the writer transaction as well as on a reader.
        let client = s.pool.get().await?;
        client.batch_execute("ALTER TABLE order_states RENAME TO unavailable_states").await?;
        assert_failure(g.query_payment(s.caller(), QueryPaymentRequest {
            context: ctx("transport"), input: Some(payment("healthy")),
        }).await?.execution, "state_unavailable");
        assert_failure(g.close_payment(s.caller(), ClosePaymentRequest {
            context: ctx("transport"), input: Some(payment("healthy")),
        }).await?.execution, "state_unavailable");
        client.batch_execute("ALTER TABLE unavailable_states RENAME TO order_states").await?;
        // The credentials KMS fails once before the state read on the same order.
        let (sender, receiver) = std::sync::mpsc::channel();
        drop(sender);
        *s.kms.before_open.lock().unwrap() = Some(receiver);
        assert_failure(g.query_payment(s.caller(), QueryPaymentRequest {
            context: ctx("transport"), input: Some(payment("id")),
        }).await?.execution, "credential_unavailable");
        assert_eq!(s.up.opens.load(Ordering::SeqCst), opens);
        assert!(!g.needs_restart());
        *s.up.echo.lock().unwrap() = Some((false, uid().into_bytes()));
        success(g.query_payment(s.caller(), QueryPaymentRequest {
            context: ctx("transport"), input: Some(payment("healthy")),
        }).await?.execution)?;
        Ok(())
    }).await
}

fn assert_failure(execution: Option<ExecutionResult>, code: &str) {
    let x = execution.unwrap();
    assert_eq!(x.category(), ExecutionCategory::NotSent);
    assert_eq!(x.error_code, code);
    assert_eq!((x.requests, x.responses, x.steps), (0, 0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires PostgreSQL and packaged components"]
async fn reclaimed_verify_preserves_the_original_callback_commitment() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let (g, base) = stateful_gateway(&s).await?;
        let mut client = s.pool.get().await?;
        let key = Key {
            role: Role::Trade,
            channel: base.channel_account_id.clone(),
            order: "id".into(),
            code: "execution_probe".into(),
            schema: 1,
        };
        let prior = uid();
        let tx = client.transaction().await?;
        key.append(&tx, &g.0.vault, prior.as_bytes()).await?;
        tx.commit().await?;
        let raw = CallbackPayload {
            method: "POST".into(),
            headers: vec![HttpHeader {
                name: "X-Receipt".into(),
                values: vec![prior.clone()],
            }],
            ..Default::default()
        };
        let mut fragment = Encoder::default();
        fragment.callback(&raw);
        let mut request = VerifyCallbackRequest {
            context: context(&base, "callback-route"),
            input: Some(VerifyCallbackInput {
                order_id: "id".into(),
                wire_id: Some("p-id".into()),
                raw: Some(raw),
                money: payment("id").money,
                order_facts: payment("id").order_facts,
            }),
        };
        let check = async |gateway: &Gateway, request: VerifyCallbackRequest| -> Result<()> {
            let x = success(
                gateway
                    .verify_callback(s.caller(), request)
                    .await?
                    .execution,
            )?;
            assert_eq!(x.requests, 0);
            let evidence = s.evidence(&x).await?;
            assert!(!evidence.windows(prior.len()).any(|w| w == prior.as_bytes()));
            let digest = hash(&fragment.0);
            assert!(evidence.windows(32).any(|w| w == digest));
            Ok(())
        };
        check(&g, request.clone()).await?;
        request.context.as_mut().unwrap().idempotency_key = uid();
        client
            .batch_execute(
                "CREATE FUNCTION interrupt_verify() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'test interruption'; END $$;
            CREATE TRIGGER interrupt_verify BEFORE UPDATE OF terminal ON operations
                FOR EACH ROW EXECUTE FUNCTION interrupt_verify()",
            )
            .await?;
        assert!(
            g.verify_callback(s.caller(), request.clone())
                .await
                .is_err()
        );
        assert!(g.needs_restart());
        let tx = client.transaction().await?;
        key.append(&tx, &g.0.vault, uid().as_bytes()).await?;
        tx.batch_execute("DROP TRIGGER interrupt_verify ON operations")
            .await?;
        tx.commit().await?;
        let mut caps = EXEC_CAPS.to_vec();
        caps.extend(["order.state@1", "abi.v3@1"]);
        let next = s.start_with_caps(&caps).await?;
        check(&next, request).await
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires PostgreSQL and packaged components"]
async fn transient_state_reads_retry_before_the_only_dispatch() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let (g, base) = stateful_gateway(&s).await?;
        let mut client = s.pool.get().await?;
        let key = Key {
            role: Role::Trade,
            channel: base.channel_account_id.clone(),
            order: "id".into(),
            code: "execution_probe".into(),
            schema: 1,
        };
        let bytes = uid().into_bytes();
        let tx = client.transaction().await?;
        key.append(&tx, &g.0.vault, &bytes).await?;
        // The sequence survives rollback. Each first SELECT aborts its transaction.
        tx.batch_execute(
            "ALTER TABLE order_states RENAME TO saved_states;
            CREATE SEQUENCE read_attempt;
            CREATE FUNCTION read_sealed(value bytea) RETURNS bytea LANGUAGE plpgsql AS $$
            BEGIN
                IF nextval('read_attempt') = 1 THEN
                    RAISE EXCEPTION 'test read interruption' USING ERRCODE = '40001';
                END IF;
                RETURN value;
            END $$;
            CREATE VIEW order_states AS SELECT role, channel, order_id, code, state_schema,
                version, read_sealed(sealed) AS sealed, state_sha256 FROM saved_states",
        )
        .await?;
        tx.commit().await?;
        for write in [false, true] {
            client
                .batch_execute("ALTER SEQUENCE read_attempt RESTART WITH 1")
                .await?;
            *s.up.echo.lock().unwrap() = Some((false, bytes.clone()));
            let context = context(&base, "transport-state-read");
            let input = Some(payment("id"));
            let calls = s.up.calls.load(Ordering::SeqCst);
            let x = if write {
                g.close_payment(s.caller(), ClosePaymentRequest { context, input })
                    .await?
                    .execution
            } else {
                g.query_payment(s.caller(), QueryPaymentRequest { context, input })
                    .await?
                    .execution
            };
            let x = success(x)?;
            assert_eq!(x.upstream_code.as_deref(), Some("state_matches"));
            assert_eq!(x.requests, 1);
            assert_eq!(s.up.calls.load(Ordering::SeqCst), calls + 1);
            assert_eq!(
                client
                    .query_one("SELECT last_value FROM read_attempt", &[])
                    .await?
                    .get::<_, i64>(0),
                2
            );
        }
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires PostgreSQL and packaged components"]
async fn callback_evidence_follows_the_state_read_outcome() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let (g, base) = stateful_gateway(&s).await?;
        let mut client = s.pool.get().await?;
        let key = |order: &str| Key {
            role: Role::Trade,
            channel: base.channel_account_id.clone(),
            order: order.into(),
            code: "execution_probe".into(),
            schema: 1,
        };
        let verify = |order: &str, marker: &str| {
            let raw = CallbackPayload {
                method: "POST".into(),
                headers: vec![HttpHeader { name: "X-Marker".into(), values: vec![marker.into()] }],
                ..Default::default()
            };
            let mut fragment = Encoder::default();
            fragment.callback(&raw);
            (
                VerifyCallbackRequest {
                    context: context(&base, "callback-route"),
                    input: Some(VerifyCallbackInput {
                        order_id: order.into(),
                        wire_id: Some(format!("p-{order}")),
                        raw: Some(raw),
                        money: payment(order).money,
                        order_facts: payment(order).order_facts,
                    }),
                },
                fragment.0,
            )
        };
        let has = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
        // A healthy order whose state does not occur in the callback keeps the raw callback.
        let tx = client.transaction().await?;
        key("clean").append(&tx, &g.0.vault, b"unrelated-state-value").await?;
        tx.commit().await?;
        let (request, fragment) = verify("clean", "clean-callback-marker");
        let x = success(g.verify_callback(s.caller(), request).await?.execution)?;
        let evidence = s.evidence(&x).await?;
        assert!(has(&evidence, b"clean-callback-marker"));
        assert!(!has(&evidence, &hash(&fragment)));
        // An unreadable state row yields NOT_SENT and a conservative callback commitment.
        let forged = g.0.vault.seal(b"forged", &key("bad").aad(1))?;
        client.execute(
            "INSERT INTO order_states(role,channel,order_id,code,state_schema,version,sealed,state_sha256)
             VALUES ('trade',$1,'bad','execution_probe',1,1,$2,$3)",
            &[&base.channel_account_id, &forged, &hash(b"other")]).await?;
        let (request, fragment) = verify("bad", "damaged-order-marker");
        let x = g.verify_callback(s.caller(), request).await?.execution.unwrap();
        assert_eq!(x.error_code, "state_unavailable");
        let evidence = s.evidence(&x).await?;
        assert!(!has(&evidence, b"damaged-order-marker"));
        assert!(has(&evidence, &hash(&fragment)));
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires PostgreSQL and packaged components"]
async fn a_state_read_failing_through_the_retry_window_is_a_replayable_not_sent_result()
-> Result<()> {
    schema(Role::Trade, |s| async move {
        let (g, base) = stateful_gateway(&s).await?;
        let mut client = s.pool.get().await?;
        // The read must reach a row, or the failing projection is never evaluated.
        let tx = client.transaction().await?;
        Key {
            role: Role::Trade,
            channel: base.channel_account_id.clone(),
            order: "id".into(),
            code: "execution_probe".into(),
            schema: 1,
        }
        .append(&tx, &g.0.vault, b"stored-session-value")
        .await?;
        tx.commit().await?;
        client
            .batch_execute(
                "ALTER TABLE order_states RENAME TO saved_states;
                 CREATE FUNCTION always_down(value bytea) RETURNS bytea LANGUAGE plpgsql AS $$
                 BEGIN RAISE EXCEPTION 'outage' USING ERRCODE = '40001'; END $$;
                 CREATE VIEW order_states AS SELECT role, channel, order_id, code, state_schema,
                     version, always_down(sealed) AS sealed, state_sha256 FROM saved_states",
            )
            .await?;
        let req = QueryPaymentRequest {
            context: context(&base, "transport"),
            input: Some(payment("id")),
        };
        let first = g.query_payment(s.caller(), req.clone()).await;
        // The storage outage ends; the owner retries with the same idempotency key.
        client
            .batch_execute(
                "DROP VIEW order_states; ALTER TABLE saved_states RENAME TO order_states",
            )
            .await?;
        let again = g.query_payment(s.caller(), req).await?;
        // As with a KMS failure on credentials, the failure is the key's replayable
        // NOT_SENT result. A retry needs a new idempotency key.
        let result =
            |x: Option<&ExecutionResult>| x.map(|x| (x.category, x.error_code.clone(), x.requests));
        let not_sent = Some((
            ExecutionCategory::NotSent as i32,
            "state_unavailable".to_string(),
            0,
        ));
        assert_eq!(result(first?.execution.as_ref()), not_sent);
        assert_eq!(result(again.execution.as_ref()), not_sent);
        Ok(())
    })
    .await
}
