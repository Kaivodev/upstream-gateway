use super::*;
use crate::order_state::Key;

fn key() -> Key {
    Key {
        role: Role::Trade,
        channel: "account".into(),
        order: "order".into(),
        code: "probe".into(),
        schema: 1,
    }
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn draft_versions_are_idempotent_sealed_and_isolated_by_the_full_key() -> Result<()> {
    with_schema(|p| async move {
        let c = p.get().await?;
        assert_eq!(crate::schema::apply(&p, None).await?, 2);
        assert!(
            c.query_one("SELECT to_regclass('order_states') IS NULL", &[])
                .await?
                .get::<_, bool>(0)
        );
        for _ in 0..2 {
            assert_eq!(crate::schema::apply_draft(&p, None, true).await?, 3);
            assert_eq!(crate::schema::apply(&p, None).await?, 3);
        }
        let row = c
            .query_one(
                "SELECT min_reader FROM gateway_migrations WHERE version=3",
                &[],
            )
            .await?;
        assert_eq!(row.get::<_, i32>(0), 2);
        crate::schema::require_current(&p).await?;
        let mut c = p.get().await?;
        let tx = c.transaction().await?;
        let key = key();
        let vault = crypto::Vault(Arc::new(LocalKms::ephemeral()));
        key.append(&tx, &vault, b"first").await?;
        key.append(&tx, &vault, b"second").await?;
        tx.commit().await?;
        assert_eq!(key.latest(&c, &vault).await?.unwrap(), b"second");
        for other in [
            Key {
                channel: "else".into(),
                ..key.clone()
            },
            Key {
                order: "another".into(),
                ..key.clone()
            },
            Key {
                code: "different".into(),
                ..key.clone()
            },
            Key {
                schema: 2,
                ..key.clone()
            },
        ] {
            assert!(other.latest(&c, &vault).await?.is_none());
        }
        let rows = c
            .query(
                "SELECT version,state_sha256,sealed FROM order_states ORDER BY version",
                &[],
            )
            .await?;
        for (i, bytes) in [b"first".as_slice(), b"second"].into_iter().enumerate() {
            assert_eq!(rows[i].get::<_, i64>(0), i as i64 + 1);
            assert_eq!(rows[i].get::<_, Vec<u8>>(1), hash(bytes));
            assert_eq!(
                &**vault.open(rows[i].get(2), &key.aad(i as i64 + 1))?,
                bytes
            );
        }
        assert!(
            c.execute("UPDATE order_states SET sealed=sealed", &[])
                .await
                .is_err()
        );
        assert!(c.execute("DELETE FROM order_states", &[]).await.is_err());
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn order_writers_serialize_to_deadline_while_readers_see_the_last_commit() -> Result<()> {
    with_schema(|p| async move {
        crate::schema::apply_draft(&p, None, true).await?;
        let key = key();
        let vault = crypto::Vault(Arc::new(LocalKms::ephemeral()));
        let mut a = p.get().await?;
        let mut b = p.get().await?;
        let first = a.transaction().await?;
        assert!(key.lock(&first, &Cancellation::default()).await?);
        key.append(&first, &vault, b"first").await?;
        let second = b.transaction().await?;
        let reader = p.get().await?;
        let until = |d| Cancellation {
            deadline: Some(Instant::now() + d),
            ..Default::default()
        };
        assert!(
            tokio::time::timeout(Duration::from_secs(1), key.latest(&reader, &vault))
                .await??
                .is_none()
        );
        assert!(!key.lock(&second, &until(Duration::from_millis(80))).await?);
        let cancel = until(Duration::from_secs(3));
        {
            let lock = key.lock(&second, &cancel);
            tokio::pin!(lock);
            assert!(
                tokio::time::timeout(Duration::from_millis(50), &mut lock)
                    .await
                    .is_err()
            );
            first.commit().await?;
            assert!(lock.await?);
        }
        assert_eq!(key.latest(&second, &vault).await?.unwrap(), b"first");
        key.append(&second, &vault, b"second").await?;
        second.commit().await?;
        assert_eq!(key.latest(&reader, &vault).await?.unwrap(), b"second");
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires PostgreSQL and packaged components"]
async fn terminal_state_is_private_replayed_once_and_survives_a_dispatched_fence() -> Result<()> {
    use crate::tests::v4::{EXEC_CAPS, execution_package};
    schema(Role::Trade, |s| async move {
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
                    &vec![0u8; 32],
                ],
            )
            .await?;
        let mut caps = EXEC_CAPS.to_vec();
        caps.extend(["order.state@1", "abi.v3@1"]);
        let g = s.start_with_caps(&caps).await?;
        assert!(matches!(
            g.0.cache.read().unwrap().get(&pkg.package_sha256),
            Some(service::PackageState::Unavailable)
        ));
        assert!(
            crate::check::rejections(
                &s.pool,
                Role::Trade,
                g.0.mode,
                &plugin_package::Enabled::explicit(
                    plugin_package::Registry::host(),
                    &caps.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                    g.0.mode.into()
                )?
            )
            .await?
            .iter()
            .any(|line| line.contains("order.state@1"))
        );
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
        let ctx = |mode: &str| {
            Some(OperationContext {
                idempotency_key: uid(),
                channel_account_id: channel.clone(),
                package_sha256: pkg.package_sha256.clone(),
                credentials_ref: cr.credentials_ref.clone(),
                credentials_sha256: cr.credentials_sha256.clone(),
                config_json: plugin_package::json::canonical(
                    &json!({"base":"https://api.example.com","mode":mode,"prefix":"p-"}),
                ),
                ..s.ctx.clone()
            })
        };
        let input = PaymentInput {
            order_id: "id".into(),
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
        };
        let opaque = uid().into_bytes();
        let emit = || *s.up.echo.lock().unwrap() = Some((false, opaque.clone()));
        let close = ClosePaymentRequest {
            context: ctx("transport-state-write"),
            input: Some(input.clone()),
        };
        emit();
        let saved = g.close_payment(s.caller(), close.clone()).await?;
        let x = success(saved.execution.clone())?;
        assert_eq!(g.close_payment(s.caller(), close).await?, saved);
        let same_commit: bool = s.pool.get().await?.query_one(
            "SELECT s.xmin = o.xmin FROM order_states s, operations o WHERE o.exchange=$1 AND o.terminal IS NOT NULL",
            &[&x.exchange_id],
        ).await?.get(0);
        assert!(same_commit);
        assert!(
            !saved
                .encode_to_vec()
                .windows(opaque.len())
                .any(|w| w == opaque)
        );
        let evidence = s.evidence(&x).await?;
        assert!(!evidence.windows(opaque.len()).any(|w| w == opaque));
        assert!(evidence.ends_with(&hash(&opaque)));
        assert!(
            s.events
                .logs
                .lock()
                .unwrap()
                .iter()
                .all(|line| !line.as_bytes().windows(opaque.len()).any(|w| w == opaque))
        );
        // A fresh create on a previously seen platform order is a subsequent operation too.
        emit();
        let again = g.create_payment(s.caller(), CreatePaymentRequest {
            context: ctx("transport-state-read"),
            input: Some(CreatePaymentInput {order_id:input.order_id.clone(),money:input.money.clone(),
                method:"card".into(),order_facts:input.order_facts.clone(),..Default::default()}),
        }).await?;
        assert_eq!(success(again.execution)?.upstream_code.as_deref(), Some("state_matches"));
        // Even a close that ultimately returns no state must take the writer lock.
        let mut holder = s.pool.get().await?;
        let guard = holder.transaction().await?;
        let locked = Key { role: Role::Trade, channel: channel.clone(), order: "id".into(),
            code: "another_package".into(), schema: 2 };
        assert!(locked.lock(&guard, &Cancellation::default()).await?);
        let reads = s.kms.credential_reads.load(Ordering::SeqCst);
        let mut waiting = tokio::spawn({
            let g = g.clone();
            let caller = s.caller();
            let req = ClosePaymentRequest {context:ctx("transport-state-read"),input:Some(input.clone())};
            async move {g.close_payment(caller,req).await}
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            while s.kms.credential_reads.load(Ordering::SeqCst) == reads {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await?;
        assert!(tokio::time::timeout(Duration::from_millis(80), &mut waiting).await.is_err());
        emit();
        let read = g
            .query_payment(
                s.caller(),
                QueryPaymentRequest {
                    context: ctx("transport-state-read"),
                    input: Some(input.clone()),
                },
            )
            .await?;
        assert_eq!(
            success(read.execution)?.upstream_code.as_deref(),
            Some("state_matches")
        );
        emit();
        guard.commit().await?;
        assert_eq!(success(waiting.await??.execution)?.upstream_code.as_deref(), Some("state_matches"));
        emit();
        let denied = g
            .query_payment(
                s.caller(),
                QueryPaymentRequest {
                    context: ctx("transport-state-write"),
                    input: Some(input.clone()),
                },
            )
            .await?;
        assert_eq!(denied.execution.unwrap().error_code, "output_structure");
        // Fence the executor in the receipt transaction, after the peer's reply is durable.
        // Recovery has no copy of the guest result with which to screen a prospective value.
        s.pool.get().await?.batch_execute("CREATE FUNCTION fence_after_receipt() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN UPDATE executors SET fenced=true WHERE id=NEW.executor; RETURN NEW; END $$;
            CREATE TRIGGER fence_after_receipt AFTER UPDATE OF responses ON operations FOR EACH ROW
            WHEN (NEW.key='fence-writer') EXECUTE FUNCTION fence_after_receipt()").await?;
        let candidate = uid().into_bytes();
        *s.up.echo.lock().unwrap() = Some((false,candidate.clone()));
        let mut close = ClosePaymentRequest {context:ctx("transport-state-write"),input:Some(input)};
        close.context.as_mut().unwrap().idempotency_key = "fence-writer".into();
        let _ = g.close_payment(s.caller(), close.clone()).await;
        let recovered = s
            .start_with_caps(&caps)
            .await?
            .close_payment(s.caller(), close)
            .await?
            .execution
            .unwrap();
        assert_eq!(
            (recovered.category(), recovered.error_code.as_str()),
            (ExecutionCategory::Unknown, "dispatch_interrupted")
        );
        assert_eq!(recovered.responses, 1);
        assert!(!s.evidence(&recovered).await?.windows(candidate.len()).any(|w|w==candidate));
        let rows = s
            .pool
            .get()
            .await?
            .query("SELECT version,state_sha256 FROM order_states", &[])
            .await?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get::<_, Vec<u8>>(1), hash(&opaque));
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn every_version_requires_authenticated_bytes_and_their_digest() -> Result<()> {
    with_schema(|pool| async move {
        crate::schema::apply_draft(&pool, None, true).await?;
        let c = pool.get().await?;
        let result = c.execute("INSERT INTO order_states(role, channel, order_id, code, state_schema, version, sealed, state_sha256)
            VALUES ('trade', 'ch', 'id', 'plugin', 1, 1, NULL, NULL)", &[]).await;
        assert!(result.is_err());
        let key = key();
        let vault = crypto::Vault(Arc::new(LocalKms::ephemeral()));
        let mut writer = pool.get().await?;
        for value in [vec![], vec![255;4096]] {
            let tx = writer.transaction().await?;
            key.append(&tx, &vault, &value).await?;
            tx.commit().await?;
            assert_eq!(key.latest(&c, &vault).await?, Some(value));
        }
        let insert = "INSERT INTO order_states(role,channel,order_id,code,state_schema,version,sealed,state_sha256)
            VALUES ('trade','account','order','probe',1,3,$1,$2)";
        let large = vec![0u8;4097];
        assert!(c.execute(insert,&[&vault.seal(&large,&key.aad(3))?,&hash(&large)]).await.is_err());
        let forged = b"synthetic value";
        c.execute(insert,&[&vault.seal(forged,&key.aad(3))?,&hash(b"wrong")]).await?;
        let error = key.latest(&c,&vault).await.unwrap_err();
        assert_eq!(error.code(), Code::DataLoss);
        assert!(!error.message().contains("synthetic value"));
        Ok(())
    }).await
}
