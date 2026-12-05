#[path = "../../tests/support/catalog.rs"]
mod catalog;

use crate::{
    api::*,
    business::{Input, Material},
    crypto::{Kms, LocalKms},
    encoding::hash,
    journal::{Claim, Lease},
    *,
};
use anyhow::{Result, ensure};
use base64::prelude::*;
use deadpool_postgres::Pool;
use plugin_host::form;
use plugin_host::{
    environment::{Cancellation, CapturedResponse, Connection, Dispatch, Incoming, Transport},
    package::{Package, hex},
    types::HttpRequest,
};
use prost::Message;
use serde_json::{Value, json};
use sha2::Digest;
use std::{
    collections::BTreeMap,
    io::Cursor,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio_postgres::Config;
use tonic::Code;
use uuid::Uuid;

fn uid() -> String {
    Uuid::now_v7().to_string()
}
fn caller(role: Role) -> VerifiedCaller {
    VerifiedCaller::for_test(role.caller(), Instant::now() + Duration::from_secs(60))
}
#[derive(Default)]
struct Observer {
    alerts: Mutex<Vec<String>>,
    logs: Mutex<Vec<String>>,
}
impl Events for Observer {
    fn alert(&self, c: &'static str) {
        self.alerts.lock().unwrap().push(c.into())
    }
    fn log(&self, v: &Value) {
        self.logs.lock().unwrap().push(v.to_string())
    }
    fn package_event(&self, code: &'static str, digest: &str) {
        self.alerts
            .lock()
            .unwrap()
            .push(format!("{code} package={digest}"));
    }
}
struct CountingKms {
    local: LocalKms,
    credential_reads: AtomicUsize,
    before_open: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}
impl Kms for CountingKms {
    fn wrap(&self, d: &[u8], a: &[u8]) -> Result<Vec<u8>, tonic::Status> {
        self.local.wrap(d, a)
    }
    fn unwrap(&self, d: &[u8], a: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, tonic::Status> {
        if a.get(4..)
            .is_some_and(|b| b.starts_with(b"aipay.upstream.credentials.v1"))
        {
            self.credential_reads.fetch_add(1, Ordering::SeqCst);
            if let Some(resume) = self.before_open.lock().unwrap().take() {
                resume
                    .recv_timeout(Duration::from_secs(10))
                    .map_err(|_| tonic::Status::unavailable("test deadline"))?;
            }
        }
        self.local.unwrap(d, a)
    }
    fn development_only(&self) -> bool {
        true
    }
}
struct Offline {
    opens: AtomicUsize,
    fail_open: AtomicBool,
    calls: AtomicUsize,
    responses: BTreeMap<String, Vec<u8>>,
    echo: Mutex<Option<(bool, Vec<u8>)>>,
    pause: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}
impl Transport for Offline {
    fn open(
        &self,
        _: &HttpRequest,
        _: Instant,
        _: &Cancellation,
    ) -> Result<Box<dyn Connection + '_>> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        ensure!(!self.fail_open.load(Ordering::SeqCst), "connection refused");
        Ok(Box::new(self))
    }
    fn send(
        &self,
        _: &HttpRequest,
        r: &HttpRequest,
        _: Instant,
        _: &Cancellation,
    ) -> Result<Incoming> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(rx) = self.pause.lock().unwrap().take() {
            rx.recv_timeout(Duration::from_secs(10))?
        }
        let mut headers = vec![("Content-Type".into(), vec!["application/json".into()])];
        let body = if let Some((header, v)) = self.echo.lock().unwrap().take() {
            if header {
                headers.push(("X-Echo".into(), vec![String::from_utf8(v)?]));
                vec![]
            } else {
                v
            }
        } else {
            self.responses
                .get(&r.url)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("unrecorded URL"))?
        };
        Ok(Incoming {
            status: 200,
            headers,
            body: Box::new(Cursor::new(body)),
        })
    }
}
struct Suite {
    g: Gateway,
    pool: Pool,
    kms: Arc<CountingKms>,
    up: Arc<Offline>,
    events: Arc<Observer>,
    pkg: PluginPackage,
    publication: RegisterPackageRequest,
    ctx: OperationContext,
    secret: String,
    fixtures: BTreeMap<String, Value>,
}
async fn schema<F, Fut>(role: Role, body: F) -> Result<()>
where
    F: FnOnce(Suite) -> Fut + Send + 'static,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    with_schema(move |p| async move {
        crate::schema::apply(&p, None).await?;
        body(Suite::new(role, p).await?).await
    })
    .await
}

async fn with_schema<F, Fut>(body: F) -> Result<()>
where
    F: FnOnce(Pool) -> Fut + Send + 'static,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let mut cfg = std::env::var("AIPAY_TEST_DATABASE_URL")?.parse::<Config>()?;
    let admin = pool(cfg.clone())?;
    let schema = format!("ug3_{}", Uuid::now_v7().simple());
    let mut c = admin.get().await?;
    let tx = c.transaction().await?;
    tx.batch_execute(&format!("CREATE SCHEMA {schema}")).await?;
    tx.commit().await?;
    cfg.options(format!("-c search_path={schema}"));
    let p = pool(cfg)?;
    let job = tokio::spawn(body(p)).await;
    let tx = c.transaction().await?;
    tx.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await?;
    tx.commit().await?;
    job?
}
#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn migration_preserves_v07_identity() -> Result<()> {
    with_schema(|p| async move {
        let role = Role::Trade;
        let vault = crypto::Vault(Arc::new(LocalKms::ephemeral()));
        let aad = crypto::aad("aipay.upstream.callback-fingerprints.v1", role, &[]);
        let mut key = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::fill(key.as_mut())?;
        let sealed = vault.seal(key.as_ref(), &aad)?;

        // Recreate the committed v0.7 startup state using its original SQL and envelope.
        let mut c = p.get().await?;
        let tx = c.transaction().await?;
        tx.batch_execute("CREATE TABLE gateway_migrations (version integer PRIMARY KEY)")
            .await?;
        tx.batch_execute(include_str!("../../migrations/001_gateway.sql"))
            .await?;
        tx.execute("INSERT INTO gateway_migrations VALUES (1)", &[])
            .await?;
        tx.execute(
            "INSERT INTO gateway_identity(role,fingerprint_key) VALUES($1,$2)",
            &[&role.name(), &sealed],
        )
        .await?;
        tx.batch_execute(include_str!("../../migrations/002_audit_times.sql"))
            .await?;
        tx.execute("INSERT INTO gateway_migrations VALUES (2)", &[])
            .await?;
        tx.commit().await?;

        crate::schema::apply(&p, None).await?;
        crate::schema::require_current(&p).await?;
        db::identity(&p, role, &vault).await?;
        let row = c
            .query_one("SELECT role,fingerprint_key FROM gateway_identity", &[])
            .await?;
        ensure!(row.get::<_, &str>(0) == role.name() && row.get::<_, &[u8]>(1) == sealed);
        ensure!(
            db::identity(&p, Role::Verification, &vault)
                .await
                .err()
                .unwrap()
                .message()
                == "database role mismatch"
        );
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn concurrent_identity_initialization_uses_one_key() -> Result<()> {
    with_schema(|p| async move {
        crate::schema::apply(&p, None).await?;
        let vault = crypto::Vault(Arc::new(LocalKms::ephemeral()));
        let (a, b) = tokio::try_join!(
            db::identity(&p, Role::Trade, &vault),
            db::identity(&p, Role::Trade, &vault)
        )?;
        let values = BTreeMap::from([("field".into(), zeroize::Zeroizing::new(uid()))]);
        ensure!(a.describe(&values) == b.describe(&values));
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn schema_range_checks_every_newer_migration() -> Result<()> {
    with_schema(|p| async move {
        assert_eq!(crate::schema::apply(&p, None).await?, 2);
        let c = p.get().await?;
        for (change, version, readable) in [
            ("INSERT INTO gateway_migrations VALUES (3)", 3, false),
            ("ALTER TABLE gateway_migrations ADD COLUMN min_reader integer", 3, false),
            ("UPDATE gateway_migrations SET min_reader=1 WHERE version=3", 3, true),
            ("UPDATE gateway_migrations SET min_reader=2 WHERE version=3", 3, true),
            ("INSERT INTO gateway_migrations(version) VALUES (4)", 4, false),
            ("UPDATE gateway_migrations SET min_reader=2 WHERE version=4", 4, true),
            ("UPDATE gateway_migrations SET min_reader=3 WHERE version=3", 4, false),
            ("UPDATE gateway_migrations SET min_reader=2 WHERE version=3;
              INSERT INTO gateway_migrations(version,min_reader) VALUES (5,2),(6,1),(7,2),(8,1)", 8, true),
            ("UPDATE gateway_migrations SET min_reader=3 WHERE version=6", 8, false),
        ] {
            c.batch_execute(change).await?;
            let history = async || -> Result<Vec<(i32, String)>> {
                Ok(c.query("SELECT version, xmin::text FROM gateway_migrations ORDER BY version", &[]).await?
                    .iter().map(|row| (row.get(0), row.get(1))).collect())
            };
            let before = history().await?;
            let serve = crate::schema::require_current(&p).await;
            let structure = catalog::snapshot(&c).await?;
            let migrate = crate::schema::apply(&p, None).await;
            assert_eq!(catalog::snapshot(&c).await?, structure, "{change}");
            if readable {
                serve?;
                assert_eq!(migrate?, version);
            } else {
                for status in [serve.unwrap_err(), migrate.unwrap_err()] {
                    assert_eq!(status.code(), Code::FailedPrecondition);
                    assert_eq!(status.message(), format!("database schema version {version}, expected 2. Please run upstream-gateway migrate"));
                }
            }
            assert_eq!(history().await?, before);
        }
        Ok(())
    }).await
}

fn read_plugin(name: &str) -> Result<PluginPackage> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .join("dist/packages")
        .join(name);
    let p = Package::read(&path)?;
    let manifest_json = plugin_host::json::canonical(&json!(p.manifest));
    let mut pkg = PluginPackage {
        manifest_json,
        plugin_wasm: p.wasm,
        fixtures: p
            .fixtures
            .into_iter()
            .map(|(path, content)| PluginFixture { path, content })
            .collect(),
        ..Default::default()
    };
    rehash(&mut pkg);
    Ok(pkg)
}

fn rehash(pkg: &mut PluginPackage) {
    pkg.package_sha256 = sha2::Sha256::new()
        .chain_update(&pkg.manifest_json)
        .chain_update(&pkg.plugin_wasm)
        .finalize()
        .to_vec();
}

async fn publish(g: &Gateway, pkg: &PluginPackage, key: &str) -> Result<RegisterPackageRequest> {
    let role = g.0.role;
    let replay = g
        .replay_package(
            caller(role),
            ReplayPackageRequest {
                package: Some(pkg.clone()),
            },
        )
        .await?;
    let publication = RegisterPackageRequest {
        idempotency_key: key.into(),
        package: Some(pkg.clone()),
        approved_digests: replay.digests,
        publication: Some(ApprovalReference {
            approval_request_id: uid(),
            request_digest: vec![7; 32],
        }),
    };
    g.register_package(caller(role), publication.clone())
        .await?;
    Ok(publication)
}

async fn package_snapshot(
    pool: &Pool,
    table: &str,
    ready: &[(&[u8], bool)],
) -> Result<Vec<String>> {
    let sql = format!("SELECT digest, ready, xmin::text FROM {table} ORDER BY digest");
    let rows = pool.get().await?.query(&sql, &[]).await?;
    let states: BTreeMap<_, _> = rows
        .iter()
        .map(|r| (r.get::<_, &[u8]>(0), r.get::<_, bool>(1)))
        .collect();
    assert_eq!(states, ready.iter().copied().collect());
    Ok(rows.iter().map(|r| r.get(2)).collect())
}

impl Suite {
    async fn new(role: Role, pool: Pool) -> Result<Self> {
        let pkg = read_plugin(if role == Role::Trade {
            "sim_form_md5"
        } else {
            "sim_form_md5_verify"
        })?;
        let mut fixtures = BTreeMap::new();
        let mut responses = BTreeMap::new();
        for fixture in &pkg.fixtures {
            if !fixture.path.ends_with("_success.json") {
                continue;
            }
            let f: Value = serde_json::from_slice(&fixture.content)?;
            if let Some(x) = f["exchanges"].as_array().unwrap().first() {
                let b = BASE64_STANDARD.decode(x["response"]["body"].as_str().unwrap())?;
                let mut value: Value = serde_json::from_slice(&b)?;
                if let Some(order) = value["order"].as_object_mut() {
                    order.remove("expire_time");
                }
                responses.insert(
                    x["request"]["url"].as_str().unwrap().into(),
                    serde_json::to_vec(&value)?,
                );
            }
            fixtures.insert(f["operation"].as_str().unwrap().into(), f);
        }
        let kms = Arc::new(CountingKms {
            local: LocalKms::ephemeral(),
            credential_reads: 0.into(),
            before_open: Default::default(),
        });
        let up = Arc::new(Offline {
            opens: 0.into(),
            fail_open: false.into(),
            calls: 0.into(),
            responses,
            echo: Default::default(),
            pause: Default::default(),
        });
        let events = Arc::new(Observer::default());
        let mode = Mode::Development {
            allow_loopback_http: true,
            allow_private_http: false,
            allow_uncommitted: true,
        };
        package_snapshot(&pool, "packages", &[]).await?;
        let g = Gateway::init(
            pool.clone(),
            role,
            mode,
            kms.clone(),
            up.clone(),
            events.clone(),
        )
        .await?;
        package_snapshot(&pool, "packages", &[]).await?;
        let publication = publish(&g, &pkg, "publish").await?;
        let mut random = [0; 32];
        getrandom::fill(&mut random).unwrap();
        let secret = BASE64_STANDARD.encode(random);
        let field = if role == Role::Trade {
            "shared"
        } else {
            "query_key"
        };
        let channel = uid();
        let cred = g
            .store_credentials(
                caller(role),
                StoreCredentialsRequest {
                    idempotency_key: "store".into(),
                    channel_account_id: channel.clone(),
                    channel_code: "sim_form_md5".into(),
                    credentials_json: serde_json::to_vec(&json!({(field):secret}))?,
                    ..Default::default()
                },
            )
            .await?;
        let ctx = OperationContext {
            idempotency_key: "op".into(),
            package_sha256: pkg.package_sha256.clone(),
            channel_account_id: channel,
            verification_account_id: (role == Role::Verification).then(uid),
            control_version: 1,
            config_json: plugin_host::json::canonical(&fixtures["query_payment"]["config"]),
            credentials_ref: cred.credentials_ref,
            credentials_sha256: cred.credentials_sha256,
        };
        Ok(Self {
            g,
            pool,
            kms,
            up,
            events,
            pkg,
            publication,
            ctx,
            secret,
            fixtures,
        })
    }
    fn caller(&self) -> VerifiedCaller {
        caller(self.g.0.role)
    }
    fn ctx(&self, key: &str) -> Option<OperationContext> {
        let mut c = self.ctx.clone();
        c.idempotency_key = key.into();
        Some(c)
    }
    fn money(&self) -> Option<Money> {
        Some(Money {
            amount: "12345".into(),
            currency: "CNY".into(),
        })
    }
    fn payment(&self, op: &str) -> PaymentInput {
        PaymentInput {
            order_id: self.fixtures[op]["input"]["order_id"]
                .as_str()
                .unwrap()
                .into(),
            money: self.money(),
            ..Default::default()
        }
    }
    fn refund(&self, op: &str) -> RefundInput {
        let v = &self.fixtures[op]["input"];
        RefundInput {
            order_id: v["order_id"].as_str().unwrap().into(),
            refund_id: v["refund_id"].as_str().unwrap().into(),
            money: self.money(),
            ..Default::default()
        }
    }
    fn create(&self, key: &str) -> CreatePaymentRequest {
        let v = &self.fixtures["create_payment"]["input"];
        CreatePaymentRequest {
            context: self.ctx(key),
            input: Some(CreatePaymentInput {
                order_id: v["order_id"].as_str().unwrap().into(),
                money: self.money(),
                method: "alipay".into(),
                callback_url: v["callback_url"].as_str().unwrap().into(),
                bank_mode: None,
                instruction: Some("url".into()),
                client_ip: v["client_ip"].as_str().map(str::to_owned),
                device: v["device"].as_str().map(str::to_owned),
                ..Default::default()
            }),
        }
    }
    fn query(&self, key: &str) -> QueryPaymentRequest {
        QueryPaymentRequest {
            context: self.ctx(key),
            input: Some(self.payment("query_payment")),
        }
    }
    fn raw(&self) -> CallbackPayload {
        let v = &self.fixtures["verify_callback"]["input"];
        let body = BASE64_STANDARD.decode(v["body"].as_str().unwrap()).unwrap();
        let mut fields = form::parse(&body).unwrap();
        let sig = md5::Md5::new()
            .chain_update(form::canonical_bytes(&fields).unwrap())
            .chain_update(b"&key=")
            .chain_update(&self.secret)
            .finalize();
        form::set(&mut fields, "sign", &hex(&sig));
        CallbackPayload {
            method: "POST".into(),
            headers: vec![HttpHeader {
                name: "Content-Type".into(),
                values: vec!["application/x-www-form-urlencoded".into()],
            }],
            body: form::encode_bytes(&fields),
            ..Default::default()
        }
    }
    async fn restart(&self) -> Result<Gateway> {
        Ok(self.start_with(Default::default()).await?)
    }
    async fn start_with(&self, timing: config::Timing) -> Result<Gateway, tonic::Status> {
        self.start_with_settings(config::RuntimeSettings {
            timing,
            ..Default::default()
        })
        .await
    }
    async fn start_with_caps(&self, caps: &[&str]) -> Result<Gateway, tonic::Status> {
        let enabled = plugin_package::Enabled::explicit(
            plugin_package::Registry::host(),
            &caps.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            self.g.0.mode.into(),
        )
        .unwrap();
        self.start_with_settings(config::RuntimeSettings {
            enabled,
            ..Default::default()
        })
        .await
    }
    async fn start_with_settings(
        &self,
        settings: config::RuntimeSettings,
    ) -> Result<Gateway, tonic::Status> {
        Gateway::initialize(
            self.pool.clone(),
            self.g.0.role,
            self.g.0.mode,
            self.kms.clone(),
            self.up.clone(),
            self.events.clone(),
            settings,
        )
        .await
    }
    async fn checked_start(
        &self,
        table: &str,
        ready: &[(&[u8], bool)],
        timing: config::Timing,
    ) -> Result<Result<Gateway, tonic::Status>> {
        let snapshot = || package_snapshot(&self.pool, table, ready);
        let before = snapshot().await?;
        let result = self.start_with(timing).await;
        assert_eq!(snapshot().await?, before);
        Ok(result)
    }
    async fn revoke(&self) -> Result<()> {
        self.g
            .revoke_package(
                self.caller(),
                RevokePackageRequest {
                    idempotency_key: "stop".into(),
                    package_sha256: self.pkg.package_sha256.clone(),
                    owner_action_id: uid(),
                },
            )
            .await?;
        Ok(())
    }
    async fn evidence(&self, x: &ExecutionResult) -> Result<Vec<u8>> {
        let r = self
            .g
            .get_exchange(
                self.caller(),
                GetExchangeRequest {
                    exchange_id: x.exchange_id.clone(),
                },
            )
            .await?;
        ensure!(
            hash(&r.canonical_record) == x.evidence_sha256
                && r.evidence_sha256 == x.evidence_sha256
        );
        Ok(r.canonical_record)
    }
    fn count(&self) -> usize {
        self.up.calls.load(Ordering::SeqCst)
    }
    async fn lease(&self, key: &str) -> Result<(Lease, Material)> {
        let r = self.create(key);
        let m =
            Input::Create(r.input.unwrap()).material(Role::Trade, "payment", r.context.unwrap())?;
        match self.g.claim("payment", &m).await? {
            Claim::Run(l) => Ok((l, m)),
            _ => anyhow::bail!("expected new lease"),
        }
    }
    async fn scan(&self) -> Result<()> {
        let secret = self.secret.as_bytes();
        let mut patterns = vec![
            secret.to_vec(),
            hex(secret).into_bytes(),
            hex(secret).to_uppercase().into_bytes(),
        ];
        for enc in [
            &BASE64_STANDARD,
            &BASE64_STANDARD_NO_PAD,
            &BASE64_URL_SAFE,
            &BASE64_URL_SAFE_NO_PAD,
        ] {
            patterns.push(enc.encode(secret).into_bytes())
        }
        // row_to_json renders bytea as hex. Search both literal text and the database's byte representation.
        let more = patterns
            .iter()
            .map(|v| hex(v).into_bytes())
            .collect::<Vec<_>>();
        patterns.extend(more);
        let c = self.pool.get().await?;
        for row in c
            .query(
                "SELECT quote_ident(tablename) FROM pg_tables WHERE schemaname=current_schema()",
                &[],
            )
            .await?
        {
            let name: String = row.get(0);
            for row in c
                .query(&format!("SELECT row_to_json(t)::text FROM {name} t"), &[])
                .await?
            {
                let b = row.get::<_, &str>(0).as_bytes();
                ensure!(
                    !patterns.iter().any(|p| b.windows(p.len()).any(|w| w == p)),
                    "unexpected credential representation in {name}"
                );
            }
        }
        for line in self
            .events
            .logs
            .lock()
            .unwrap()
            .iter()
            .chain(self.events.alerts.lock().unwrap().iter())
        {
            ensure!(
                !patterns
                    .iter()
                    .any(|p| line.as_bytes().windows(p.len()).any(|w| w == p))
            );
        }
        Ok(())
    }
}
fn success(x: Option<ExecutionResult>) -> Result<ExecutionResult> {
    let x = x.unwrap();
    ensure!(
        x.category == 1,
        "unexpected classification {:?} {}",
        x.category,
        x.error_code
    );
    Ok(x)
}
fn template() -> HttpRequest {
    HttpRequest {
        method: "POST".into(),
        url: "https://upstream.test/pay".into(),
        headers: vec![],
        body: vec![],
    }
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn create_and_query_seal_open_failure_without_an_attempt() -> Result<()> {
    for role in [Role::Trade, Role::Verification] {
        schema(role, move |s| async move {
            let call = async |key: &str| -> Result<(Vec<u8>, ExecutionResult)> {
                match role {
                    Role::Trade => {
                        let r = s.g.create_payment(s.caller(), s.create(key)).await?;
                        Ok((r.encode_to_vec(), r.execution.unwrap()))
                    }
                    Role::Verification => {
                        let r = s.g.query_payment(s.caller(), s.query(key)).await?;
                        Ok((r.encode_to_vec(), r.execution.unwrap()))
                    }
                }
            };
            s.up.fail_open.store(true, Ordering::SeqCst);
            let (original, x) = call("offline").await?;
            ensure!(
                x.category == ExecutionCategory::NotSent as i32
                    && x.error_code == "transport_connect"
                    && x.requests == 0
                    && x.responses == 0
                    && !x.package_sha256.is_empty()
                    && x.package_sha256 == s.ctx.package_sha256
            );
            s.evidence(&x).await?;
            let count: i64 = s
                .pool
                .get()
                .await?
                .query_one(
                    "SELECT count(*) FROM attempts WHERE exchange=$1",
                    &[&x.exchange_id],
                )
                .await?
                .get(0);
            ensure!(count == 0 && s.up.opens.load(Ordering::SeqCst) == 1 && s.count() == 0);
            s.up.fail_open.store(false, Ordering::SeqCst);
            ensure!(call("offline").await?.0 == original);
            ensure!(s.up.opens.load(Ordering::SeqCst) == 1 && s.count() == 0);
            let (_, next) = call("recovered").await?;
            ensure!(
                next.category == ExecutionCategory::Succeeded as i32
                    && next.requests == 1
                    && next.responses == 1
                    && next.exchange_id != x.exchange_id
            );
            ensure!(s.up.opens.load(Ordering::SeqCst) == 2 && s.count() == 1);
            Ok(())
        })
        .await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn idempotency_evidence_and_revoked_trade_paths() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let r = s.create("original");
        let first = s.g.create_payment(s.caller(), r.clone()).await?;
        let x = success(first.execution.clone())?;
        ensure!(s.evidence(&x).await?.len() > 100);
        ensure!(
            s.g.create_payment(s.caller(), r.clone())
                .await?
                .encode_to_vec()
                == first.encode_to_vec()
        );
        let mut different = r.clone();
        different.input.as_mut().unwrap().order_id = "different".into();
        ensure!(
            s.g.create_payment(s.caller(), different)
                .await
                .unwrap_err()
                .code()
                == Code::AlreadyExists
        );
        ensure!(
            s.g.query_payment(s.caller(), s.query("original"))
                .await
                .unwrap_err()
                .code()
                == Code::AlreadyExists
        );
        success(
            s.g.refund(
                s.caller(),
                RefundRequest {
                    context: s.ctx("refund"),
                    input: Some(s.refund("refund")),
                },
            )
            .await?
            .execution,
        )?;
        s.revoke().await?;
        let count = s.count();
        ensure!(s.g.create_payment(s.caller(), r).await?.encode_to_vec() == first.encode_to_vec());
        let x =
            s.g.create_payment(s.caller(), s.create("stopped"))
                .await?
                .execution
                .unwrap();
        ensure!(
            x.category == 4 && x.error_code == "package_revoked" && x.package_sha256.is_empty()
        );
        ensure!(s.count() == count);
        success(
            s.g.query_payment(s.caller(), s.query("query"))
                .await?
                .execution,
        )?;
        success(
            s.g.close_payment(
                s.caller(),
                ClosePaymentRequest {
                    context: s.ctx("close"),
                    input: Some(s.payment("close_payment")),
                },
            )
            .await?
            .execution,
        )?;
        success(
            s.g.query_refund(
                s.caller(),
                QueryRefundRequest {
                    context: s.ctx("query-refund"),
                    input: Some(s.refund("query_refund")),
                },
            )
            .await?
            .execution,
        )?;
        let before = s.kms.credential_reads.load(Ordering::SeqCst);
        let raw = s.raw();
        success(
            s.g.route_callback(
                s.caller(),
                RouteCallbackRequest {
                    context: s.ctx("route"),
                    input: Some(raw.clone()),
                },
            )
            .await?
            .execution,
        )?;
        ensure!(before == s.kms.credential_reads.load(Ordering::SeqCst));
        let c = s.payment("verify_callback");
        success(
            s.g.verify_callback(
                s.caller(),
                VerifyCallbackRequest {
                    context: s.ctx("verify"),
                    input: Some(VerifyCallbackInput {
                        order_id: c.order_id,
                        money: c.money,
                        raw: Some(raw),
                        ..Default::default()
                    }),
                },
            )
            .await?
            .execution,
        )?;
        let g = s.restart().await?;
        success(
            g.query_payment(s.caller(), s.query("restart-query"))
                .await?
                .execution,
        )?;
        ensure!(
            g.create_payment(s.caller(), s.create("restart-create"))
                .await?
                .execution
                .unwrap()
                .error_code
                == "package_revoked"
        );
        let mut p = s.publication.clone();
        p.idempotency_key = "late".into();
        ensure!(
            g.register_package(s.caller(), p).await.unwrap_err().code() == Code::FailedPrecondition
        );
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn write_only_credentials_and_admission() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let mut r = StoreCredentialsRequest {
            idempotency_key: "store".into(),
            channel_account_id: s.ctx.channel_account_id.clone(),
            channel_code: "sim_form_md5".into(),
            credentials_json: serde_json::to_vec(&json!({"shared":s.secret}))?,
            ..Default::default()
        };
        let c = s.g.store_credentials(s.caller(), r.clone()).await?;
        ensure!(
            c.credentials_ref == s.ctx.credentials_ref
                && c.credentials_sha256
                    == hash(&plugin_host::json::canonical(&json!({"shared":s.secret})))
        );
        r.credentials_json = serde_json::to_vec(&json!({"shared":uid()}))?;
        ensure!(
            s.g.store_credentials(s.caller(), r)
                .await
                .unwrap_err()
                .code()
                == Code::AlreadyExists
        );
        for i in 0..3 {
            let mut r = s.query(&format!("bad-{i}"));
            let c = r.context.as_mut().unwrap();
            match i {
                0 => c.channel_account_id = uid(),
                1 => c.credentials_sha256[0] ^= 1,
                _ => c.credentials_ref = uid(),
            }
            let x = s.g.query_payment(s.caller(), r).await?.execution.unwrap();
            ensure!(
                x.category == 4
                    && x.error_code == "credential_unavailable"
                    && x.package_sha256 == s.pkg.package_sha256
            );
        }
        let mut r = s.query("schema");
        r.context.as_mut().unwrap().config_json = b"{}".to_vec();
        ensure!(
            s.g.query_payment(s.caller(), r)
                .await?
                .execution
                .unwrap()
                .error_code
                == "config_unavailable"
        );
        let mut r = s.query("bad-before-log");
        r.context.as_mut().unwrap().control_version = 0;
        ensure!(
            s.g.query_payment(s.caller(), r).await.unwrap_err().code() == Code::InvalidArgument
        );
        let c = s.pool.get().await?;
        ensure!(
            c.query_opt("SELECT 1 FROM operations WHERE key='bad-before-log'", &[])
                .await?
                .is_none()
        );
        ensure!(s.count() == 0);
        s.scan().await
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn sealed_evidence_ownership_integrity_and_echo_quarantine() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let x = success(
            s.g.query_payment(s.caller(), s.query("query"))
                .await?
                .execution,
        )?;
        s.evidence(&x).await?;
        let req = GetExchangeRequest {
            exchange_id: x.exchange_id.clone(),
        };
        ensure!(
            s.g.get_exchange(caller(Role::Verification), req.clone())
                .await
                .unwrap_err()
                .code()
                == Code::NotFound
        );
        let mut c = s.pool.get().await?;
        let tx = c.transaction().await?;
        tx.batch_execute("ALTER TABLE operations DISABLE TRIGGER immutable_terminal")
            .await?;
        tx.execute(
            "UPDATE operations SET evidence=set_byte(evidence, octet_length(evidence)-1,
     get_byte(evidence, octet_length(evidence)-1)#1) WHERE exchange=$1",
            &[&x.exchange_id],
        )
        .await?;
        tx.batch_execute("ALTER TABLE operations ENABLE TRIGGER immutable_terminal")
            .await?;
        tx.commit().await?;
        ensure!(s.g.get_exchange(s.caller(), req).await.unwrap_err().code() == Code::DataLoss);
        for (n, header) in [true, false].into_iter().enumerate() {
            let reflected = if header {
                s.secret.as_bytes().to_vec()
            } else {
                BASE64_URL_SAFE.encode(&s.secret).into_bytes()
            };
            *s.up.echo.lock().unwrap() = Some((header, reflected.clone()));
            let before = s.events.logs.lock().unwrap().len();
            let x =
                s.g.query_payment(s.caller(), s.query(&format!("echo-{n}")))
                    .await?
                    .execution
                    .unwrap();
            ensure!(
                x.category == 3
                    && x.error_code == "secret_leak"
                    && x.requests == 1
                    && x.responses == 0
            );
            ensure!(
                s.events.alerts.lock().unwrap().len() == n + 1
                    && s.events.logs.lock().unwrap().len() == before
            );
            ensure!(
                s.g.get_exchange(
                    s.caller(),
                    GetExchangeRequest {
                        exchange_id: x.exchange_id.clone()
                    }
                )
                .await
                .unwrap_err()
                .code()
                    == Code::FailedPrecondition
            );
            let row = c
                .query_one(
                    "SELECT evidence FROM operations WHERE exchange=$1",
                    &[&x.exchange_id],
                )
                .await?;
            let record = s.g.0.vault.open(
                row.get(0),
                &s.g.evidence_aad("payment", &x.exchange_id, "quarantine"),
            )?;
            ensure!(
                record.windows(reflected.len()).any(|w| w == reflected)
                    && hash(&record) == x.evidence_sha256
            );
        }
        s.scan().await
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn executor_fence_before_dispatch() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let (lease, _) = s.lease("orphan").await?;
        let next = s.restart().await?;
        let mut c = s.pool.get().await?;
        let tx = c.transaction().await?;
        tx.execute(
            "UPDATE executors SET heartbeat=clock_timestamp()-interval '1 hour' WHERE id=$1",
            &[&s.g.0.executor],
        )
        .await?;
        tx.commit().await?;
        next.maintain().await?;
        ensure!(lease.authorize(&s.g, 1, &template()).await.is_err());
        let x = success(
            next.create_payment(s.caller(), s.create("orphan"))
                .await?
                .execution,
        )?;
        ensure!(x.exchange_id == lease.exchange && s.count() == 1);
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn interrupted_dispatch_and_unconfirmed_commit() -> Result<()> {
    schema(Role::Trade, |s| async move {
        s.g.0.unconfirm.store(true, Ordering::SeqCst);
        let x =
            s.g.create_payment(s.caller(), s.create("unconfirmed"))
                .await?
                .execution
                .unwrap();
        ensure!(
            x.category == 3
                && x.error_code == "dispatch_unconfirmed"
                && x.requests == 1
                && s.count() == 0
        );
        let no_response:bool=s.pool.get().await?.query_one(
            "SELECT dispatched_at IS NOT NULL AND received_at IS NULL FROM attempts WHERE exchange=$1",
            &[&x.exchange_id],
        ).await?.get(0);
        ensure!(no_response);
        s.evidence(&x).await?;
        let (l, _) = s.lease("lost").await?;
        let r = template();
        ensure!(
            l.select(&s.g, &s.ctx.package_sha256).await?.is_none()
                && matches!(l.authorize(&s.g, 1, &r).await?, Dispatch::Granted)
        );
        let (received, _) = s.lease("received").await?;
        received.select(&s.g, &s.ctx.package_sha256).await?;
        ensure!(matches!(
            received.authorize(&s.g, 1, &r).await?,
            Dispatch::Granted
        ));
        let resp = CapturedResponse {
            status: 200,
            headers: vec![],
            body: b"saved response".to_vec(),
            complete: true,
        };
        received
            .record(&s.g, &received.receipt(&s.g, 1, &r, Some(&resp), "")?)
            .await?;
        s.g.retire().await?;
        let next = s.restart().await?;
        for key in ["lost", "received"] {
            let first = next.create_payment(s.caller(), s.create(key)).await?;
            let x = first.execution.as_ref().unwrap();
            ensure!(
                x.category == 3
                    && x.error_code == "dispatch_interrupted"
                    && x.requests == 1
                    && x.responses == u32::from(key == "received")
            );
            let bytes = s.evidence(x).await?;
            ensure!(bytes.windows(14).any(|w| w == b"saved response") == (key == "received"));
            ensure!(
                next.create_payment(s.caller(), s.create(key))
                    .await?
                    .encode_to_vec()
                    == first.encode_to_vec()
            );
        }
        ensure!(s.count() == 0);
        Ok(())
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires PostgreSQL and packaged components"]
async fn revocation_wins_before_first_permission() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let (resume, rx) = std::sync::mpsc::channel();
        *s.kms.before_open.lock().unwrap() = Some(rx);
        let g = s.g.clone();
        let req = s.create("admitted");
        let retry = req.clone();
        let job = tokio::spawn(async move { g.create_payment(caller(Role::Trade), req).await });
        tokio::time::timeout(Duration::from_secs(5), async {
            while s.kms.credential_reads.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await
            }
        })
        .await?;
        s.revoke().await?;
        resume.send(())?;
        let x = job.await??.execution.unwrap();
        ensure!(
            x.category == 4
                && x.error_code == "package_revoked"
                && x.package_sha256 == s.ctx.package_sha256
                && x.requests == 0
                && s.count() == 0
        );
        ensure!(s.g.create_payment(s.caller(), retry).await?.execution == Some(x));
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn first_permission_wins_concurrent_revocation_and_duplicate() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let (resume, rx) = std::sync::mpsc::channel();
        *s.up.pause.lock().unwrap() = Some(rx);
        let r = s.create("in-flight");
        let g = s.g.clone();
        let copy = r.clone();
        let call = tokio::spawn(async move { g.create_payment(caller(Role::Trade), copy).await });
        tokio::time::timeout(Duration::from_secs(5), async {
            while s.count() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await
            }
        })
        .await?;
        let short = VerifiedCaller::for_test("payment", Instant::now() + Duration::from_millis(60));
        ensure!(
            s.g.create_payment(short, r.clone())
                .await
                .unwrap_err()
                .code()
                == Code::Unavailable
        );
        s.revoke().await?;
        resume.send(())?;
        let x = success(call.await??.execution)?;
        s.evidence(&x).await?;
        ensure!(x == s.g.create_payment(s.caller(), r).await?.execution.unwrap() && s.count() == 1);
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn verification_role_and_permanent_tombstones() -> Result<()> {
    schema(Role::Verification, |s| async move {
        ensure!(
            s.g.create_payment(s.caller(), Default::default())
                .await
                .unwrap_err()
                .code()
                == Code::PermissionDenied
        );
        ensure!(
            s.g.query_payment(caller(Role::Trade), s.query("peer"))
                .await
                .unwrap_err()
                .code()
                == Code::PermissionDenied
        );
        success(
            s.g.query_payment(s.caller(), s.query("ok"))
                .await?
                .execution,
        )?;
        s.revoke().await?;
        let next = s.restart().await?;
        ensure!(
            next.query_payment(s.caller(), s.query("blocked"))
                .await?
                .execution
                .unwrap()
                .error_code
                == "package_revoked"
        );
        ensure!(
            next.query_refund(
                s.caller(),
                QueryRefundRequest {
                    context: s.ctx("stopped"),
                    input: Some(s.refund("query_refund"))
                }
            )
            .await?
            .execution
            .unwrap()
            .error_code
                == "package_revoked"
        );
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn fence_while_transport_is_in_flight() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let (resume, rx) = std::sync::mpsc::channel();
        *s.up.pause.lock().unwrap() = Some(rx);
        let g = s.g.clone();
        let request = s.create("crash");
        let copy = request.clone();
        let old = tokio::spawn(async move { g.create_payment(caller(Role::Trade), copy).await });
        tokio::time::timeout(Duration::from_secs(5), async {
            while s.count() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await
            }
        })
        .await?;
        s.g.retire().await?;
        let next = s.restart().await?;
        let result = next.create_payment(s.caller(), request.clone()).await?;
        let x = result.execution.as_ref().unwrap();
        ensure!(
            x.category == 3
                && x.error_code == "dispatch_interrupted"
                && x.requests == 1
                && x.responses == 0
        );
        resume.send(())?;
        ensure!(old.await?.is_err());
        ensure!(
            next.create_payment(s.caller(), request)
                .await?
                .encode_to_vec()
                == result.encode_to_vec()
                && s.count() == 1
        );
        s.evidence(x).await?;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn cancelled_caller_still_seals_terminal() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let (resume, rx) = std::sync::mpsc::channel();
        *s.up.pause.lock().unwrap() = Some(rx);
        let g = s.g.clone();
        let req = s.create("disconnect");
        let copy = req.clone();
        let old = tokio::spawn(async move { g.create_payment(caller(Role::Trade), copy).await });
        tokio::time::timeout(Duration::from_secs(5), async {
            while s.count() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await
            }
        })
        .await?;
        old.abort();
        let _ = old.await;
        resume.send(())?;
        let x =
            s.g.create_payment(s.caller(), req)
                .await?
                .execution
                .unwrap();
        ensure!(
            x.category == 3 && x.error_code == "cancelled" && x.requests == 1 && s.count() == 1
        );
        s.evidence(&x).await?;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn revoke_unknown_digest_before_publication() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let mut p = s.pkg.clone();
        let mut m: Value = serde_json::from_slice(&p.manifest_json)?;
        m["version"] = json!("0.3.1");
        p.manifest_json = plugin_host::json::canonical(&m);
        p.package_sha256 = sha2::Sha256::new()
            .chain_update(&p.manifest_json)
            .chain_update(&p.plugin_wasm)
            .finalize()
            .to_vec();
        let mut reg = s.publication.clone();
        reg.idempotency_key = "future".into();
        reg.package = Some(p.clone());
        reg.approved_digests =
            s.g.replay_package(
                s.caller(),
                ReplayPackageRequest {
                    package: Some(p.clone()),
                },
            )
            .await?
            .digests;
        let revoke = RevokePackageRequest {
            idempotency_key: "stop-early".into(),
            package_sha256: p.package_sha256.clone(),
            owner_action_id: uid(),
        };
        let first = s.g.revoke_package(s.caller(), revoke.clone()).await?;
        let next = s.restart().await?;
        ensure!(first == next.revoke_package(s.caller(), revoke).await?);
        ensure!(
            next.register_package(s.caller(), reg)
                .await
                .unwrap_err()
                .code()
                == Code::FailedPrecondition
        );
        let mut req = s.create("late-create");
        req.context.as_mut().unwrap().package_sha256 = p.package_sha256;
        ensure!(
            next.create_payment(s.caller(), req)
                .await?
                .execution
                .unwrap()
                .error_code
                == "package_revoked"
                && s.count() == 0
        );
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn v3_route_refuses_encoded_credential_echoes() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let screens = s.g.0.fingerprints.screen_calls.load(Ordering::Relaxed);
        // Percent-encoded query, numeric character references and UTF-16LE: each spelling of a
        // stored credential is refused by the gateway screen before the v3 route step runs.
        let percent: String = s.secret.bytes().map(|b| format!("%{b:02X}")).collect();
        let markup: String = s.secret.bytes().map(|b| format!("&#x{b:02X};")).collect();
        let utf16: Vec<u8> = s.secret.bytes().flat_map(|b| [b, 0]).collect();
        for (key, query, body) in [
            (
                "percent-echo",
                format!("param={percent}").into_bytes(),
                None,
            ),
            (
                "markup-echo",
                Vec::new(),
                Some(format!("param={markup}").into_bytes()),
            ),
            ("utf16-echo", Vec::new(), Some(utf16)),
        ] {
            let mut raw = s.raw();
            raw.raw_query = query;
            if let Some(body) = body {
                raw.body = body;
            }
            let reply =
                s.g.route_callback(
                    s.caller(),
                    RouteCallbackRequest {
                        context: s.ctx(key),
                        input: Some(raw),
                    },
                )
                .await?;
            let x = reply.execution.unwrap();
            assert_eq!(x.error_code, "secret_leak", "{key}");
            assert_eq!(x.category(), ExecutionCategory::NotSent, "{key}");
        }
        assert_eq!(
            s.g.0.fingerprints.screen_calls.load(Ordering::Relaxed),
            screens + 3
        );
        assert_eq!(s.kms.credential_reads.load(Ordering::SeqCst), 0);
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn callback_secret_quarantined_without_opening_credentials() -> Result<()> {
    schema(Role::Trade, |s| async move {
        for op in ["route", "verify"] {
            let mut raw = s.raw();
            if op == "route" {
                let escaped = s
                    .secret
                    .bytes()
                    .map(|b| format!("\\u{b:04x}"))
                    .collect::<String>();
                raw.body = format!(r#"{{"value":"{escaped}","value":"other"}}"#).into_bytes();
            } else {
                raw.body.extend(s.secret.as_bytes());
            }
            let x = if op == "route" {
                s.g.route_callback(
                    s.caller(),
                    RouteCallbackRequest {
                        context: s.ctx(op),
                        input: Some(raw),
                    },
                )
                .await?
                .execution
            } else {
                let p = s.payment("verify_callback");
                s.g.verify_callback(
                    s.caller(),
                    VerifyCallbackRequest {
                        context: s.ctx(op),
                        input: Some(VerifyCallbackInput {
                            order_id: p.order_id,
                            money: p.money,
                            raw: Some(raw),
                            ..Default::default()
                        }),
                    },
                )
                .await?
                .execution
            }
            .unwrap();
            ensure!(x.category == 4 && x.error_code == "secret_leak" && x.requests == 0);
            ensure!(
                s.g.get_exchange(
                    s.caller(),
                    GetExchangeRequest {
                        exchange_id: x.exchange_id
                    }
                )
                .await
                .unwrap_err()
                .code()
                    == Code::FailedPrecondition
            );
        }
        ensure!(
            s.kms.credential_reads.load(Ordering::SeqCst) == 0
                && s.events.alerts.lock().unwrap().len() == 2
        );
        s.scan().await
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn independent_package_replay_and_immutable_publication() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let mut same = s.publication.clone();
        same.package.as_mut().unwrap().fixtures.reverse();
        ensure!(
            s.g.register_package(s.caller(), same).await?.digests == s.publication.approved_digests
        );
        let mut altered = s.publication.clone();
        altered.publication.as_mut().unwrap().approval_request_id = uid();
        ensure!(
            s.g.register_package(s.caller(), altered.clone())
                .await
                .unwrap_err()
                .code()
                == Code::AlreadyExists
        );
        altered.idempotency_key = "different-approval".into();
        ensure!(
            s.g.register_package(s.caller(), altered)
                .await
                .unwrap_err()
                .code()
                == Code::FailedPrecondition
        );
        let mut fixture = s.pkg.clone();
        fixture.fixtures[0].path = "../bad.json".into();
        ensure!(
            s.g.replay_package(
                s.caller(),
                ReplayPackageRequest {
                    package: Some(fixture)
                }
            )
            .await
            .unwrap_err()
            .code()
                == Code::FailedPrecondition
        );
        let mut failed = s.pkg.clone();
        let case = failed
            .fixtures
            .iter_mut()
            .find(|f| f.path.ends_with("create_payment_success.json"))
            .unwrap();
        let mut value: Value = serde_json::from_slice(&case.content)?;
        value["expected"]["steps"] = json!(4);
        case.content = serde_json::to_vec(&value)?;
        ensure!(
            s.g.replay_package(
                s.caller(),
                ReplayPackageRequest {
                    package: Some(failed)
                }
            )
            .await
            .unwrap_err()
            .code()
                == Code::FailedPrecondition
        );
        let mut p = s.pkg.clone();
        let mut manifest: Value = serde_json::from_slice(&p.manifest_json)?;
        manifest["build"]["source_tree_sha256"] = json!("1".repeat(64));
        p.manifest_json = plugin_host::json::canonical(&manifest);
        p.package_sha256 = sha2::Sha256::new()
            .chain_update(&p.manifest_json)
            .chain_update(&p.plugin_wasm)
            .finalize()
            .to_vec();
        let replay =
            s.g.replay_package(
                s.caller(),
                ReplayPackageRequest {
                    package: Some(p.clone()),
                },
            )
            .await?;
        let mut req = s.query("unregistered");
        req.context.as_mut().unwrap().package_sha256 = p.package_sha256.clone();
        let x = s.g.query_payment(s.caller(), req).await?.execution.unwrap();
        ensure!(x.error_code == "package_unavailable" && x.package_sha256.is_empty());
        let mut reg = s.publication.clone();
        reg.package = Some(p);
        reg.approved_digests = replay.digests;
        reg.idempotency_key = "version-collision".into();
        ensure!(
            s.g.register_package(s.caller(), reg)
                .await
                .unwrap_err()
                .code()
                == Code::FailedPrecondition
        );
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn transient_terminal_write_preserves_executor() -> Result<()> {
    schema(Role::Trade, |s| async move {
        // Sequence increments survive rollback. Exactly the first terminal write fails.
        let c = s.pool.get().await?;
        c.batch_execute("CREATE SEQUENCE terminal_attempts; CREATE SEQUENCE receipt_attempts;
            CREATE FUNCTION transient_failure() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN IF nextval(TG_ARGV[0]::regclass) = 1 THEN
            RAISE EXCEPTION 'temporary failure' USING ERRCODE='40001';
            END IF; RETURN NEW; END $$;
            CREATE TRIGGER fail_once BEFORE UPDATE OF terminal ON operations
            FOR EACH ROW EXECUTE FUNCTION transient_failure('terminal_attempts');
            CREATE TRIGGER fail_receipt_once BEFORE UPDATE OF reception ON attempts
            FOR EACH ROW EXECUTE FUNCTION transient_failure('receipt_attempts')").await?;
        let x = success(s.g.create_payment(s.caller(), s.create("retry-finish")).await?.execution)?;
        ensure!(s.count() == 1 && !s.g.needs_restart());
        ensure!(c.query_one("SELECT least(t.last_value,r.last_value) FROM terminal_attempts t, receipt_attempts r",&[]).await?.get::<_,i64>(0)==2);
        ensure!(c.query_one("SELECT created_at <= dispatched_at AND dispatched_at <= received_at AND received_at <= completed_at FROM operations JOIN attempts USING(exchange) WHERE exchange=$1",&[&x.exchange_id]).await?.get::<_,bool>(0));
        Ok(())
    }).await
}

async fn replace_material(
    s: &Suite,
    old_digest: &[u8],
    digest: &[u8],
    material: &[u8],
) -> Result<()> {
    let mut c = s.pool.get().await?;
    let tx = c.transaction().await?;
    tx.batch_execute("ALTER TABLE packages DISABLE TRIGGER immutable_package")
        .await?;
    assert_eq!(
        tx.execute(
            "UPDATE packages SET digest=$2, material=$3 WHERE digest=$1",
            &[&old_digest, &digest, &material]
        )
        .await?,
        1
    );
    tx.batch_execute("ALTER TABLE packages ENABLE TRIGGER immutable_package")
        .await?;
    tx.commit().await?;
    Ok(())
}

fn not_sent(x: Option<ExecutionResult>, code: &str) {
    let x = x.unwrap();
    assert_eq!(x.category, ExecutionCategory::NotSent as i32);
    assert_eq!(x.error_code, code);
    assert_eq!((x.requests, x.responses), (0, 0));
    assert!(x.package_sha256.is_empty());
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn startup_establishes_identity_before_reading_packages() -> Result<()> {
    with_schema(|p| async move {
        crate::schema::apply(&p, None).await?;
        let c = p.get().await?;
        c.batch_execute("ALTER TABLE packages RENAME TO stored_packages")
            .await?;
        let kms = Arc::new(LocalKms::ephemeral());
        let events = Arc::new(Observer::default());
        for (role, code, message) in [
            (
                Role::Trade,
                Code::Unavailable,
                "gateway storage unavailable",
            ),
            (
                Role::Verification,
                Code::FailedPrecondition,
                "database role mismatch",
            ),
        ] {
            let before = package_snapshot(&p, "stored_packages", &[]).await?;
            let error = Gateway::start(
                p.clone(),
                role,
                Mode::Development {
                    allow_loopback_http: false,
                    allow_private_http: false,
                    allow_uncommitted: false,
                },
                kms.clone(),
                None,
                egress::Egress::public_roots(),
                events.clone(),
            )
            .await
            .err()
            .unwrap();
            assert_eq!((error.code(), error.message()), (code, message));
            assert_eq!(package_snapshot(&p, "stored_packages", &[]).await?, before);
            assert_eq!(
                c.query_one("SELECT role FROM gateway_identity", &[])
                    .await?
                    .get::<_, &str>(0),
                "trade"
            );
            assert_eq!(
                c.query_one("SELECT count(*) FROM executors", &[])
                    .await?
                    .get::<_, i64>(0),
                0
            );
        }
        assert!(events.alerts.lock().unwrap().is_empty());
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn startup_propagates_storage_errors_without_changing_registration() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let c = s.pool.get().await?;
        let ready = [(s.pkg.package_sha256.as_slice(), true)];
        c.batch_execute(
            "ALTER TABLE packages RENAME TO stored_packages;
            CREATE FUNCTION fail_read(bytea) RETURNS bytea LANGUAGE plpgsql STABLE AS $$
            BEGIN RAISE EXCEPTION 'temporary read failure' USING ERRCODE='40001'; END $$",
        )
        .await?;
        for (digest, material) in [
            ("digest", "fail_read(material)"),
            ("fail_read(digest)", "material"),
        ] {
            c.batch_execute(&format!(
                "CREATE VIEW packages AS SELECT {digest} AS digest, ready,
                {material} AS material FROM stored_packages"
            ))
            .await?;
            let listing = c
                .query("SELECT digest FROM packages WHERE ready", &[])
                .await;
            if digest == "digest" {
                assert_eq!(listing?[0].get::<_, &[u8]>(0), s.pkg.package_sha256);
            } else {
                assert_eq!(
                    listing.unwrap_err().code(),
                    Some(&tokio_postgres::error::SqlState::T_R_SERIALIZATION_FAILURE)
                );
            }
            let error = s
                .checked_start("stored_packages", &ready, Default::default())
                .await?
                .err()
                .unwrap();
            assert!(db::retryable(&error));
            assert_eq!(error.code(), Code::Unavailable);
            assert_eq!(
                c.query_one("SELECT count(*) FROM executors", &[])
                    .await?
                    .get::<_, i64>(0),
                1
            );
            assert!(s.events.alerts.lock().unwrap().is_empty());
            c.batch_execute("DROP VIEW packages").await?;
        }
        c.batch_execute("ALTER TABLE stored_packages RENAME TO packages")
            .await?;
        let g = s
            .checked_start("packages", &ready, Default::default())
            .await??;
        success(
            g.query_payment(s.caller(), s.query("after-fault"))
                .await?
                .execution,
        )?;
        Ok(())
    })
    .await
}

async fn register_rsa_route(s: &Suite) -> Result<RouteCallbackRequest> {
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
    let pkg = read_plugin("sim_json_rsa")?;
    publish(&s.g, &pkg, "publish-rsa").await?;
    let key = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048)?;
    let channel = uid();
    let credentials =
        s.g.store_credentials(
            s.caller(),
            StoreCredentialsRequest {
                idempotency_key: uid(),
                channel_account_id: channel.clone(),
                channel_code: "sim_json_rsa".into(),
                credentials_json: serde_json::to_vec(&json!({
                    "platform_private": key.to_pkcs8_pem(LineEnding::LF)?.as_str(),
                    "upstream_public": key.to_public_key().to_public_key_pem(LineEnding::LF)?,
                }))?,
                ..Default::default()
            },
        )
        .await?;
    let fixture = pkg
        .fixtures
        .iter()
        .find(|f| f.path.ends_with("route_callback_success.json"))
        .unwrap();
    let fixture: Value = serde_json::from_slice(&fixture.content)?;
    Ok(RouteCallbackRequest {
        context: Some(OperationContext {
            idempotency_key: uid(),
            package_sha256: pkg.package_sha256,
            channel_account_id: channel,
            credentials_ref: credentials.credentials_ref,
            credentials_sha256: credentials.credentials_sha256,
            config_json: plugin_host::json::canonical(&fixture["config"]),
            ..s.ctx.clone()
        }),
        input: Some(CallbackPayload {
            method: "POST".into(),
            headers: vec![HttpHeader {
                name: "Content-Type".into(),
                values: vec!["application/json".into()],
            }],
            body: BASE64_STANDARD.decode(fixture["input"]["body"].as_str().unwrap())?,
            ..Default::default()
        }),
    })
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn bad_stored_packages_are_isolated_and_retried() -> Result<()> {
    for truncated in [false, true] {
        schema(Role::Trade, move |s| async move {
            let route = register_rsa_route(&s).await?;
            let mut pkg = s.pkg.clone();
            let material = if truncated {
                pkg.plugin_wasm.truncate(7);
                rehash(&mut pkg);
                pkg.encode_to_vec()
            } else {
                vec![0xff]
            };
            let digest = &pkg.package_sha256;
            replace_material(&s, &s.pkg.package_sha256, digest, &material).await?;
            let ready = [
                (digest.as_slice(), true),
                (
                    route.context.as_ref().unwrap().package_sha256.as_slice(),
                    true,
                ),
            ];
            let timing = config::Timing {
                package_retry_ms: 1000,
                ..Default::default()
            };
            let g = s.checked_start("packages", &ready, timing).await??;
            let alert = format!("package_unavailable package={}", hex(digest));
            assert_eq!(
                s.events.alerts.lock().unwrap().as_slice(),
                std::slice::from_ref(&alert)
            );
            success(g.route_callback(s.caller(), route).await?.execution)?;
            let query = async || {
                let mut req = s.query(&uid());
                req.context.as_mut().unwrap().package_sha256 = digest.clone();
                g.query_payment(s.caller(), req).await
            };
            tokio::time::timeout(Duration::from_secs(30), async {
                while s.events.alerts.lock().unwrap().len() < 2 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await?;
            assert!(s.events.alerts.lock().unwrap().iter().all(|e| e == &alert));
            for _ in 0..3 {
                not_sent(query().await?.execution, "package_unavailable");
            }
            assert!(!g.needs_restart());
            if !truncated {
                replace_material(&s, digest, digest, &s.pkg.encode_to_vec()).await?;
                let recovered = format!("package_recovered package={}", hex(digest));
                tokio::time::timeout(Duration::from_secs(30), async {
                    while !s.events.alerts.lock().unwrap().contains(&recovered) {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                })
                .await?;
                success(query().await?.execution)?;
                assert_eq!(
                    s.events
                        .alerts
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|e| *e == &recovered)
                        .count(),
                    1
                );
            }
            Ok(())
        })
        .await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn on_demand_failure_stays_marked_until_registration() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let c = s.pool.get().await?;
        let digest = s.pkg.package_sha256.as_slice();
        c.execute("UPDATE packages SET ready=false WHERE digest=$1", &[&digest]).await?;
        replace_material(&s, digest, digest, &[0xff]).await?;
        let timing = config::Timing { package_retry_ms: 3_600_000, ..Default::default() };
        let g = s.checked_start("packages", &[(digest, false)], timing).await??;
        not_sent(g.query_payment(s.caller(), s.query(&uid())).await?.execution, "package_unavailable");
        assert!(s.events.alerts.lock().unwrap().is_empty());
        c.execute("UPDATE packages SET ready=true WHERE digest=$1", &[&digest]).await?;
        not_sent(g.query_payment(s.caller(), s.query(&uid())).await?.execution, "package_unavailable");
        let alert = format!("package_unavailable package={}", hex(digest));
        assert_eq!(s.events.alerts.lock().unwrap().as_slice(), std::slice::from_ref(&alert));
        // Sequence increments survive the injected error, exposing every material read.
        c.batch_execute("ALTER TABLE packages RENAME TO stored_packages;
            CREATE SEQUENCE material_reads;
            CREATE FUNCTION fail_material() RETURNS bytea LANGUAGE plpgsql STABLE AS $$
            BEGIN PERFORM nextval('material_reads'); RAISE EXCEPTION 'read fault'; END $$;
            CREATE VIEW packages AS SELECT digest, ready, fail_material() AS material FROM stored_packages").await?;
        for _ in 0..3 {
            not_sent(g.query_payment(s.caller(), s.query(&uid())).await?.execution, "package_unavailable");
        }
        assert!(!c.query_one("SELECT is_called FROM material_reads", &[]).await?.get::<_, bool>(0));
        g.retry_packages().await;
        assert!(c.query_one("SELECT is_called FROM material_reads", &[]).await?.get::<_, bool>(0));
        assert!(matches!(g.0.cache.read().unwrap().get(digest), Some(service::PackageState::Unavailable)));
        assert_eq!(*s.events.alerts.lock().unwrap(), [alert]);
        c.batch_execute("UPDATE stored_packages SET ready=false").await?;
        g.retry_packages().await;
        assert!(!g.0.cache.read().unwrap().contains_key(digest));
        c.batch_execute("DROP VIEW packages; ALTER TABLE stored_packages RENAME TO packages").await?;
        c.batch_execute("UPDATE packages SET ready=true").await?;
        not_sent(g.query_payment(s.caller(), s.query(&uid())).await?.execution, "package_unavailable");
        let mut publication = s.publication.clone();
        publication.idempotency_key = uid();
        g.register_package(s.caller(), publication).await?;
        success(g.query_payment(s.caller(), s.query(&uid())).await?.execution)?;
        assert!(!g.needs_restart());
        Ok(())
    }).await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn historical_toolchain_loads_but_cannot_be_admitted() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let mut pkg = s.pkg.clone();
        let mut manifest: Value = serde_json::from_slice(&pkg.manifest_json)?;
        manifest["version"] = json!("0.0.1");
        manifest["build"]["rust_version"] = json!("1.98.0");
        manifest["build"]["wasm_tools_version"] = json!("1.262.0");
        pkg.manifest_json = plugin_host::json::canonical(&manifest);
        rehash(&mut pkg);
        let historical = Package {
            manifest: plugin_host::package::Manifest::parse(&pkg.manifest_json)?,
            wasm: pkg.plugin_wasm.clone(),
            fixtures: pkg
                .fixtures
                .iter()
                .map(|f| (f.path.clone(), f.content.clone()))
                .collect(),
        };
        let report = plugin_host::replay::Replay::new(&historical)?.run()?;
        assert_eq!(report["passed"], true);
        let mut reg = s.publication.clone();
        reg.idempotency_key = uid();
        reg.package = Some(pkg.clone());
        let approved = reg.approved_digests.as_mut().unwrap();
        approved.package_sha256 = pkg.package_sha256.clone();
        approved.regression_report_sha256 = hash(&plugin_host::json::canonical(&report));
        let approval = reg.publication.as_ref().unwrap();
        let mut binding = encoding::Encoder::default();
        binding.package(&pkg);
        binding.digests(approved);
        binding.string(&approval.approval_request_id);
        binding.bytes(&approval.request_digest);
        let c = s.pool.get().await?;
        c.execute(
            "INSERT INTO packages(digest,code,version,material,approval,binding,ready)
            VALUES ($1,$2,$3,$4,$5,$6,true)",
            &[
                &pkg.package_sha256,
                &historical.manifest.code,
                &historical.manifest.version,
                &pkg.encode_to_vec(),
                &approval.encode_to_vec(),
                &hash(&binding.0),
            ],
        )
        .await?;
        let ready = [
            (s.pkg.package_sha256.as_slice(), true),
            (pkg.package_sha256.as_slice(), true),
        ];
        let g = s
            .checked_start("packages", &ready, Default::default())
            .await??;
        let mut req = s.query("historical-query");
        req.context.as_mut().unwrap().package_sha256 = pkg.package_sha256.clone();
        success(g.query_payment(s.caller(), req).await?.execution)?;
        assert!(s.events.alerts.lock().unwrap().is_empty());
        let replay = g
            .replay_package(s.caller(), ReplayPackageRequest { package: Some(pkg) })
            .await
            .unwrap_err();
        let register = g.register_package(s.caller(), reg).await.unwrap_err();
        for status in [replay, register] {
            assert_eq!(status.code(), Code::FailedPrecondition);
            assert_eq!(status.message(), "manifest_invalid");
        }
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn revoked_bad_package_preserves_role_precedence() -> Result<()> {
    for role in [Role::Trade, Role::Verification] {
        schema(role, move |s| async move {
            s.revoke().await?;
            let digest = s.pkg.package_sha256.as_slice();
            replace_material(&s, digest, digest, &[0xff]).await?;
            let g = s
                .checked_start("packages", &[(digest, true)], Default::default())
                .await??;
            if role == Role::Trade {
                assert_eq!(
                    *s.events.alerts.lock().unwrap(),
                    [format!("package_unavailable package={}", hex(digest))]
                );
                not_sent(
                    g.create_payment(s.caller(), s.create(&uid()))
                        .await?
                        .execution,
                    "package_revoked",
                );
                not_sent(
                    g.query_payment(s.caller(), s.query(&uid()))
                        .await?
                        .execution,
                    "package_unavailable",
                );
            } else {
                assert!(g.0.cache.read().unwrap().is_empty());
                not_sent(
                    g.query_payment(s.caller(), s.query(&uid()))
                        .await?
                        .execution,
                    "package_revoked",
                );
                assert!(s.events.alerts.lock().unwrap().is_empty());
            }
            assert!(!g.needs_restart());
            Ok(())
        })
        .await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn registration_wins_over_an_in_flight_bad_read() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let digest = s.pkg.package_sha256.as_slice();
        replace_material(&s, digest, digest, &[0xff]).await?;
        let timing = config::Timing {
            package_retry_ms: 3_600_000,
            ..Default::default()
        };
        let g = s
            .checked_start("packages", &[(digest, true)], timing)
            .await??;
        let c = s.pool.get().await?;
        let stored = c.query_one(
            "SELECT response FROM commands WHERE caller=$1 AND method='RegisterPackage' AND key=$2",
            &[&s.g.0.role.caller(), &s.publication.idempotency_key],
        ).await?;
        let replay = g
            .register_package(s.caller(), s.publication.clone())
            .await?;
        assert_eq!(
            replay,
            RegisterPackageResponse::decode(stored.get::<_, &[u8]>(0))?
        );
        assert!(matches!(
            g.0.cache.read().unwrap().get(digest),
            Some(service::PackageState::Unavailable)
        ));
        // A retry and an on-demand load both read the bad row before registration commits.
        let mut stale = Vec::new();
        for retry in [true, false] {
            let state =
                Gateway::load_package(&s.pool, &g.0.packages, g.0.events.as_ref(), digest, false)
                    .await?;
            assert!(matches!(state, Some(service::PackageState::Unavailable)));
            stale.push((retry, state));
        }
        let mut publication = s.publication.clone();
        publication.idempotency_key = uid();
        g.register_package(s.caller(), publication).await?;
        for (retry, state) in stale.into_iter().chain([(true, None)]) {
            assert!(g.cache_read(digest, state, retry).is_some());
        }
        assert_eq!(
            *s.events.alerts.lock().unwrap(),
            [format!("package_unavailable package={}", hex(digest))]
        );
        success(
            g.query_payment(s.caller(), s.query(&uid()))
                .await?
                .execution,
        )?;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn selected_v3_rejects_before_credentials_and_journals_the_result() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let mut req = s.create("rc-create");
        let before = s.kms.credential_reads.load(Ordering::SeqCst);
        req.input.as_mut().unwrap().intent = Some(String::new());
        assert_eq!(
            s.g.create_payment(s.caller(), req.clone())
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument
        );
        req.input.as_mut().unwrap().intent = Some("authorize".into());
        // Missing credentials would produce a different outcome if checked first.
        req.context.as_mut().unwrap().credentials_ref = "missing".into();
        let reply = s.g.create_payment(s.caller(), req.clone()).await?;
        assert_eq!(s.g.create_payment(s.caller(), req.clone()).await?, reply);
        let x = reply.execution.unwrap();
        assert_eq!(x.category(), ExecutionCategory::NotSent);
        assert_eq!(x.error_code, "input_unsupported");
        assert_eq!(x.package_sha256, s.pkg.package_sha256);
        assert_eq!((x.requests, x.responses, x.steps), (0, 0, 0));
        assert!(reply.output.is_none());
        assert_eq!(s.kms.credential_reads.load(Ordering::SeqCst), before);
        assert_eq!(s.up.opens.load(Ordering::SeqCst), 0);
        req.input.as_mut().unwrap().intent = Some("sale".into());
        assert_eq!(
            s.g.create_payment(s.caller(), req)
                .await
                .unwrap_err()
                .code(),
            Code::AlreadyExists
        );
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn registered_v4_requires_order_facts_before_credentials_after_restart() -> Result<()> {
    use crate::tests::v4::{CAPS, package};
    schema(Role::Trade, |s| async move {
        let pkg = package();
        let g = s.start_with_caps(CAPS).await?;
        let publication = publish(&g, &pkg, "publish-v4").await?;
        let ready = [
            (s.pkg.package_sha256.as_slice(), true),
            (pkg.package_sha256.as_slice(), true),
        ];
        let before = package_snapshot(&s.pool, "packages", &ready).await?;
        // Even a metadata SELECT on credentials would now fail the operation.
        s.pool
            .get()
            .await?
            .batch_execute("ALTER TABLE credentials RENAME TO hidden_credentials")
            .await?;
        for g in [g, s.start_with_caps(CAPS).await?] {
            let mut req = s.query(&uid());
            req.context.as_mut().unwrap().package_sha256 = pkg.package_sha256.clone();
            let reads = s.kms.credential_reads.load(Ordering::SeqCst);
            for facts in [None, Some(OrderFacts::default())] {
                req.context.as_mut().unwrap().idempotency_key = uid();
                req.input.as_mut().unwrap().order_facts = facts;
                let reply = g.query_payment(s.caller(), req.clone()).await?;
                let execution = reply.execution.unwrap();
                assert_eq!(execution.package_sha256, pkg.package_sha256);
                assert_eq!(execution.category(), ExecutionCategory::NotSent);
                assert_eq!(execution.error_code, "order_facts_unavailable");
                assert!(reply.output.is_none());
            }
            assert_eq!(s.kms.credential_reads.load(Ordering::SeqCst), reads);
            assert_eq!(s.up.opens.load(Ordering::SeqCst), 0);
            assert!(matches!(
                g.0.cache.read().unwrap().get(&pkg.package_sha256),
                Some(service::PackageState::Loaded(
                    admin::package::LoadedPackage::V4(_)
                ))
            ));
        }
        let narrowed = s.start_with_caps(&["abi.v3@1"]).await?;
        let refused = narrowed
            .register_package(s.caller(), publication)
            .await
            .unwrap_err();
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert!(refused.message().contains("capability_not_enabled"));
        narrowed.retry_packages().await;
        assert!(matches!(
            narrowed.0.cache.read().unwrap().get(&pkg.package_sha256),
            Some(service::PackageState::Unavailable)
        ));
        assert_eq!(before, package_snapshot(&s.pool, "packages", &ready).await?);
        let production = Arc::new(admin::package::Packages::new(
            Role::Trade,
            Mode::Production,
            Default::default(),
        )?);
        let state = Gateway::load_package(
            &s.pool,
            &production,
            s.events.as_ref(),
            &pkg.package_sha256,
            false,
        )
        .await?;
        assert!(matches!(state, Some(service::PackageState::Unavailable)));
        assert!(
            s.events
                .logs
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("abi_not_frozen"))
        );
        assert_eq!(before, package_snapshot(&s.pool, "packages", &ready).await?);
        let logs = s.events.logs.lock().unwrap();
        assert!(
            logs.iter()
                .filter(|l| l.contains("capability_not_enabled") && l.contains("create.offline@1"))
                .count()
                >= 2
        );
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn predeploy_check_reads_startup_registrations_without_writes() -> Result<()> {
    use crate::tests::v4::{CAPS, package};
    schema(Role::Trade, |s| async move {
        let v4 = package();
        publish(&s.start_with_caps(CAPS).await?, &v4, "check-v4").await?;
        let enabled = plugin_package::Enabled::explicit(
            plugin_package::Registry::host(), &[], plugin_package::Mode::Production,
        )?;
        // A read-write transaction sees no packages through this view, even if it only issues SELECT.
        let client = s.pool.get().await?;
        client.batch_execute(
            "ALTER TABLE packages RENAME TO stored_packages;
             CREATE VIEW packages AS SELECT * FROM stored_packages WHERE current_setting('transaction_read_only') = 'on'",
        ).await?;
        let ready = [(s.pkg.package_sha256.as_slice(), true), (v4.package_sha256.as_slice(), true)];
        let before = package_snapshot(&s.pool, "stored_packages", &ready).await?;
        let inspect = || crate::check::rejections(&s.pool, Role::Trade, Mode::Production, &enabled);
        let v3_line = format!("{} sim_form_md5 {} 3 capability_not_enabled: abi.v3@1",
            hex(&s.pkg.package_sha256), plugin_host::package::Manifest::parse(&s.pkg.manifest_json)?.version);
        let v4_line = format!("{} offline_probe 1.0.0 4 abi_not_frozen", hex(&v4.package_sha256));
        let mut expected = [v3_line.clone(), v4_line.clone()];
        expected.sort();
        assert_eq!(inspect().await?, expected);
        assert_eq!(package_snapshot(&s.pool, "stored_packages", &ready).await?, before);
        // Startup skips a registration that never completed, so the check skips it too.
        let set_ready = |ready: bool| {
            let digest = v4.package_sha256.clone();
            let pool = s.pool.clone();
            async move {
                pool.get().await?.execute(
                    "UPDATE stored_packages SET ready=$2 WHERE digest=$1", &[&digest, &ready],
                ).await?;
                anyhow::Ok(())
            }
        };
        set_ready(false).await?;
        assert_eq!(inspect().await?, [v3_line]);
        set_ready(true).await?;
        s.revoke().await?;
        // Like startup, a trade instance still loads the revoked package; verification does not.
        assert_eq!(inspect().await?, expected);
        assert_eq!(
            crate::check::rejections(&s.pool, Role::Verification, Mode::Production, &enabled).await?,
            [v4_line]
        );
        Ok(())
    }).await
}

// Tests from the independent review of S3h-a to S3h-c.

async fn start_url_routed_probe(s: &Suite) -> Result<(Gateway, OperationContext)> {
    use crate::tests::v4::{EXEC_CAPS, execution_package};
    let pkg = execution_package(true);
    // The all-export probe is loaded from storage, as in the seven-RPC server test.
    s.pool
        .get()
        .await?
        .execute(
            "INSERT INTO packages(digest,code,version,material,approval,binding,ready)
         VALUES ($1,'execution_probe','2.0.0',$2,$3,$4,true)",
            &[
                &pkg.package_sha256,
                &pkg.encode_to_vec(),
                &Vec::<u8>::new(),
                &vec![0u8; 32],
            ],
        )
        .await?;
    let g = s.start_with_caps(EXEC_CAPS).await?;
    let credentials = g
        .store_credentials(
            s.caller(),
            StoreCredentialsRequest {
                idempotency_key: uid(),
                channel_account_id: s.ctx.channel_account_id.clone(),
                channel_code: "execution_probe".into(),
                credentials_json: serde_json::to_vec(&json!({"key":uid()}))?,
                ..Default::default()
            },
        )
        .await?;
    let ctx = OperationContext {
        package_sha256: pkg.package_sha256,
        credentials_ref: credentials.credentials_ref,
        credentials_sha256: credentials.credentials_sha256,
        config_json: plugin_package::json::canonical(
            &json!({"base":"https://api.example.com","prefix":"p-"}),
        ),
        ..s.ctx.clone()
    };
    Ok((g, ctx))
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn callback_boundaries_claim_and_screen_only_admitted_requests() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let (v4, v4_ctx) = start_url_routed_probe(&s).await?;
        let db = s.pool.get().await?;
        let counts = || async {
            let row = db
                .query_one(
                    "SELECT (SELECT count(*) FROM operations), (SELECT count(*) FROM attempts)",
                    &[],
                )
                .await?;
            anyhow::Ok((row.get::<_, i64>(0), row.get::<_, i64>(1)))
        };
        // V3 ignores the suffix. Pin both host outcomes to the same request without it.
        let control = super::callback_rpcs(
            &s.g,
            &s.ctx,
            CallbackPayload {
                method: "POST".into(),
                ..Default::default()
            },
        )
        .await
        .map(Result::unwrap);
        for (g, ctx, is_v4) in [(&s.g, &s.ctx, false), (&v4, &v4_ctx, true)] {
            for (name, raw, accepted) in super::callback_boundaries(is_v4) {
                // Also exercise generation resolution from the immutable stored manifest.
                g.0.cache.write().unwrap().remove(&ctx.package_sha256);
                let (ops, attempts) = counts().await?;
                let screens = g.0.fingerprints.screen_calls.load(Ordering::Relaxed);
                let legacy_suffix = !is_v4 && raw.path_suffix.is_some();
                for (reply, baseline) in super::callback_rpcs(g, ctx, raw)
                    .await
                    .into_iter()
                    .zip(&control)
                {
                    if accepted {
                        let x = reply?;
                        if legacy_suffix {
                            assert_eq!(
                                (x.category(), &x.error_code, x.steps),
                                (baseline.category(), &baseline.error_code, baseline.steps),
                                "{name}"
                            );
                        }
                    } else {
                        assert_eq!(reply.unwrap_err().code(), Code::InvalidArgument, "{name}");
                    }
                }
                let added = if accepted { 2 } else { 0 };
                let after = counts().await?;
                assert_eq!(after.0, ops + added, "{name}");
                if !accepted {
                    assert_eq!(after.1, attempts, "{name}");
                }
                assert_eq!(
                    g.0.fingerprints.screen_calls.load(Ordering::Relaxed),
                    screens + added as usize,
                    "{name}"
                );
            }
        }
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn v4_host_input_checks_precede_credential_access() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let (g, ctx) = start_url_routed_probe(&s).await?;
        let context = || {
            Some(OperationContext {
                idempotency_key: uid(),
                ..ctx.clone()
            })
        };
        s.pool
            .get()
            .await?
            .batch_execute("ALTER TABLE credentials RENAME TO hidden_credentials")
            .await?;
        let facts = Some(OrderFacts {
            created_at: Some(prost_types::Timestamp {
                seconds: 42,
                nanos: 0,
            }),
            ..Default::default()
        });
        let reads = s.kms.credential_reads.load(Ordering::SeqCst);
        let check = |execution: Option<ExecutionResult>, code: &str| {
            let x = execution.unwrap();
            assert_eq!(x.category(), ExecutionCategory::NotSent);
            assert_eq!(x.error_code, code);
            assert_eq!(s.kms.credential_reads.load(Ordering::SeqCst), reads);
        };
        let mut req = s.query(&uid());
        req.context = context();
        let input = req.input.as_mut().unwrap();
        input.money.as_mut().unwrap().currency = "EUR".into();
        input.order_facts = facts.clone();
        let reply = g.query_payment(s.caller(), req).await?;
        check(reply.execution, "currency_unsupported");

        let money = Some(Money {
            amount: "73".into(),
            currency: "USD".into(),
        });
        let attributes = vec![Attribute {
            name: "buyer.ip".into(),
            value: "invalid-ip".into(),
        }];
        let create = CreatePaymentRequest {
            context: context(),
            input: Some(CreatePaymentInput {
                order_id: "order-id".into(),
                method: "card".into(),
                money: money.clone(),
                order_facts: facts.clone(),
                attributes: attributes.clone(),
                ..Default::default()
            }),
        };
        check(
            g.create_payment(s.caller(), create).await?.execution,
            "attribute_invalid",
        );
        let refund = RefundRequest {
            context: context(),
            input: Some(RefundInput {
                order_id: "order-id".into(),
                refund_id: "refund-id".into(),
                money,
                order_facts: facts,
                attributes,
                ..Default::default()
            }),
        };
        check(
            g.refund(s.caller(), refund).await?.execution,
            "attribute_invalid",
        );
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn url_routed_package_refuses_route_callback_without_opening_credentials() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let (g, ctx) = start_url_routed_probe(&s).await?;
        // Callback screening can still read the fingerprint markers.
        s.pool
            .get()
            .await?
            .batch_execute("ALTER TABLE credentials RENAME COLUMN sealed TO hidden_sealed")
            .await?;
        let reads = s.kms.credential_reads.load(Ordering::SeqCst);
        for method in ["POST", "GET"] {
            let reply = g
                .route_callback(
                    s.caller(),
                    RouteCallbackRequest {
                        context: Some(OperationContext {
                            idempotency_key: uid(),
                            ..ctx.clone()
                        }),
                        input: Some(CallbackPayload {
                            method: method.into(),
                            ..Default::default()
                        }),
                    },
                )
                .await?;
            let x = reply.execution.unwrap();
            assert_eq!(x.category(), ExecutionCategory::NotSent);
            assert_eq!(x.error_code, "unsupported_operation", "{method}");
            assert_eq!(s.kms.credential_reads.load(Ordering::SeqCst), reads);
        }
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn v4_route_screens_the_path_suffix_for_credential_secrets() -> Result<()> {
    use crate::tests::v4::{CAPS, package};
    schema(Role::Trade, |s| async move {
        let pkg = package();
        let g = s.start_with_caps(CAPS).await?;
        publish(&g, &pkg, "publish-v4").await?;
        let mut ctx = s.ctx("route-suffix").unwrap();
        ctx.package_sha256 = pkg.package_sha256.clone();
        let reply = g
            .route_callback(
                s.caller(),
                RouteCallbackRequest {
                    context: Some(ctx),
                    input: Some(CallbackPayload {
                        method: "POST".into(),
                        path_suffix: Some(format!("events/{}", s.secret)),
                        ..Default::default()
                    }),
                },
            )
            .await?;
        assert_eq!(reply.execution.unwrap().error_code, "secret_leak");
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn v3_empty_create_callback_url_stays_invalid_argument() -> Result<()> {
    schema(Role::Trade, |s| async move {
        let mut req = s.create("empty-callback");
        req.input.as_mut().unwrap().callback_url = String::new();
        let err = s.g.create_payment(s.caller(), req).await.unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires PostgreSQL and packaged components"]
async fn check_reports_revoked_trade_packages_that_restart_would_reject() -> Result<()> {
    schema(Role::Trade, |s| async move {
        s.revoke().await?;
        let enabled = plugin_package::Enabled::explicit(
            plugin_package::Registry::host(),
            &[],
            plugin_package::Mode::Development,
        )?;
        let narrowed = s.start_with_caps(&[]).await?;
        let unavailable = matches!(
            narrowed
                .0
                .cache
                .read()
                .unwrap()
                .get(s.pkg.package_sha256.as_slice()),
            Some(service::PackageState::Unavailable)
        );
        let reported = crate::check::rejections(&s.pool, Role::Trade, s.g.0.mode, &enabled).await?;
        // A restart with this list makes the revoked package unavailable; check must say so.
        assert!(
            unavailable,
            "restart marks the revoked trade package unavailable"
        );
        assert!(
            !reported.is_empty(),
            "check reports what restart would reject"
        );
        Ok(())
    })
    .await
}

mod order_state;
mod state_execution;
