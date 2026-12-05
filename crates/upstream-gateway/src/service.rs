use crate::{
    admin::package::{LoadedPackage, Packages},
    api::*,
    business::{Input, Material, Outcome, required},
    crypto::{Kms, Vault, aad, stored_strings},
    db::{Db, unavailable},
    journal::{Claim, Lease},
    wire::invalid,
    *,
};
use anyhow::Result as AnyResult;
use deadpool_postgres::Pool;
use plugin_host::{
    engine::Options,
    environment::{Cancellation, CapturedResponse, Dispatch, Environment, Transport},
    types::HttpRequest,
};
use prost::Message;
use rsa::{
    pkcs8::{DecodePrivateKey, DecodePublicKey},
    traits::PublicKeyParts,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use tokio::runtime::Handle;
use tonic::Status;
use uuid::Uuid;
use zeroize::Zeroizing;

// The writer's successful transaction borrows its caller's connection. Construct
// each attempt in that scope so a retry can replace a failed connection.
macro_rules! retry_storage {
    ($until:expr, $attempt:expr) => {{
        let until = tokio::time::Instant::from_std($until);
        let mut delay = Duration::from_millis(25);
        loop {
            if tokio::time::Instant::now() >= until {
                break Err(unavailable());
            }
            match tokio::time::timeout_at(until, $attempt).await {
                Ok(Err(status)) if crate::db::retryable(&status) => {
                    tokio::time::sleep_until((tokio::time::Instant::now() + delay).min(until))
                        .await;
                    delay = (delay * 2).min(Duration::from_millis(500));
                }
                Ok(result) => break result,
                Err(_) => break Err(unavailable()),
            }
        }
    }};
}

fn writer_slots(max_size: usize) -> tokio::sync::Semaphore {
    tokio::sync::Semaphore::new(max_size / 2)
}

impl Mode {
    pub(super) fn host_options(self, role: Role) -> Options {
        Options {
            test_only_allow_http: self.allow_http(),
            test_only_allow_http_secret_fields: self.allow_http(),
            test_only_allow_uncommitted: self.allow_uncommitted(),
            ..Options::production(role.world())
        }
    }
}

pub trait Events: Send + Sync {
    fn alert(&self, code: &'static str);
    fn log(&self, event: &serde_json::Value);
    fn package_event(&self, code: &'static str, digest: &str) {
        self.log(&serde_json::json!({"event": code, "package": digest}));
    }
    fn package_rejected(&self, digest: &str, reason: &str) {
        self.log(&serde_json::json!({"event":"package_rejected","package":digest,"reason":reason}));
    }
    fn authentication_rejected(&self, reason: &'static str, method: &str) {
        self.log(&serde_json::json!({"reason": reason, "method": method}));
    }
    fn kms_failed(&self, event: &'static str, step: &'static str, status: Option<u16>) {
        let mut record = serde_json::json!({"event": event, "step": step});
        if let Some(status) = status {
            record["status"] = status.into();
        }
        self.log(&record);
    }
    fn completion(&self, code: &'static str) {
        self.log(&serde_json::json!({"event": "gateway_completion", "code": code}));
    }
}
#[derive(Clone)]
pub struct Gateway(pub(crate) Arc<Inner>);
pub(crate) enum PackageState {
    Loaded(LoadedPackage),
    Unavailable,
}
pub(crate) struct Inner {
    pub pool: Pool,
    pub role: Role,
    pub mode: Mode,
    pub vault: Vault,
    state_writers: tokio::sync::Semaphore,
    pub fingerprints: crate::callback::Fingerprints,
    pub timing: crate::config::Timing,
    pub workers: tokio::sync::watch::Sender<usize>,
    pub lifecycle: tokio::sync::watch::Sender<health::Lifecycle>,
    pub packages: Arc<Packages>,
    pub cache: RwLock<HashMap<Vec<u8>, PackageState>>,
    pub executor: String,
    transport: Arc<dyn Transport>,
    pub events: Arc<dyn Events>,
    #[cfg(test)]
    pub unconfirm: std::sync::atomic::AtomicBool,
}
impl Gateway {
    pub async fn start(
        pool: Pool,
        role: Role,
        mode: Mode,
        kms: Arc<dyn Kms>,
        proxy: Option<std::net::SocketAddr>,
        roots: rustls::RootCertStore,
        events: Arc<dyn Events>,
    ) -> Result<Self, Status> {
        let transport = egress::Egress::new(Handle::current(), mode, proxy, roots)
            .map_err(|_| Status::failed_precondition("invalid egress configuration"))?;
        Self::initialize(
            pool,
            role,
            mode,
            kms,
            Arc::new(transport),
            events,
            Default::default(),
        )
        .await
    }
    #[cfg(test)]
    pub(crate) async fn init(
        pool: Pool,
        role: Role,
        mode: Mode,
        kms: Arc<dyn Kms>,
        transport: Arc<dyn Transport>,
        events: Arc<dyn Events>,
    ) -> Result<Self, Status> {
        Self::initialize(pool, role, mode, kms, transport, events, Default::default()).await
    }
    pub(crate) async fn initialize(
        pool: Pool,
        role: Role,
        mode: Mode,
        kms: Arc<dyn Kms>,
        transport: Arc<dyn Transport>,
        events: Arc<dyn Events>,
        mut settings: crate::config::RuntimeSettings,
    ) -> Result<Self, Status> {
        if matches!(mode, Mode::Production) && kms.development_only() {
            return Err(Status::failed_precondition("development KMS"));
        }
        schema::require_current(&pool).await?;
        let vault = Vault(kms);
        let fingerprints = db::identity(&pool, role, &vault).await?;
        if settings.enabled.contains("order.state@1") {
            let client = pool.get().await.db()?;
            schema::restrict_state(&**client, role, &mut settings.enabled).await?;
        }
        let timing = settings.timing;
        let packages = tokio::task::spawn_blocking(move || Packages::new(role, mode, settings))
            .await
            .db()?
            .map_err(|_| Status::internal("host unavailable"))?;
        let packages = Arc::new(packages);
        let c = pool.get().await.db()?;
        let rows = c
            .query(
                "SELECT digest FROM packages WHERE ready AND (NOT EXISTS (SELECT 1 FROM
         revocations r WHERE r.digest=packages.digest) OR $1)",
                &[&(role == Role::Trade)],
            )
            .await
            .db()?;
        drop(c);
        let mut cache = HashMap::new();
        for row in rows {
            let digest: Vec<u8> = row.try_get(0).db()?;
            if let Some(state) =
                Self::load_package(&pool, &packages, events.as_ref(), &digest, false).await?
            {
                cache.insert(digest, state);
            }
        }
        for (digest, state) in &cache {
            if matches!(state, PackageState::Unavailable) {
                events.package_event("package_unavailable", &plugin_host::package::hex(digest));
            }
        }
        let executor = Uuid::now_v7().to_string();
        // Lock holders still need independent connections for committed dispatch receipts.
        let state_writers = writer_slots(pool.status().max_size);
        let g = Self(Arc::new(Inner {
            state_writers,
            pool,
            role,
            mode,
            transport,
            events,
            vault,
            fingerprints,
            timing,
            workers: tokio::sync::watch::channel(0).0,
            lifecycle: tokio::sync::watch::channel(health::Lifecycle::Serving).0,
            packages,
            cache: RwLock::new(cache),
            executor,
            #[cfg(test)]
            unconfirm: Default::default(),
        }));
        let mut c = g.0.pool.get().await.db()?;
        let tx = c.transaction().await.db()?;
        tx.execute("INSERT INTO executors(id) VALUES($1)", &[&g.0.executor])
            .await
            .db()?;
        tx.commit().await.db()?;
        drop(c);
        // A large recovery backlog must not delay the process heartbeat.
        for heartbeat in [true, false] {
            let weak = Arc::downgrade(&g.0);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(timing.heartbeat_ms)).await;
                    let Some(inner) = weak.upgrade() else { break };
                    let g = Self(inner);
                    let result = if heartbeat {
                        g.refresh().await
                    } else {
                        g.recover().await
                    };
                    if result.is_err() {
                        g.0.events.alert("journal_maintenance")
                    }
                }
            });
        }
        g.maintain().await?;
        let weak = Arc::downgrade(&g.0);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(timing.package_retry_ms)).await;
                let Some(inner) = weak.upgrade() else { break };
                Self(inner).retry_packages().await;
            }
        });
        Ok(g)
    }
    /// A fenced executor needs a fresh process identity to accept new work.
    pub fn needs_restart(&self) -> bool {
        *self.0.lifecycle.borrow() == health::Lifecycle::RestartRequired
    }
    pub(crate) fn authorize(
        &self,
        caller: &VerifiedCaller,
        trade_only: bool,
    ) -> Result<(), Status> {
        if caller.name() != self.0.role.caller() || trade_only && self.0.role != Role::Trade {
            return Err(Status::permission_denied("method denied"));
        }
        if Instant::now() >= caller.deadline() {
            return Err(Status::unavailable("request expired"));
        }
        Ok(())
    }
    async fn business<M: Message + Default>(
        &self,
        caller: VerifiedCaller,
        ctx: OperationContext,
        input: Input,
    ) -> Result<M, Status> {
        let needs_v4 = input.needs_v4_contract();
        let m = if needs_v4 {
            input.material_v4(self.0.role, caller.name(), ctx)?
        } else {
            input.material(self.0.role, caller.name(), ctx)?
        };
        let long_suffix = m
            .input
            .callback()
            .and_then(|raw| raw.path_suffix.as_ref())
            .is_some_and(|s| s.len() > business::V4_CALLBACK_PATH_SUFFIX_BYTES);
        // Resolve the immutable generation only for generation-dependent wire limits.
        if needs_v4 || long_suffix {
            let v4 = self.has_v4_manifest(&m.context.package_sha256).await?;
            if (v4 && long_suffix) || (!v4 && needs_v4) {
                return Err(invalid());
            }
        }
        let cancel = Cancellation {
            deadline: Some(caller.deadline()),
            ..Default::default()
        };
        struct CancelOnDrop(Cancellation);
        impl Drop for CancelOnDrop {
            fn drop(&mut self) {
                self.0.cancel()
            }
        }
        let _guard = CancelOnDrop(cancel.clone());
        let g = self.clone();
        let deadline = caller.deadline();
        // The worker owns its journal and can finish after loss of the response receiver.
        struct Worker(tokio::sync::watch::Sender<usize>);
        impl Drop for Worker {
            fn drop(&mut self) {
                self.0.send_modify(|n| *n -= 1);
            }
        }
        g.0.workers.send_modify(|n| *n += 1);
        let tracked = Worker(g.0.workers.clone());
        let worker = tokio::spawn(async move {
            let _tracked = tracked;
            let mut waiting = false;
            loop {
                if cancel.cancelled() {
                    return Err(unavailable());
                }
                let observed = if waiting {
                    g.observe(caller.name(), &m.context.idempotency_key).await?
                } else {
                    None
                };
                match if let Some(action) = observed {
                    action
                } else {
                    g.claim(caller.name(), &m).await?
                } {
                    Claim::Done(bytes) => return Ok(bytes),
                    Claim::Wait => {
                        waiting = true;
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    Claim::Run(lease) => return g.execute(lease, m, cancel).await,
                }
            }
        });
        let b = tokio::time::timeout_at(deadline.into(), worker)
            .await
            .map_err(|_| unavailable())?
            .db()??;
        M::decode(b.as_slice()).map_err(|_| Status::data_loss("invalid terminal response"))
    }
    async fn execute(
        &self,
        lease: Lease,
        m: Material,
        cancel: Cancellation,
    ) -> Result<Vec<u8>, Status> {
        let result = self.run_lease(lease, m, cancel).await;
        // An abandoned owner must never keep receiving heartbeats for a stuck operation.
        if result.is_err() {
            self.retire().await?;
        }
        result
    }

    async fn run_lease(
        &self,
        mut lease: Lease,
        m: Material,
        cancel: Cancellation,
    ) -> Result<Vec<u8>, Status> {
        let g = self.clone();
        let outcome = 'run: {
            let digest = &m.context.package_sha256;
            // Screen the original callback even when later package or account checks fail.
            if let Some(raw) = m.input.callback() {
                let row = retry_storage(|| async {
                    self.0
                        .pool
                        .get()
                        .await
                        .db()?
                        .query_opt(
                            "SELECT markers FROM credentials WHERE ref=$1",
                            &[&m.context.credentials_ref],
                        )
                        .await
                        .db()
                })
                .await?;
                if let Some(row) = row
                    && self.0.fingerprints.contains(
                        &row.get::<_, Vec<Vec<u8>>>(0),
                        raw,
                        &m.config,
                        raw.path_suffix.as_ref().is_some_and(|s| !s.is_empty())
                            && self.has_v4_manifest(digest).await?,
                    )?
                {
                    self.0.events.alert("secret_leak");
                    break 'run Outcome::failure("secret_leak");
                }
            }
            if let Some(code) = retry_storage(|| self.availability(digest, lease.blocked)).await? {
                break 'run Outcome::failure(code);
            }
            let Some(p) = self.cached_package(digest, false).await? else {
                break 'run Outcome::failure("package_unavailable");
            };
            if let Some(code) = retry_storage(|| lease.select(self, digest)).await? {
                break 'run Outcome::failure(code);
            }
            enum Operation {
                V3(Arc<plugin_host::engine::Loaded>),
                V4(
                    Arc<plugin_host::abi::v4::Loaded>,
                    Box<plugin_host::abi::v4::Input>,
                ),
            }
            let mut operation = match &p {
                LoadedPackage::V3(loaded) => {
                    if let Some(failure) = m.unsupported_for(loaded.manifest().abi_version) {
                        break 'run failure;
                    }
                    Operation::V3(loaded.clone())
                }
                LoadedPackage::V4(loaded) => match m.input.to_v4().and_then(|input| {
                    input.check_input(loaded, &m.config)?;
                    Ok(input)
                }) {
                    Ok(input) => Operation::V4(loaded.clone(), Box::new(input)),
                    Err(code) => break 'run Outcome::failure(code),
                },
            };
            let values = match retry_storage(|| self.bound_credentials(&m, &p)).await? {
                Ok(v) => v,
                Err(code) => break 'run Outcome::failure(code),
            };
            let _writer_permit;
            let mut writer_client;
            let writer = if let Operation::V4(loaded, input) = &mut operation
                && let Some(access) = crate::order_state::Access::for_input(
                    self.0.role,
                    &m.context.channel_account_id,
                    &loaded.manifest().code,
                    loaded.manifest().state.as_ref(),
                    input,
                ) {
                let (bytes, writer) = if access.write {
                    let deadline = cancel.deadline.expect("business RPC deadline");
                    let Ok(permit) =
                        tokio::time::timeout_at(deadline.into(), self.0.state_writers.acquire())
                            .await
                    else {
                        break 'run Outcome::failure("cancelled");
                    };
                    _writer_permit = permit.expect("open semaphore");
                    let locked = retry_storage!(deadline, {
                        writer_client = None;
                        async {
                            let client = writer_client.insert(self.0.pool.get().await.db()?);
                            let Some(w) =
                                order_state::Writer::acquire(access.key.clone(), client, &cancel)
                                    .await?
                            else {
                                return Ok(None);
                            };
                            let bytes = w.key.latest(&w.tx, &self.0.vault).await?;
                            Ok(Some((w, bytes)))
                        }
                    });
                    match order_state::state_read(locked) {
                        Ok(Some((w, bytes))) => (bytes, Some(w)),
                        Ok(None) => break 'run Outcome::failure("cancelled"),
                        Err(_) if cancel.cancelled() => break 'run Outcome::failure("cancelled"),
                        Err(code) => break 'run Outcome::failure(code),
                    }
                } else {
                    let read = retry_storage(|| async {
                        let client = self.0.pool.get().await.db()?;
                        access.key.latest(&client, &self.0.vault).await
                    })
                    .await;
                    match order_state::state_read(read) {
                        Ok(bytes) => (bytes, None),
                        Err(code) => {
                            if let Some(raw) = m.input.callback() {
                                lease.protect_callback(self, raw, None).await?;
                            }
                            break 'run Outcome::failure(code);
                        }
                    }
                };
                lease.wire = Arc::new(order_state::WireEvidence::new(
                    bytes.as_deref(),
                    access.write,
                ));
                if let Some(raw) = m.input.callback() {
                    lease
                        .protect_callback(self, raw, Some(&lease.wire.prior))
                        .await?;
                }
                input.order_mut().expect("resolved order").state = bytes;
                writer
            } else {
                None
            };
            let env = Arc::new(RuntimeEnvironment {
                g: g.clone(),
                lease: lease.clone(),
                runtime: Handle::current(),
                values,
                config: m.config,
                write_error: Mutex::default(),
            });
            let packages = self.0.packages.clone();
            let environment = env.clone();
            let result = tokio::task::spawn_blocking(move || match operation {
                Operation::V3(p) => {
                    Outcome::from_host(packages.host.execute(&p, m.op, &m.raw, environment, cancel))
                }
                Operation::V4(p, input) => {
                    Outcome::from_v4(packages.host.execute_v4(&p, *input, environment, cancel))
                }
            })
            .await
            .db()?;
            if let Some(status) = env.write_error.lock().unwrap().take() {
                return Err(status);
            }
            let out = result?;
            if let Some(w) = writer {
                return lease
                    .finish_transaction(self, w.tx, out, Some(&w.key))
                    .await;
            }
            out
        };
        retry_storage(|| lease.finish(self, outcome.clone())).await
    }
    pub(crate) async fn retire(&self) -> Result<(), Status> {
        self.0
            .lifecycle
            .send_replace(health::Lifecycle::RestartRequired);
        let mut c = self.0.pool.get().await.db()?;
        let tx = c.transaction().await.db()?;
        tx.execute(
            "UPDATE executors SET fenced=true WHERE id=$1",
            &[&self.0.executor],
        )
        .await
        .db()?;
        tx.commit().await.db()
    }
    async fn bound_credentials(
        &self,
        m: &Material,
        p: &LoadedPackage,
    ) -> Result<Result<BTreeMap<String, Zeroizing<String>>, &'static str>, Status> {
        let ctx = &m.context;
        let c = self.0.pool.get().await.db()?;
        // Keep the route path independent of both ciphertext access and KMS availability.
        let row = c
            .query_opt(
                "SELECT code, names FROM credentials WHERE ref=$1 AND channel=$2 AND
                 digest=$3",
                &[
                    &ctx.credentials_ref,
                    &ctx.channel_account_id,
                    &ctx.credentials_sha256,
                ],
            )
            .await
            .db()?;
        let Some(row) = row else {
            return Ok(Err("credential_unavailable"));
        };
        let code: &str = row.get(0);
        let names: Vec<String> = row.get(1);
        let (matches, package_code) = match p {
            LoadedPackage::V3(p) => {
                let m = p.manifest();
                let declared = m
                    .secrets
                    .keys()
                    .chain(&m.public_keys)
                    .collect::<BTreeSet<_>>();
                (names.iter().collect::<BTreeSet<_>>() == declared, &m.code)
            }
            LoadedPackage::V4(p) => {
                let m = p.manifest();
                (
                    crate::admin::package::v4_credentials_match(
                        &m.credentials,
                        &names,
                        &ctx.credentials_ref,
                    ),
                    &m.code,
                )
            }
        };
        if !matches || self.0.role == Role::Trade && code != package_code {
            return Ok(Err("credential_unavailable"));
        }
        if m.op == "route_callback" {
            return Ok(Ok(BTreeMap::new()));
        }
        let sealed = c
            .query_one(
                "SELECT sealed FROM credentials WHERE ref=$1",
                &[&ctx.credentials_ref],
            )
            .await
            .db()?;
        let aad = aad(
            "aipay.upstream.credentials.v1",
            self.0.role,
            &[&ctx.credentials_ref, &ctx.channel_account_id, code],
        );
        let digest = ctx.credentials_sha256.clone();
        let vault = self.0.vault.clone();
        let sealed: Vec<u8> = sealed.get(0);
        let p = p.clone();
        drop(c);
        tokio::task::spawn_blocking(move || {
            let Ok(plain) = vault.open(&sealed, &aad) else {
                return Ok(Err("credential_unavailable"));
            };
            if encoding::hash(&plain) != digest {
                return Ok(Err("credential_unavailable"));
            }
            let values = stored_strings(&plain)?
                .into_iter()
                .map(|(k, v)| (k, Zeroizing::new(v)))
                .collect::<BTreeMap<_, _>>();
            if values.keys().ne(names.iter()) {
                return Ok(Err("credential_unavailable"));
            }
            let LoadedPackage::V3(p) = p else {
                return Ok(Ok(values));
            };
            let manifest = p.manifest();
            for (n, v) in &values {
                let valid = match manifest.secrets.get(n).map(String::as_str) {
                    Some("shared") => (16..=16384).contains(&v.len()),
                    Some("rsa-private") => rsa::PrivateKey::from_pkcs8_pem(v)
                        .is_ok_and(|k| k.n().bit_width() >= 2048 && k.validate().is_ok()),
                    None => rsa::PublicKey::from_public_key_pem(v)
                        .is_ok_and(|k| k.n().bit_width() >= 2048),
                    _ => false,
                };
                if !valid {
                    return Ok(Err("credential_unavailable"));
                }
            }
            Ok(Ok(values))
        })
        .await
        .db()?
    }
}
macro_rules! business {
    ($name:ident,$req:ident,$resp:ident,$variant:ident,$trade:expr) => {
        impl Gateway {
            pub async fn $name(&self, caller: VerifiedCaller, req: $req) -> Result<$resp, Status> {
                self.authorize(&caller, $trade)?;
                crate::wire::check_size(&req)?;
                self.business(
                    caller,
                    required(req.context)?,
                    Input::$variant(req.input.ok_or_else(invalid)?),
                )
                .await
            }
        }
    };
}
business!(
    create_payment,
    CreatePaymentRequest,
    CreatePaymentResponse,
    Create,
    true
);
business!(
    query_payment,
    QueryPaymentRequest,
    QueryPaymentResponse,
    Query,
    false
);
business!(
    close_payment,
    ClosePaymentRequest,
    ClosePaymentResponse,
    Close,
    true
);
business!(refund, RefundRequest, RefundResponse, Refund, true);
business!(
    query_refund,
    QueryRefundRequest,
    QueryRefundResponse,
    QueryRefund,
    false
);
business!(
    route_callback,
    RouteCallbackRequest,
    RouteCallbackResponse,
    Route,
    true
);
business!(
    verify_callback,
    VerifyCallbackRequest,
    VerifyCallbackResponse,
    Verify,
    true
);

pub(crate) async fn retry_storage<T, F: Future<Output = Result<T, Status>>>(
    mut operation: impl FnMut() -> F,
) -> Result<T, Status> {
    retry_storage!(Instant::now() + Duration::from_secs(10), operation())
}

struct RuntimeEnvironment {
    g: Gateway,
    lease: Lease,
    runtime: Handle,
    values: BTreeMap<String, Zeroizing<String>>,
    config: BTreeMap<String, String>,
    write_error: Mutex<Option<Status>>,
}
impl Environment for RuntimeEnvironment {
    fn secret(&self, name: &str, _: &Cancellation) -> AnyResult<Zeroizing<Vec<u8>>> {
        self.values
            .get(name)
            .map(|v| Zeroizing::new(v.as_bytes().to_vec()))
            .ok_or_else(|| anyhow::anyhow!("credential unavailable"))
    }
    fn public_key_pem(&self, name: &str, _: Instant, _: &Cancellation) -> AnyResult<String> {
        self.values
            .get(name)
            .map(|v| v.to_string())
            .ok_or_else(|| anyhow::anyhow!("credential unavailable"))
    }
    fn config(&self, _: &Cancellation) -> BTreeMap<String, String> {
        self.config.clone()
    }
    fn alert(&self, _: &str) {
        self.g.0.events.alert("secret_leak")
    }
    fn log(&self, event: &serde_json::Value) {
        self.g.0.events.log(event)
    }
    fn transport(&self) -> Option<&dyn Transport> {
        Some(&*self.g.0.transport)
    }
    fn authorize_dispatch(&self, n: usize, r: &HttpRequest) -> Dispatch {
        self.runtime
            .block_on(self.lease.authorize(&self.g, n, r))
            .unwrap_or(Dispatch::Unconfirmed)
    }
    fn record_attempt(
        &self,
        n: usize,
        r: &HttpRequest,
        response: Option<&CapturedResponse>,
        code: &str,
    ) -> AnyResult<()> {
        let persisted = self
            .lease
            .receipt(&self.g, n, r, response, code)
            .and_then(|receipt| {
                self.runtime
                    .block_on(retry_storage(|| self.lease.record(&self.g, &receipt)))
            });
        if let Err(status) = persisted {
            *self.write_error.lock().unwrap() = Some(status);
            anyhow::bail!("attempt persistence unavailable")
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
