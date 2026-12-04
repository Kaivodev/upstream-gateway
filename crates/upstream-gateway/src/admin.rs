mod host_info;
pub(crate) mod package;
use package::{LoadedPackage, Material, Packages};

use crate::{
    Gateway, VerifiedCaller,
    api::*,
    business::{id, required, visible},
    crypto::{Credentials, aad, credentials},
    db::{self, Db, precondition},
    encoding::{Encoder, hash},
    service::{PackageState, retry_storage},
    wire::{MESSAGE_LIMIT, invalid},
};
use deadpool_postgres::Pool;
use plugin_host::{
    package::{Manifest, Package, hex},
    replay::Replay,
};
use prost::Message;
use std::{collections::BTreeMap, sync::Arc};
use tonic::Status;
use uuid::Uuid;
use zeroize::Zeroizing;

fn key(s: &str) -> Result<(), Status> {
    if visible(s, 128) {
        Ok(())
    } else {
        Err(invalid())
    }
}
fn digest(d: &[u8]) -> Result<(), Status> {
    if d.len() == 32 {
        Ok(())
    } else {
        Err(invalid())
    }
}
pub(crate) const COMPONENT_BYTES: usize = 4 << 20;
fn unpack_v3(v: &PluginPackage, manifest: Manifest) -> Result<Package, Status> {
    if v.encoded_len() > MESSAGE_LIMIT
        || v.plugin_wasm.is_empty()
        || v.plugin_wasm.len() > COMPONENT_BYTES
    {
        return Err(Status::failed_precondition("component_size"));
    }
    let fixtures = v
        .fixtures
        .iter()
        .map(|f| (f.path.clone(), f.content.clone()))
        .collect::<BTreeMap<_, _>>();
    if fixtures.len() != v.fixtures.len() {
        return Err(Status::failed_precondition("replay_failed"));
    }
    let p = Package {
        manifest,
        wasm: v.plugin_wasm.clone(),
        fixtures,
    };
    p.validate_fixtures()
        .map_err(|_| Status::failed_precondition("replay_failed"))?;
    if p.hash() != hex(&v.package_sha256) {
        return Err(Status::failed_precondition("package_digest_mismatch"));
    }
    Ok(p)
}
fn decoded<M: Message + Default>(bytes: &[u8]) -> Result<M, Status> {
    M::decode(bytes).map_err(|_| Status::data_loss("invalid stored response"))
}
fn admin_digest(caller: &str, method: &str, key: &str) -> Encoder {
    let mut e = Encoder::request(
        caller,
        &format!("/aipay.upstream.v1.UpstreamAdminService/{method}"),
    );
    e.string(key);
    e
}
fn credential_material(
    mut e: Encoder,
    raw: Vec<u8>,
    kinds: &[CredentialKind],
) -> Result<(Credentials, Vec<u8>), Status> {
    let secrets = credentials(&Zeroizing::new(raw))?;
    if !kinds.is_empty()
        && (secrets.values.len() != kinds.len()
            || secrets.values.iter().zip(kinds).any(|((name, value), k)| {
                name != &k.name || !plugin_host::abi::v4::valid_credential(&k.kind, value)
            }))
    {
        return Err(invalid());
    }
    e.bytes(&secrets.canonical);
    if !kinds.is_empty() {
        e.u32(5);
        e.u32(kinds.len() as u32);
        for k in kinds {
            e.string(&k.name);
            e.string(&k.kind);
        }
    }
    let binding = hash(&e.0);
    zeroize::Zeroize::zeroize(&mut e.0);
    Ok((secrets, binding))
}

impl Gateway {
    fn cache_registered(&self, digest: Vec<u8>, loaded: LoadedPackage) {
        self.0
            .cache
            .write()
            .unwrap()
            .insert(digest, PackageState::Loaded(loaded));
    }

    async fn replay_material(
        &self,
        wire: Arc<PluginPackage>,
    ) -> Result<(Material, PackageDescriptor, PackageDigests), Status> {
        digest(&wire.package_sha256)?;
        let packages = self.0.packages.clone();
        tokio::task::spawn_blocking(move || packages.replay(&wire))
            .await
            .map_err(|_| Status::failed_precondition("host_service"))?
    }
    pub async fn replay_package(
        &self,
        caller: VerifiedCaller,
        r: ReplayPackageRequest,
    ) -> Result<ReplayPackageResponse, Status> {
        self.authorize(&caller, false)?;
        crate::wire::check_size(&r)?;
        let (_, descriptor, digests) = self.replay_material(Arc::new(required(r.package)?)).await?;
        Ok(ReplayPackageResponse {
            digests: Some(digests),
            descriptor: Some(descriptor),
        })
    }
    pub async fn register_package(
        &self,
        caller: VerifiedCaller,
        r: RegisterPackageRequest,
    ) -> Result<RegisterPackageResponse, Status> {
        self.authorize(&caller, false)?;
        crate::wire::check_size(&r)?;
        key(&r.idempotency_key)?;
        let name = "RegisterPackage";
        let caller = caller.name();
        let key = &r.idempotency_key;
        let v = required(r.package)?;
        let approved = required(r.approved_digests)?;
        let publication = required(r.publication)?;
        if v.encoded_len() > MESSAGE_LIMIT || !id(&publication.approval_request_id) {
            return Err(invalid());
        }
        for d in [
            &v.package_sha256,
            &approved.package_sha256,
            &approved.fixtures_sha256,
            &approved.regression_report_sha256,
            &publication.request_digest,
        ] {
            digest(d)?
        }
        let mut binding = admin_digest(caller, name, key);
        // The package-level binding excludes the command key so an identical publication can be resubmitted.
        let mut material = Encoder::default();
        material.package(&v);
        material.digests(&approved);
        material.string(&publication.approval_request_id);
        material.bytes(&publication.request_digest);
        binding.0.extend(&material.0);
        let binding = hash(&binding.0);
        let immutable = hash(&material.0);
        {
            let mut c = self.0.pool.get().await.db()?;
            let tx = c.transaction().await.db()?;
            let old = db::command(&tx, caller, name, key, &binding).await?;
            tx.commit().await.db()?;
            if let Some(old) = old {
                self.0.packages.manifest(&v.manifest_json)?;
                return decoded(&old);
            }
        }
        let blob = v.encode_to_vec();
        let wire = Arc::new(v);
        let (package, descriptor, actual) = self.replay_material(wire.clone()).await?;
        if actual != approved {
            return Err(Status::failed_precondition("package_digest_mismatch"));
        }
        let digest = &actual.package_sha256;
        {
            let mut c = self.0.pool.get().await.db()?;
            let tx = c.transaction().await.db()?;
            if db::gate(&tx, digest).await? {
                return Err(precondition());
            }
            tx.execute(
                "INSERT INTO packages(digest, code, version, material, approval, binding)
             VALUES($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
                &[
                    &digest,
                    &descriptor.code,
                    &descriptor.version,
                    &blob,
                    &publication.encode_to_vec(),
                    &immutable,
                ],
            )
            .await
            .db()?;
            let stored = tx
                .query_opt("SELECT binding FROM packages WHERE digest=$1", &[&digest])
                .await
                .db()?;
            if stored.is_none_or(|r| r.get::<_, Vec<u8>>(0) != immutable) {
                return Err(precondition());
            }
            tx.commit().await.db()?;
        }
        let packages = self.0.packages.clone();
        let loaded = tokio::task::spawn_blocking(move || packages.load(&package, &wire))
            .await
            .map_err(|_| precondition())??;
        let mut c = self.0.pool.get().await.db()?;
        let tx = c.transaction().await.db()?;
        if let Some(old) = db::command(&tx, caller, name, key, &binding).await? {
            let response = decoded(&old)?;
            self.cache_registered(digest.clone(), loaded);
            return Ok(response);
        }
        if db::gate(&tx, digest).await? {
            return Err(precondition());
        }
        tx.execute("UPDATE packages SET ready=true WHERE digest=$1", &[&digest])
            .await
            .db()?;
        let result = RegisterPackageResponse {
            digests: Some(actual.clone()),
            publication: Some(publication),
        };
        db::complete_command(&tx, caller, name, key, result.encode_to_vec()).await?;
        tx.commit().await.db()?;
        self.cache_registered(digest.clone(), loaded);
        Ok(result)
    }
    pub async fn revoke_package(
        &self,
        caller: VerifiedCaller,
        r: RevokePackageRequest,
    ) -> Result<RevokePackageResponse, Status> {
        self.authorize(&caller, false)?;
        crate::wire::check_size(&r)?;
        key(&r.idempotency_key)?;
        digest(&r.package_sha256)?;
        if !id(&r.owner_action_id) {
            return Err(invalid());
        }
        let name = "RevokePackage";
        let key = &r.idempotency_key;
        let caller = caller.name();
        let mut e = admin_digest(caller, name, key);
        e.bytes(&r.package_sha256);
        e.string(&r.owner_action_id);
        let mut c = self.0.pool.get().await.db()?;
        let tx = c.transaction().await.db()?;
        if let Some(old) = db::command(&tx, caller, name, key, &hash(&e.0)).await? {
            return decoded(&old);
        }
        db::gate(&tx, &r.package_sha256).await?;
        tx.execute(
            "INSERT INTO revocations(digest, owner_action) VALUES($1, $2) ON CONFLICT DO
             NOTHING",
            &[&r.package_sha256, &r.owner_action_id],
        )
        .await
        .db()?;
        let t: std::time::SystemTime = tx
            .query_one(
                "SELECT revoked_at FROM revocations WHERE digest=$1",
                &[&r.package_sha256],
            )
            .await
            .db()?
            .get(0);
        let result = RevokePackageResponse {
            package_sha256: r.package_sha256,
            revoked_at: Some(t.into()),
        };
        db::complete_command(&tx, caller, name, key, result.encode_to_vec()).await?;
        tx.commit().await.db()?;
        Ok(result)
    }
    pub async fn store_credentials(
        &self,
        caller: VerifiedCaller,
        r: StoreCredentialsRequest,
    ) -> Result<StoreCredentialsResponse, Status> {
        self.authorize(&caller, false)?;
        crate::wire::check_size(&r)?;
        key(&r.idempotency_key)?;
        if !id(&r.channel_account_id)
            || !(2..=32).contains(&r.channel_code.len())
            || !r
                .channel_code
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(invalid());
        }
        let name = "StoreCredentials";
        let key = &r.idempotency_key;
        let caller = caller.name();
        let mut e = admin_digest(caller, name, key);
        e.string(&r.channel_account_id);
        e.string(&r.channel_code);
        let typed = !r.kinds.is_empty();
        let material = move || -> Result<_, Status> {
            let (secrets, binding) = credential_material(e, r.credentials_json, &r.kinds)?;
            let kinds = typed.then(|| {
                package::credential_kind_digest(
                    r.kinds.iter().map(|k| (k.name.as_str(), k.kind.as_str())),
                )
            });
            Ok((secrets, binding, kinds))
        };
        let (secrets, binding, kinds) = if typed {
            // Checking RSA key strength can involve expensive arithmetic.
            tokio::task::spawn_blocking(material).await.db()??
        } else {
            material()?
        };
        let mut c = self.0.pool.get().await.db()?;
        let tx = c.transaction().await.db()?;
        if let Some(old) = db::command(&tx, caller, name, key, &binding).await? {
            return decoded(&old);
        }
        let role = self.0.role;
        let mut reference = format!("{}:{}:{}", role.caller(), role.name(), Uuid::now_v7());
        if let Some(kinds) = kinds {
            reference.push_str(":kinds:");
            reference.push_str(&kinds);
        }
        let markers = self.0.fingerprints.describe(&secrets.values);
        let sealed = self.0.vault.seal(
            &secrets.canonical,
            &aad(
                "aipay.upstream.credentials.v1",
                role,
                &[&reference, &r.channel_account_id, &r.channel_code],
            ),
        )?;
        tx.execute(
            "INSERT INTO credentials(ref, channel, code, digest, names, markers, sealed)
         VALUES($1, $2, $3, $4, $5, $6, $7)",
            &[
                &reference,
                &r.channel_account_id,
                &r.channel_code,
                &secrets.digest,
                &secrets.values.keys().cloned().collect::<Vec<_>>(),
                &markers,
                &sealed,
            ],
        )
        .await
        .db()?;
        let result = StoreCredentialsResponse {
            credentials_ref: reference,
            credentials_sha256: secrets.digest,
        };
        db::complete_command(&tx, caller, name, key, result.encode_to_vec()).await?;
        tx.commit().await.db()?;
        Ok(result)
    }
    pub async fn get_exchange(
        &self,
        caller: VerifiedCaller,
        r: GetExchangeRequest,
    ) -> Result<GetExchangeResponse, Status> {
        if !id(&r.exchange_id) {
            return Err(invalid());
        }
        if caller.name() != self.0.role.caller() {
            return Err(Status::not_found("exchange not found"));
        }
        self.authorize(&caller, false)?;
        crate::wire::check_size(&r)?;
        let c = self.0.pool.get().await.db()?;
        let row = c
            .query_opt(
                "SELECT evidence, evidence_hash, quarantine FROM operations WHERE caller=$1 AND
         exchange=$2 AND terminal IS NOT NULL",
                &[&caller.name(), &r.exchange_id],
            )
            .await
            .db()?
            .ok_or_else(|| Status::not_found("exchange not found"))?;
        if row.get::<_, bool>(2) {
            return Err(Status::failed_precondition("exchange quarantined"));
        }
        let record = self.0.vault.open(
            row.get(0),
            &self.evidence_aad(caller.name(), &r.exchange_id, "record"),
        )?;
        let digest = hash(&record);
        if digest != row.get::<_, Vec<u8>>(1) {
            return Err(Status::data_loss("evidence digest mismatch"));
        }
        Ok(GetExchangeResponse {
            exchange_id: r.exchange_id,
            canonical_record: record.to_vec(),
            evidence_sha256: digest,
        })
    }
    pub(crate) async fn load_package(
        pool: &Pool,
        packages: &Arc<Packages>,
        events: &dyn crate::Events,
        digest: &[u8],
        retry_reads: bool,
    ) -> Result<Option<PackageState>, Status> {
        let read = || async {
            pool.get()
                .await
                .db()?
                .query_opt(
                    "SELECT material FROM packages WHERE ready AND digest=$1",
                    &[&digest],
                )
                .await
                .db()
        };
        // The storage retry deadline covers the query. Compilation has its own failure outcome.
        let row = if retry_reads {
            retry_storage(read).await?
        } else {
            read().await?
        };
        let Some(row) = row else { return Ok(None) };
        let expected = digest.to_vec();
        let packages = packages.clone();
        let loaded = tokio::task::spawn_blocking(move || {
            let wire =
                PluginPackage::decode(row.try_get::<_, &[u8]>(0).map_err(|_| precondition())?)
                    .map_err(|_| precondition())?;
            if wire.package_sha256 != expected {
                return Err(precondition());
            }
            let material = packages.unpack(&wire)?;
            packages.load(&material, &wire)
        })
        .await;
        Ok(Some(match loaded {
            Ok(Ok(p)) => PackageState::Loaded(p),
            Ok(Err(reason)) => {
                events.package_rejected(&hex(digest), reason.message());
                PackageState::Unavailable
            }
            Err(_) => PackageState::Unavailable,
        }))
    }

    // Wire compatibility and idempotent replies depend on the immutable generation,
    // even when this instance can no longer admit the package for new executions.
    pub(crate) async fn has_v4_manifest(&self, digest: &[u8]) -> Result<bool, Status> {
        if let Some(PackageState::Loaded(p)) = self.0.cache.read().unwrap().get(digest) {
            return Ok(matches!(p, LoadedPackage::V4(_)));
        }
        let row = self
            .0
            .pool
            .get()
            .await
            .db()?
            .query_opt("SELECT material FROM packages WHERE digest=$1", &[&digest])
            .await
            .db()?;
        Ok(row
            .and_then(|row| PluginPackage::decode(row.get::<_, &[u8]>(0)).ok())
            .is_some_and(|p| plugin_package::generation(&p.manifest_json).ok() == Some(4)))
    }

    pub(crate) async fn cached_package(
        &self,
        digest: &[u8],
        retry: bool,
    ) -> Result<Option<LoadedPackage>, Status> {
        match self.0.cache.read().unwrap().get(digest) {
            Some(PackageState::Loaded(p)) => return Ok(Some(p.clone())),
            Some(PackageState::Unavailable) if !retry => return Ok(None),
            None if retry => return Ok(None),
            _ => (),
        }
        let state = Self::load_package(
            &self.0.pool,
            &self.0.packages,
            self.0.events.as_ref(),
            digest,
            !retry,
        )
        .await?;
        Ok(self.cache_read(digest, state, retry))
    }

    pub(crate) fn cache_read(
        &self,
        digest: &[u8],
        state: Option<PackageState>,
        retry: bool,
    ) -> Option<LoadedPackage> {
        let mut cache = self.0.cache.write().unwrap();
        // Registration may have installed a working component while this read was in flight.
        if let Some(PackageState::Loaded(p)) = cache.get(digest) {
            return Some(p.clone());
        }
        let Some(state) = state else {
            if retry {
                cache.remove(digest);
            }
            return None;
        };
        let (loaded, event) = match &state {
            PackageState::Loaded(p) => (Some(p.clone()), retry.then_some("package_recovered")),
            PackageState::Unavailable => (None, Some("package_unavailable")),
        };
        cache.insert(digest.to_vec(), state);
        drop(cache);
        if let Some(code) = event {
            self.0.events.package_event(code, &hex(digest));
        }
        loaded
    }

    pub(crate) async fn retry_packages(&self) {
        let marked: Vec<_> = self
            .0
            .cache
            .read()
            .unwrap()
            .iter()
            .filter(|(_, state)| matches!(state, PackageState::Unavailable))
            .map(|(digest, _)| digest.clone())
            .collect();
        for digest in marked {
            // Storage errors leave the mark in place for the next pass.
            let _ = self.cached_package(&digest, true).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealing_accepts_each_registered_credential_kind() {
        use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};

        let key = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
        let private = key.to_pkcs8_pem(LineEnding::LF).unwrap();
        let public = key
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let set = plugin_host::json::canonical(&serde_json::json!({"first": public}));
        let binding = |kind: &str, value: &str| {
            let raw = serde_json::to_vec(&serde_json::json!({"key": value})).unwrap();
            let kinds = [CredentialKind {
                name: "key".into(),
                kind: kind.into(),
            }];
            credential_material(Encoder::default(), raw, &kinds).map(|(_, b)| b)
        };
        assert!(binding("rsa-private", &private).is_ok());
        assert!(binding("rsa-public-set", std::str::from_utf8(&set).unwrap()).is_ok());
        // Key material is never a shared secret (S11 F3).
        assert!(binding("rsa-public", &public).is_ok());
        for pem in [&public, &private] {
            assert_eq!(
                binding("shared", pem).unwrap_err().code(),
                tonic::Code::InvalidArgument
            );
        }
        assert_eq!(
            binding("shared", "short").unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }

    #[test]
    fn credential_kinds_bind_only_when_present() {
        let raw = Zeroizing::new(
            serde_json::to_vec(&serde_json::json!({
                "one": Uuid::now_v7().to_string(), "two": Uuid::now_v7().to_string(),
            }))
            .unwrap(),
        );
        let mut legacy = Encoder::default();
        legacy.bytes(&credentials(&raw).unwrap().canonical);
        let binding = |kinds: &[CredentialKind]| {
            credential_material(Encoder::default(), raw.to_vec(), kinds).map(|(_, b)| b)
        };
        assert_eq!(binding(&[]).unwrap(), hash(&legacy.0));
        let kind = |name: &str, kind: &str| CredentialKind {
            name: name.into(),
            kind: kind.into(),
        };
        let one = kind("one", "shared");
        let two = kind("two", "shared");
        assert_ne!(
            binding(&[one.clone(), two.clone()]).unwrap(),
            binding(&[]).unwrap()
        );
        for kinds in [
            vec![one.clone()],
            vec![two.clone(), one.clone()],
            vec![one.clone(), one.clone()],
            vec![kind("one", "rsa-public-set"), two.clone()],
            vec![kind("one", "rsa-public"), two.clone()],
            vec![kind("one", "rsa-private"), two.clone()],
            vec![kind("one", "unregistered"), two],
        ] {
            assert_eq!(
                binding(&kinds).unwrap_err().code(),
                tonic::Code::InvalidArgument
            );
        }
    }

    #[test]
    fn frozen_descriptor_only_projects_legacy_fields() {
        let m: Manifest = serde_json::from_value(serde_json::json!({
            "abi_version":3,"type":"payment","code":"test","version":"1.0.0","capabilities":["query_payment","route_callback"],
            "secrets":{"key":"shared"},"public_keys":[],"domains":[],"config":{},
            "callback":{"methods":["POST"],"allow_query":false,"content_types":["application/json"],"ack_status":200,"ack_content_type":"text/plain","ack_body":""},
            "build":{"rust_version":"1.99.1","target":"wasm32-unknown-unknown","wasm_tools_version":"1.263.0","source_commit":"a".repeat(40),"source_tree_sha256":"b".repeat(64)}
        })).unwrap();
        assert_eq!(
            package::v3_descriptor(&m),
            PackageDescriptor {
                abi_version: 3,
                r#type: "payment".into(),
                code: "test".into(),
                version: "1.0.0".into(),
                credentials: vec![CredentialKind {
                    name: "key".into(),
                    kind: String::new()
                }],
                operations: m.capabilities.clone(),
                callback_headers: vec!["content-type".into(), "x-signature".into()],
                ..Default::default()
            }
        );
    }
}
