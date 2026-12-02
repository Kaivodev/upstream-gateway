use super::{
    callback, close_payment, common::kaivo::crypto::crypto, create_payment, create_refund,
    query_payment, query_refund, runtime, state::State, types,
};
use crate::engine::Host;
use plugin_package::{ABI_RC, Admitted, Manifest, json::canonical, package_sha256};
use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
};
use wasmtime::{
    Engine,
    component::{
        Component, HasSelf, Linker,
        types::{ComponentExtern, ComponentItem},
    },
};

#[derive(Debug, PartialEq, Eq)]
pub struct LoadError {
    pub code: &'static str,
    pub names: Vec<String>,
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "component load failed: {}", self.code)
    }
}
impl std::error::Error for LoadError {}

impl LoadError {
    fn new(code: &'static str) -> Self {
        Self {
            code,
            names: Vec::new(),
        }
    }
    fn check_names<'a>(
        code: &'static str,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), Self> {
        let mut names: Vec<_> = names
            .into_iter()
            .map(|s| {
                if s.len() <= 128 && s.bytes().all(|b| (b' '..=b'~').contains(&b)) {
                    s
                } else {
                    "invalid-name"
                }
                .to_owned()
            })
            .collect();
        names.sort_unstable();
        if names.is_empty() {
            Ok(())
        } else {
            Err(Self { code, names })
        }
    }
}

fn upstream(interface: &str) -> String {
    format!("kaivo:upstream/{interface}@4.0.0-rc.{ABI_RC}")
}

fn check_surface<'a>(
    manifest: &Manifest,
    imports: impl Iterator<Item = &'a str>,
    exports: impl Iterator<Item = &'a str>,
) -> Result<(), LoadError> {
    const CRYPTO: &str = "kaivo:crypto/crypto@1.0.0-rc.1";
    let allowed = [upstream("types"), upstream("runtime")];
    let mut uses_crypto = false;
    LoadError::check_names(
        "component_import",
        imports.filter(|&n| {
            uses_crypto |= n == CRYPTO;
            n != CRYPTO && !allowed.iter().any(|s| s == n)
        }),
    )?;
    if uses_crypto && !manifest.requires.iter().any(|s| s.starts_with("crypto.")) {
        return Err(LoadError {
            code: "capability_undeclared",
            names: vec![CRYPTO.into()],
        });
    }
    let missing: BTreeSet<_> = manifest
        .secret_placements
        .iter()
        .filter(|p| p.credential().transform.is_some())
        .flat_map(|p| [p.capability(), "crypto.digest@1"])
        .filter(|cap| !manifest.requires.iter().any(|s| s == cap))
        .collect();
    LoadError::check_names("capability_undeclared", missing)?;
    let required: BTreeSet<_> = manifest
        .operations
        .iter()
        .map(|op| upstream(&op.replace('_', "-")))
        .collect();
    let actual: BTreeSet<_> = exports.map(str::to_owned).collect();
    LoadError::check_names(
        "component_export",
        required.symmetric_difference(&actual).map(String::as_str),
    )
}

pub(crate) struct Runtime {
    linker: Linker<State>,
    reference: Component,
    cache: HashMap<[u8; 32], Arc<Loaded>>,
}
impl Runtime {
    fn new(engine: &Engine) -> anyhow::Result<Self> {
        let reference = Component::new(
            engine,
            include_bytes!(concat!(env!("OUT_DIR"), "/all-operations.wasm")),
        )?;
        let mut linker = Linker::new(engine);
        types::add_to_linker::<_, HasSelf<_>>(&mut linker, |s| s)?;
        runtime::add_to_linker::<_, HasSelf<_>>(&mut linker, |s| s)?;
        crypto::add_to_linker::<_, HasSelf<_>>(&mut linker, |s| s)?;
        Ok(Self {
            linker,
            reference,
            cache: HashMap::new(),
        })
    }
}

fn same_instance(
    engine: &Engine,
    actual: ComponentExtern,
    reference: ComponentExtern,
    subset: bool,
) -> bool {
    if actual.implements != reference.implements || actual.external_id != reference.external_id {
        return false;
    }
    let (ComponentItem::ComponentInstance(a), ComponentItem::ComponentInstance(b)) =
        (actual.ty, reference.ty)
    else {
        return false;
    };
    (subset || a.exports(engine).len() == b.exports(engine).len())
        && a.exports(engine).all(|(name, item)| {
            let Some(other) = b.get_export(engine, name) else {
                return false;
            };
            item.implements == other.implements
                && item.external_id == other.external_id
                && match (item.ty, other.ty) {
                    (ComponentItem::Type(x), ComponentItem::Type(y)) => x == y,
                    (ComponentItem::ComponentFunc(x), ComponentItem::ComponentFunc(y)) => {
                        !x.async_()
                            && !y.async_()
                            && x.params().eq(y.params())
                            && x.results().eq(y.results())
                    }
                    _ => false,
                }
        })
}

pub struct Loaded {
    digest: [u8; 32],
    pub(super) manifest: Arc<Manifest>,
    pub(super) engine: Engine,
    pub(super) create_payment: Option<create_payment::OpCreatePaymentPre<State>>,
    pub(super) query_payment: Option<query_payment::OpQueryPaymentPre<State>>,
    pub(super) close_payment: Option<close_payment::OpClosePaymentPre<State>>,
    pub(super) create_refund: Option<create_refund::OpCreateRefundPre<State>>,
    pub(super) query_refund: Option<query_refund::OpQueryRefundPre<State>>,
    pub(super) callback: Option<callback::OpCallbackPre<State>>,
}

impl Loaded {
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
}

fn component_digest(
    manifest: &Manifest,
    original: &[u8],
    wasm: &[u8],
) -> Result<[u8; 32], LoadError> {
    let value = serde_json::to_value(manifest).map_err(|_| LoadError::new("host_service"))?;
    if canonical(&value) != original {
        return Err(LoadError::new("manifest_invalid"));
    }
    Ok(package_sha256(original, wasm))
}

impl Host {
    /// Only an admitted manifest can be loaded.
    ///
    /// ```compile_fail
    /// use plugin_host::engine::Host;
    /// use plugin_package::Manifest;
    /// fn bypass(host: &Host, manifest: std::sync::Arc<Manifest>, wasm: &[u8]) {
    ///     let _ = host.load_v4(manifest, wasm);
    /// }
    /// ```
    pub fn load_v4(&self, admitted: &Admitted, wasm: &[u8]) -> Result<Arc<Loaded>, LoadError> {
        let manifest = admitted.manifest();
        if manifest.r#type != self.options.plugin_type
            || (manifest.build.source_commit == "uncommitted"
                && !self.options.test_only_allow_uncommitted)
        {
            return Err(LoadError::new("plugin_role"));
        }
        if wasm.is_empty() || wasm.len() > super::Limits::COMPONENT_BYTES {
            return Err(LoadError::new("component_size"));
        }
        let digest = component_digest(manifest, admitted.original_bytes(), wasm)?;
        let mut slot = self.v4.lock().unwrap_or_else(|e| e.into_inner());
        let host = match &mut *slot {
            Some(host) => host,
            empty => empty
                .insert(Runtime::new(&self.engine).map_err(|_| LoadError::new("host_service"))?),
        };
        if let Some(loaded) = host.cache.get(&digest) {
            return Ok(Arc::clone(loaded));
        }
        let engine = &self.engine;
        let component = Component::from_binary(engine, wasm)
            .map_err(|_| LoadError::new("component_invalid"))?;
        let actual = component.component_type();
        let reference = host.reference.component_type();
        check_surface(
            manifest,
            actual.imports(engine).map(|(n, _)| n),
            actual.exports(engine).map(|(n, _)| n),
        )?;
        let imports = actual.imports(engine).filter_map(|(n, item)| {
            (!reference
                .get_import(engine, n)
                .is_some_and(|r| same_instance(engine, item, r, true)))
            .then_some(n)
        });
        let exports = actual.exports(engine).filter_map(|(n, item)| {
            (!reference
                .get_export(engine, n)
                .is_some_and(|r| same_instance(engine, item, r, false)))
            .then_some(n)
        });
        LoadError::check_names("component_type", imports.chain(exports))?;
        let pre = host
            .linker
            .instantiate_pre(&component)
            .map_err(|_| LoadError::new("component_type"))?;
        macro_rules! world {
            ($op:ident, $pre:ident) => {
                manifest
                    .operations
                    .iter()
                    .any(|op| op == stringify!($op))
                    .then(|| $op::$pre::new(pre.clone()))
                    .transpose()
                    .map_err(|_| LoadError {
                        code: "component_type",
                        names: vec![upstream(&stringify!($op).replace('_', "-"))],
                    })?
            };
        }
        let loaded = Arc::new(Loaded {
            create_payment: world!(create_payment, OpCreatePaymentPre),
            query_payment: world!(query_payment, OpQueryPaymentPre),
            close_payment: world!(close_payment, OpClosePaymentPre),
            create_refund: world!(create_refund, OpCreateRefundPre),
            query_refund: world!(query_refund, OpQueryRefundPre),
            callback: world!(callback, OpCallbackPre),
            manifest: Arc::clone(manifest),
            digest,
            engine: engine.clone(),
        });
        host.cache.insert(digest, Arc::clone(&loaded));
        Ok(loaded)
    }
}

#[cfg(test)]
#[test]
fn load_hashes_only_the_original_canonical_manifest() {
    use serde_json::json;
    let manifest = super::tests::manifest("verification", &["query_payment"], "standard");
    let value = json!(manifest);
    let original = canonical(&value);
    assert_eq!(
        component_digest(&manifest, &original, b"component").unwrap(),
        package_sha256(&original, b"component")
    );
    let mut omitted = value.clone();
    omitted.as_object_mut().unwrap().remove("critical");
    let mut explicit_null = value.clone();
    explicit_null["callback"] = serde_json::Value::Null;
    let mut reordered = value;
    reordered.as_object_mut().unwrap().remove("version");
    let rest = String::from_utf8(canonical(&reordered)).unwrap();
    for bytes in [
        canonical(&omitted),
        canonical(&explicit_null),
        format!("{{\"version\":\"1.0.0\",{}", &rest[1..]).into_bytes(),
    ] {
        assert_eq!(
            component_digest(&manifest, &bytes, b"component")
                .unwrap_err()
                .code,
            "manifest_invalid"
        );
    }
}
