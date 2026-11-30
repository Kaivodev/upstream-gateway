use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// The caller supplies the canonical manifest bytes.
pub fn package_sha256(manifest: &[u8], wasm: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(manifest)
        .chain_update(wasm)
        .finalize()
        .into()
}

pub fn fixtures_sha256(fixtures: &BTreeMap<String, Vec<u8>>) -> [u8; 32] {
    let mut hash = Sha256::new();
    let mut field = |b: &[u8]| {
        hash.update((b.len() as u32).to_be_bytes());
        hash.update(b);
    };
    field(b"aipay.plugin.fixtures.v1");
    for (path, content) in fixtures {
        field(path.as_bytes());
        field(content);
    }
    hash.finalize().into()
}
