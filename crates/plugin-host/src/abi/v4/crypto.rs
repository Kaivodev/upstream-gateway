//! Bounded crypto over host-held credentials. Only the final graph value crosses the ABI.
use super::{
    Check,
    common::kaivo::crypto::crypto::{Host, Node, Operand},
    scan::Scanner,
    state::State,
};
mod primitives;
use plugin_package::Registry;
use primitives::rsa_hash;
pub(super) use primitives::{encode, hash};
use ring::aead;
use rsa::traits::PublicKeyParts;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const BYTE_LIMIT: usize = 1 << 20;
type Bytes = Zeroizing<Vec<u8>>;

/// Recover the pre-encoding bytes of a successful result for the replay scanner.
pub(super) fn unencoded_result(value: &[u8], encoding: &str) -> Option<Bytes> {
    if encoding == "raw" {
        return None;
    }
    let encoding = if encoding == "hex-upper" {
        "hex"
    } else {
        encoding
    };
    primitives::decode(value, encoding).ok()
}

fn scan(scanner: &Scanner, bytes: &[u8]) -> Check<()> {
    if scanner.bytes(bytes) {
        Err("secret_leak")
    } else {
        Ok(())
    }
}

fn scan_operand(scanner: &Scanner, operand: &Operand) -> Check<()> {
    match operand {
        Operand::Data(bytes) => scan(scanner, bytes),
        Operand::Secret(name) => scan(scanner, name.as_bytes()),
        Operand::Node(_) => Ok(()),
    }
}

fn algorithm(state: &State, name: &str, kind: &str, capability: &str) -> Check<()> {
    if !state.manifest.requires.iter().any(|s| s == capability) {
        return Err("capability_undeclared");
    }
    if !Registry::values(kind).iter().any(|s| s == name) {
        return Err("crypto_algorithm");
    }
    Ok(())
}

#[derive(Clone, Copy, Default)]
struct Flow {
    sensitive: bool,
    has_data: bool,
}
struct Value {
    bytes: Bytes,
    flow: Flow,
}

#[derive(Default)]
struct Budget {
    bytes: usize,
    used: [bool; 16],
    used_secret: bool,
}

impl Budget {
    fn check_used(&self, count: usize) -> Check<()> {
        if self.used[..count].contains(&false) {
            Err("crypto_graph")
        } else {
            Ok(())
        }
    }

    fn operand<'a>(
        &mut self,
        op: &'a Operand,
        state: &'a State,
        nodes: &'a [Value],
    ) -> Check<(&'a [u8], Flow)> {
        let mut flow = Flow::default();
        let bytes: &[u8] = match op {
            Operand::Data(bytes) => {
                flow.has_data = !bytes.is_empty();
                bytes
            }
            Operand::Secret(name) => {
                self.used_secret = true;
                flow.sensitive = true;
                state.shared_secret(name)?
            }
            Operand::Node(i) => {
                let node = nodes.get(*i as usize).ok_or("crypto_graph")?;
                self.used[*i as usize] = true;
                flow = node.flow;
                &node.bytes
            }
        };
        self.bytes += bytes.len();
        if self.bytes > BYTE_LIMIT {
            return Err("crypto_graph");
        }
        Ok((bytes, flow))
    }

    fn join(
        &mut self,
        ops: &[Operand],
        state: &State,
        nodes: &[Value],
        encoding: bool,
    ) -> Check<Value> {
        let mut parts = Vec::with_capacity(ops.len());
        let mut flow = Flow::default();
        for op in ops {
            let (bytes, part) = self.operand(op, state, nodes)?;
            if encoding && part.sensitive && matches!(op, Operand::Node(_)) {
                return Err("crypto_secret");
            }
            parts.push(bytes);
            flow.sensitive |= part.sensitive;
            flow.has_data |= part.has_data;
        }
        Ok(Value {
            bytes: Zeroizing::new(parts.concat()),
            flow,
        })
    }
}

impl State {
    fn crypto_call<T>(&mut self, run: impl FnOnce(&mut Self) -> Check<T>) -> wasmtime::Result<T> {
        self.enter()?;
        if self.route {
            return self.fail("route_crypto_forbidden");
        }
        let result = run(self);
        self.checked()?;
        result.or_else(|code| self.fail(code))
    }

    /// Compute a result and whether it used a secret, or an `open` key and whether the
    /// key itself may never leave the host.
    fn graph(&self, nodes: &[Node], open: Option<(&str, &Operand)>) -> Check<(Bytes, bool)> {
        let key = open.map(|(_, key)| key);
        let mut operand_count = 0usize;
        for operand in nodes
            .iter()
            .flat_map(|n| n.operands.iter().chain(&n.key))
            .chain(key)
        {
            scan_operand(&self.scan, operand)?;
            operand_count += 1;
        }
        if let Some((alg, _)) = open {
            algorithm(self, alg, "aead", "crypto.aead-open@1")?;
        }
        if nodes.len() > 16 || operand_count > 64 {
            return Err("crypto_graph");
        }
        let mut budget = Budget::default();
        let mut values: Vec<Value> = Vec::with_capacity(nodes.len());
        let observer = self.replay.as_ref().filter(|r| r.recording());
        let mut derived = [false; 16];
        for (index, n) in nodes.iter().enumerate() {
            if let Some(observer) = observer {
                derived[index] = n.operands.iter().chain(&n.key).any(|op| match op {
                    Operand::Secret(_) => true,
                    Operand::Data(b) => observer.derived(b),
                    Operand::Node(i) => derived.get(*i as usize).copied().unwrap_or(false),
                });
            }
            self.step_active()?;
            let op = n.op.as_str();
            let alg = n.algorithm.as_str();
            match (op, n.key.is_some()) {
                ("digest", false) => algorithm(self, alg, "digest", "crypto.digest@1")?,
                ("hmac", true) => algorithm(self, alg, "hmac", "crypto.hmac@1")?,
                ("sign", true) => algorithm(self, alg, "rsa_sign", "crypto.rsa-sign@1")?,
                ("concat", false) if alg.is_empty() && n.encoding == "raw" => (),
                ("encode", false) if alg.is_empty() => (),
                ("decode", false) if alg.is_empty() => {
                    let [operand @ Operand::Secret(_)] = n.operands.as_slice() else {
                        return Err("crypto_graph");
                    };
                    let (text, flow) = budget.operand(operand, self, &values)?;
                    let bytes = primitives::decode(text, &n.encoding)?;
                    if let Some(observer) = observer {
                        observer.protect(&bytes)?;
                    }
                    values.push(Value { bytes, flow });
                    continue;
                }
                _ => return Err("crypto_graph"),
            }
            let mut input = budget.join(&n.operands, self, &values, op == "encode")?;
            let raw = match &n.key {
                None if op == "digest" => hash(alg, &input.bytes, None)?,
                None => input.bytes,
                Some(key) if op == "hmac" => {
                    let (key, key_flow) = budget.operand(key, self, &values)?;
                    // HMAC normalizes its key. Only message operands contribute data.
                    input.flow.sensitive |= key_flow.sensitive;
                    hash(alg, &input.bytes, Some(key))?
                }
                Some(key) => {
                    let name = match key {
                        Operand::Secret(name) => name,
                        Operand::Node(i) => {
                            let node = values.get(*i as usize).ok_or("crypto_graph")?;
                            return Err(if node.flow.sensitive {
                                "crypto_secret"
                            } else {
                                "crypto_key"
                            });
                        }
                        Operand::Data(_) => return Err("crypto_key"),
                    };
                    let key = self.private_keys.get(name).ok_or("crypto_key")?;
                    budget.used_secret = true;
                    input.flow.sensitive = true;
                    let (scheme, digest) = rsa_hash(alg, &input.bytes)?;
                    Zeroizing::new(
                        key.sign_with_rng(&mut getrandom::SysRng, scheme, &digest)
                            .map_err(|_| "host_service")?,
                    )
                }
            };
            let protected = observer.filter(|_| derived[index]);
            if let Some(r) = protected {
                r.protect(&raw)?;
            }
            let bytes = encode(raw, &n.encoding)?;
            if let Some(r) = protected {
                r.protect(&bytes)?;
            }
            // PKCS#1 v1.5 verification recovers the signed digest. Signing alone
            // cannot declassify a constant derived only from credentials.
            if matches!(op, "digest" | "hmac" | "sign") && input.flow.has_data {
                input.flow.sensitive = false;
            }
            values.push(Value {
                bytes,
                flow: input.flow,
            });
        }
        if let Some(key) = key {
            let (bytes, flow) = budget.operand(key, self, &values)?;
            budget.check_used(values.len())?;
            return Ok((Zeroizing::new(bytes.to_vec()), flow.sensitive));
        }
        let last = values.pop().ok_or("crypto_graph")?;
        if last.flow.sensitive {
            return Err("crypto_secret");
        }
        budget.check_used(values.len())?;
        scan(&self.scan, &last.bytes)?;
        Ok((last.bytes, budget.used_secret))
    }
}

impl Host for State {
    fn compute(&mut self, nodes: Vec<Node>) -> wasmtime::Result<Vec<u8>> {
        let (mut value, recorded) = self.crypto_call(|s| {
            let (value, secret) = s.graph(&nodes, None)?;
            if let Some(recorder) = &s.replay {
                recorder.observe_compute(&nodes, secret, &value);
            }
            let retain = secret
                && value.len() <= 16 << 10
                && value.len() + s.compute_results.iter().map(|r| r.len()).sum::<usize>()
                    <= BYTE_LIMIT;
            s.unretained_secret_result |= secret && !retain;
            let recorded = retain.then(|| value.clone());
            Ok((value, recorded))
        })?;
        self.compute_results.extend(recorded);
        Ok(std::mem::take(&mut *value))
    }

    fn verify(
        &mut self,
        alg: String,
        key: String,
        id: Option<String>,
        data: Vec<Operand>,
        signature: Vec<u8>,
    ) -> wasmtime::Result<bool> {
        self.crypto_call(|s| {
            if let Some(r) = &s.replay {
                r.inbound("rsa-sign", &signature)?;
            }
            for field in [&alg, &key].into_iter().chain(&id) {
                scan(&s.scan, field.as_bytes())?;
            }
            scan(&s.scan, &signature)?;
            for op in &data {
                scan_operand(&s.scan, op)?;
            }
            if data.len() > 64 {
                return Err("crypto_graph");
            }
            algorithm(s, &alg, "rsa_verify", "crypto.rsa-verify@1")?;
            let message = Budget::default().join(&data, s, &[], false)?;
            let (scheme, digest) = rsa_hash(&alg, &message.bytes)?;
            let keys = s.verification_keys(&key, id.as_deref())?;
            let verifies = |k: &rsa::PublicKey| {
                k.size() == signature.len() && k.verify(scheme.clone(), &digest, &signature).is_ok()
            };
            Ok(match id {
                Some(id) => keys.get(&id).is_some_and(verifies),
                None => keys.values().any(verifies),
            })
        })
    }

    fn equal(&mut self, a: Vec<u8>, b: Vec<u8>) -> wasmtime::Result<bool> {
        self.crypto_call(|s| {
            if let Some(r) = s.replay.as_ref().filter(|r| r.recording()) {
                if r.derived(&a) {
                    r.inbound("equal", &b)?;
                } else if r.derived(&b) {
                    r.inbound("equal", &a)?;
                }
            }
            scan(&s.scan, &a)?;
            scan(&s.scan, &b)?;
            Ok(bool::from(a.ct_eq(&b)))
        })
    }

    fn open(
        &mut self,
        alg: String,
        nodes: Vec<Node>,
        key: Operand,
        nonce: Vec<u8>,
        aad: Vec<u8>,
        sealed: Vec<u8>,
    ) -> wasmtime::Result<Result<Vec<u8>, String>> {
        let mut buffer = Zeroizing::new(sealed);
        let result = self.crypto_call(|s| {
            if let Some(r) = &s.replay {
                r.inbound("aead-seal", &buffer)?;
            }
            for field in [alg.as_bytes(), &nonce, &aad, &buffer] {
                scan(&s.scan, field)?;
            }
            let (bytes, sensitive) = s.graph(&nodes, Some((&alg, &key)))?;
            let cipher = match alg.as_str() {
                "aes-256-gcm" => &aead::AES_256_GCM,
                _ => return Err("crypto_algorithm"),
            };
            let k = aead::UnboundKey::new(cipher, &bytes).map_err(|_| "crypto_key")?;
            let failed = "open_failed";
            let nonce = aead::Nonce::try_assume_unique_for_key(&nonce).ok();
            if buffer.len() <= BYTE_LIMIT + cipher.tag_len()
                && let Some(nonce) = nonce
                && let Ok(plain) = aead::LessSafeKey::new(k).open_in_place(
                    nonce,
                    aead::Aad::from(&aad),
                    &mut buffer,
                )
            {
                scan(&s.scan, plain)?;
                return Ok(Ok((plain.len(), sensitive)));
            }
            scan(&s.scan, failed.as_bytes())?;
            Ok(Err(failed.to_owned()))
        })?;
        Ok(result.map(|(len, sensitive)| {
            self.opened_plaintext |= len != 0;
            // A plugin that can hold the key could have sealed this plaintext itself.
            if sensitive {
                self.observe(&buffer[..len]);
            }
            buffer[len..].zeroize();
            buffer.truncate(len);
            std::mem::take(&mut *buffer)
        }))
    }
}
