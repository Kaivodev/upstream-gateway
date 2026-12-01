use super::*;

struct Reference {
    bytes: Vec<u8>,
    uses_secret: bool,
    uses_data: bool, // literal dependency, including keys
    sensitive: bool,
    data_witness: bool,
}

fn encoded(bytes: &[u8], encoding: &str) -> Vec<u8> {
    match encoding {
        "raw" => bytes.to_vec(),
        "hex" => crate::package::hex(bytes).into_bytes(),
        "hex-upper" => crate::package::hex(bytes).to_ascii_uppercase().into_bytes(),
        "base64" => BASE64_STANDARD.encode(bytes).into_bytes(),
        "base64url" => BASE64_URL_SAFE_NO_PAD.encode(bytes).into_bytes(),
        _ => unreachable!(),
    }
}

// Check the canonical spelling independently of the host's padding-mode selection.
fn decoded(bytes: &[u8], encoding: &str) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(bytes).ok()?;
    if text.is_empty() {
        return None;
    }
    if encoding == "hex" {
        return (text.len().is_multiple_of(2) && text.bytes().all(|c| c.is_ascii_hexdigit()))
            .then(|| unhex(text));
    }
    let (no_pad, padded) = match encoding {
        "base64" => (BASE64_STANDARD_NO_PAD, BASE64_STANDARD),
        "base64url" => (BASE64_URL_SAFE_NO_PAD, BASE64_URL_SAFE),
        _ => return None,
    };
    let out = no_pad.decode(text.trim_end_matches('=')).ok()?;
    (!out.is_empty() && (text == no_pad.encode(&out) || text == padded.encode(&out))).then_some(out)
}

fn observable(last: &Node, output: Vec<u8>, key: &PrivateKey) -> Vec<u8> {
    if last.op != "sign" {
        return output;
    }
    let signature = match last.encoding.as_str() {
        "raw" => output,
        "hex-upper" => decoded(&output, "hex").unwrap(),
        enc => decoded(&output, enc).unwrap(),
    };
    let public = PublicKey::from(key);
    let representative =
        rsa::BoxedUint::from_be_slice(&signature, public.n_bits_precision()).unwrap();
    let block = rsa::hazmat::rsa_encrypt(&public, &representative)
        .unwrap()
        .to_be_bytes();
    let digest = block[block.len() - 32..].to_vec();
    public
        .pkcs1v15_verify_prehash::<Sha256>(&digest, &signature)
        .unwrap();
    digest
}

type Pair = [Vec<u8>; 2];

fn reference(
    graph: &[Node],
    secrets: &Pair,
    signer: &PrivateKey,
) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    let mut values: Vec<Reference> = vec![];
    let mut used = vec![false; graph.len()];
    let mut constants: Vec<_> = secrets
        .iter()
        .flat_map(|s| ENC.map(|e| encoded(s, e)))
        .collect();
    for n in graph {
        if n.op == "decode" && !matches!(n.operands.as_slice(), [Operand::Secret(_)]) {
            return None;
        }
        let mut reads_secret = false;
        let mut reads_data = false;
        let mut witness = false;
        let mut sensitive = false;
        let mut resolve = |op: &Operand, message: bool| -> Option<Vec<u8>> {
            let (bytes, secret, data, protected, evidence) = match op {
                Operand::Data(b) => (b.as_slice(), false, !b.is_empty(), false, !b.is_empty()),
                Operand::Secret(name) => (
                    secrets[usize::from(name == "second")].as_slice(),
                    true,
                    false,
                    true,
                    false,
                ),
                Operand::Node(i) => {
                    let i = *i as usize;
                    let v = &values[i];
                    used[i] = true;
                    if n.op == "encode" && v.sensitive {
                        return None;
                    }
                    (
                        v.bytes.as_slice(),
                        v.uses_secret,
                        v.uses_data,
                        v.sensitive,
                        v.data_witness,
                    )
                }
            };
            reads_secret |= secret;
            reads_data |= data;
            sensitive |= protected;
            witness |= message && evidence;
            Some(bytes.to_vec())
        };
        let mut input = vec![];
        for op in &n.operands {
            input.extend(resolve(op, true)?);
        }
        let key = match &n.key {
            Some(op) => Some(resolve(op, false)?),
            None => None,
        };
        let raw = match n.op.as_str() {
            "digest" => Sha256::digest(&input).to_vec(),
            "hmac" => {
                let alg = match n.algorithm.as_str() {
                    "sha256" => ring::hmac::HMAC_SHA256,
                    "sha512" => ring::hmac::HMAC_SHA512,
                    _ => unreachable!(),
                };
                ring::hmac::sign(&ring::hmac::Key::new(alg, &key.unwrap()), &input)
                    .as_ref()
                    .to_vec()
            }
            "sign" => signer.pkcs1v15_sign::<Sha256>(&input).unwrap(),
            "decode" => decoded(&input, &n.encoding)?,
            _ => input.clone(),
        };
        if matches!(n.op.as_str(), "digest" | "hmac" | "sign") {
            sensitive &= !witness;
        }
        if reads_secret && !reads_data {
            constants.extend(ENC.map(|e| encoded(&raw, e)));
        }
        let bytes = if n.op == "decode" {
            raw
        } else {
            encoded(&raw, &n.encoding)
        };
        values.push(Reference {
            bytes,
            uses_secret: reads_secret,
            uses_data: reads_data,
            sensitive,
            data_witness: witness,
        });
    }
    let last = values.pop().unwrap();
    (!last.sensitive && !used[..values.len()].contains(&false)).then_some((last.bytes, constants))
}

struct Draw(u64);
impl Draw {
    fn index(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
    fn data(&mut self) -> Vec<u8> {
        match self.index(9) {
            0 => vec![],
            1 => vec![0],
            2 => vec![0; 2 + self.index(6)],
            3 => b"text\0".to_vec(),
            4 => b"=".to_vec(),
            5 => vec![b"0123456789aAbBcCdDeEfF"[self.index(22)]],
            6 => vec![b"+/-_AQ09"[self.index(8)]],
            7 => vec![self.index(256) as u8; [63, 64, 65, 127, 128, 129][self.index(6)]],
            _ => (0..1 + self.index(8))
                .map(|_| self.index(256) as u8)
                .collect(),
        }
    }
    fn operand(&mut self, i: usize) -> Operand {
        match self.index(if i == 0 { 4 } else { 6 }) {
            0 | 1 => Operand::Data(self.data()),
            2 => secret("shared"),
            3 => secret("second"),
            _ => Operand::Node(self.index(i) as u32),
        }
    }
    fn graph(&mut self, sample: usize) -> Vec<Node> {
        let mut g: Vec<Node> = vec![];
        let len = 1 + self.index(7);
        for i in 0..len {
            let action = self.index(5);
            let enc = ENC[self.index(ENC.len())];
            let mut ops: Vec<_> = (0..self.index(4)).map(|_| self.operand(i)).collect();
            if sample.is_multiple_of(2) && i > 0 {
                ops.push(Operand::Node((i - 1) as u32));
            }
            let n = if sample.is_multiple_of(96) && i == len - 1 || sample % 256 == 1 && i == 0 {
                node("sign", RSA, Some(secret("sign")), ops, enc)
            } else {
                match action {
                    0 => concat(ops),
                    1 => node("encode", "", None, ops, enc),
                    2 => node("digest", "sha256", None, ops, enc),
                    3 => node(
                        "hmac",
                        if self.index(2) == 0 {
                            "sha256"
                        } else {
                            "sha512"
                        },
                        Some(self.operand(i)),
                        ops,
                        enc,
                    ),
                    _ => {
                        let format = ["hex", "base64", "base64url"][self.index(3)];
                        let arg = match self.index(5) {
                            0 => Operand::Data(encoded(&[self.index(256) as u8], format)),
                            1 if i > 0 => Operand::Node((i - 1) as u32),
                            _ => self.operand(i),
                        };
                        node("decode", "", None, vec![arg], format)
                    }
                }
            };
            g.push(n);
        }
        g
    }
}

const STD_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
// Profiles cover binary, hex, both base64 alphabets, noncanonical tails and padding.
fn credential(draw: &mut Draw, len: usize, kind: usize) -> Vec<u8> {
    let alphabet = match kind {
        1 => b"0123456789abcdefABCDEF".as_slice(),
        3 | 5 | 7 => URL_ALPHABET,
        _ => STD_ALPHABET,
    };
    let mut b: Vec<_> = (0..len)
        .map(|_| alphabet[draw.index(alphabet.len())])
        .collect();
    match kind {
        0 => {
            for v in &mut b {
                *v = draw.index(256) as u8;
            }
            b[0] = 0xff;
        }
        1 => (),
        _ => {
            b[0] = alphabet[63];
            let pads = if kind >= 6 && len.is_multiple_of(4) {
                1 + kind % 2
            } else {
                0
            };
            let end = len - pads;
            b[end..].fill(b'=');
            let low = match end % 4 {
                2 => 15,
                3 => 3,
                _ => 0,
            };
            let symbol = draw.index(64) & !low;
            b[end - 1] = alphabet[symbol | usize::from(matches!(kind, 4 | 5) && low != 0)];
            if matches!(kind, 4 | 5) && low == 0 {
                b[3] = b'=';
            }
        }
    }
    b
}
fn validity(bytes: &[u8]) -> [bool; 3] {
    ["hex", "base64", "base64url"].map(|e| decoded(bytes, e).is_some())
}
type Outcome = Result<Vec<u8>, &'static str>;

// Runner independently checks every leak fault against the scanner. A parse fault
// can vary with whole-credential validity, and a graph limit with actual lengths.
fn compare_faults(g: &[Node], a: &Pair, b: &Pair, first: &Outcome, other: &Outcome) {
    let left = first.as_ref().err().copied();
    let right = other.as_ref().err().copied();
    if left == right || [left, right].contains(&Some("secret_leak")) {
        return;
    }
    let mut length_changed = a.iter().zip(b).any(|(x, y)| x.len() != y.len());
    for n in g {
        if n.op == "decode"
            && let [Operand::Secret(name)] = n.operands.as_slice()
        {
            let i = usize::from(name == "second");
            let decoded_len = |x: &[u8]| decoded(x, &n.encoding).map(|v| v.len());
            match (decoded_len(&a[i]), decoded_len(&b[i])) {
                (Some(x), Some(y)) => length_changed |= x != y,
                (Some(_), None) | (None, Some(_))
                    if [left, right].contains(&Some("crypto_decode")) =>
                {
                    return;
                }
                _ => (),
            }
        }
    }
    assert!(
        length_changed && [left, right].contains(&Some("crypto_graph")),
        "credential contents changed the fault"
    );
}
struct Profile {
    base: Vec<u8>,
    changed: Vec<u8>,
}
fn profiles(draw: &mut Draw) -> Vec<Profile> {
    let mut all = vec![];
    for len in [16, 17, 18, 19, 63, 64, 65, 127, 128, 129] {
        for kind in 0..8 {
            let base = credential(draw, len, kind);
            let last = |v: &[u8]| v.iter().rev().find(|b| **b != b'=').copied();
            let mut changed = base.clone();
            // Some hex/base64 validity classes admit only one final alphabet character.
            for _ in 0..256 {
                let candidate = credential(draw, len, kind);
                if candidate != base && validity(&base) == validity(&candidate) {
                    changed = candidate;
                    if last(&base) != last(&changed) {
                        break;
                    }
                }
            }
            assert!(changed != base);
            all.push(Profile { base, changed });
        }
    }
    all
}

// Reuse prepared operations in batches of at most 128 real host calls.
struct Runner {
    state: State,
    env: Arc<Env>,
    calls: usize,
}
impl Runner {
    fn new(pair: &Pair, signer: &Arc<PrivateKey>) -> Self {
        let env = Arc::new(Env {
            shared: Zeroizing::new(pair[0].clone()),
            second: Some(Zeroizing::new(pair[1].clone())),
            private: Some(signer.clone()),
            ..Env::default()
        });
        let state = setup(env.clone());
        Self {
            state,
            env,
            calls: 0,
        }
    }
    fn run(&mut self, g: &[Node]) -> Outcome {
        if self.calls == 128 {
            self.state = setup(self.env.clone());
            self.calls = 0;
        }
        self.calls += 1;
        self.state.fault = None;
        let outcome = self
            .state
            .compute(g.to_vec())
            .map_err(|_| self.state.fault.expect("typed host fault"));
        if matches!(outcome, Err("secret_leak")) {
            let scan = &self.state.scan;
            let input_match = g
                .iter()
                .flat_map(|n| n.operands.iter().chain(&n.key))
                .any(|op| match op {
                    Operand::Data(b) => scan.bytes(b),
                    Operand::Secret(name) => scan.bytes(name.as_bytes()),
                    Operand::Node(_) => false,
                });
            if !input_match {
                let pair = [
                    self.env.shared.to_vec(),
                    self.env.second.as_ref().unwrap().to_vec(),
                ];
                assert!(
                    reference(g, &pair, self.env.private.as_ref().unwrap())
                        .is_some_and(|(out, _)| scan.bytes(&out)),
                    "secret_leak requires a content match"
                );
            }
        }
        outcome
    }
}

fn has_witness(g: &[Node], runner: &mut Runner, signer: &PrivateKey, expected: &[u8]) -> bool {
    for (index, node) in g.iter().enumerate() {
        for (slot, op) in node.operands.iter().chain(&node.key).enumerate() {
            let Operand::Data(bytes) = op else { continue };
            if bytes.is_empty() {
                continue;
            }
            let mut variants = vec![vec![]];
            if bytes.iter().any(|b| *b != 0) {
                variants.push(vec![0; bytes.len()]);
            }
            let mut appended = bytes.clone();
            appended.push(0);
            variants.push(appended);
            let mut replaced = bytes.clone();
            let last = replaced.last_mut().unwrap();
            *last = if last.is_ascii_hexdigit() && last.is_ascii_alphabetic() {
                *last ^ 0x20
            } else {
                *last ^ 1
            };
            variants.push(replaced);
            let mut trial = g.to_vec();
            if variants.into_iter().all(|v| {
                let n = &mut trial[index];
                let operand = if slot < n.operands.len() {
                    &mut n.operands[slot]
                } else {
                    n.key.as_mut().unwrap()
                };
                *operand = Operand::Data(v);
                match runner.run(&trial) {
                    Err(_) => true,
                    Ok(out) => observable(g.last().unwrap(), out, signer) != expected,
                }
            }) {
                return true;
            }
        }
    }
    false
}

fn graph_id(graph: &[Node]) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut h = DefaultHasher::new();
    for n in graph {
        (
            &n.op,
            &n.algorithm,
            &n.encoding,
            n.operands.len(),
            n.key.is_some(),
        )
            .hash(&mut h);
        for op in n.operands.iter().chain(&n.key) {
            std::mem::discriminant(op).hash(&mut h);
            match op {
                Operand::Data(b) => b.hash(&mut h),
                Operand::Secret(k) => k.hash(&mut h),
                Operand::Node(i) => i.hash(&mut h),
            }
        }
    }
    h.finish()
}

// A keyed SHA-256 counter supplies repeatable bytes for the synthetic RSA keys.
struct TestKeyRng {
    key: ring::hmac::Key,
    counter: u64,
}
impl rsa::rand_core::TryRng for TestKeyRng {
    type Error = std::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        rsa::rand_core::utils::next_word_via_fill(self)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        rsa::rand_core::utils::next_word_via_fill(self)
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        for block in out.chunks_mut(32) {
            let bytes = ring::hmac::sign(&self.key, &self.counter.to_le_bytes());
            block.copy_from_slice(&bytes.as_ref()[..block.len()]);
            self.counter += 1;
        }
        Ok(())
    }
}
impl rsa::rand_core::TryCryptoRng for TestKeyRng {}

#[test]
fn random_graphs_match_reference_and_secrets_cannot_be_the_only_observable_input() {
    let key = |seed: u8| {
        let mut rng = TestKeyRng {
            key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &[seed; 32]),
            counter: 0,
        };
        Arc::new(PrivateKey::new(&mut rng, 2048).unwrap())
    };
    let original = key(5);
    let alternate = key(19);
    let mut draw = Draw(0x27498c91e370b6f5);
    let all = profiles(&mut draw);
    let mut count = 0;
    let mut accepted = 0;
    let mut witnesses = 0;
    let mut signatures = 0;
    let mut stable_signatures = 0;
    let mut decodes = 0;
    let mut secret_intermediates = 0;
    let mut distinct = std::collections::HashSet::new();
    let mut key_sizes = [[false; 3]; 2];
    let mut four_byte_matches = 0;
    let mut fault_comparisons = 0;
    for (i, first) in all.iter().enumerate() {
        let second = &all[(i + 29) % all.len()];
        let sources = [first.base.clone(), second.base.clone()];
        let replacements = [first.changed.clone(), second.changed.clone()];
        let equivalent: Pair = std::array::from_fn(|j| {
            let b = &sources[j];
            all.iter()
                .filter(|p| {
                    p.base.len() == b.len() && validity(&p.base) == validity(b) && p.base != *b
                })
                .max_by_key(|p| usize::from(p.base.ends_with(b"=") != b.ends_with(b"=")))
                .map_or_else(|| replacements[j].clone(), |p| p.changed.clone())
        });
        for j in 0..2 {
            assert_eq!(
                (sources[j].len(), validity(&sources[j])),
                (equivalent[j].len(), validity(&equivalent[j]))
            );
        }
        let public_forms: Vec<_> = sources
            .iter()
            .flat_map(|b| ENC.map(|enc| encoded(b, enc)))
            .collect();
        let windows: std::collections::HashSet<[u8; 4]> = public_forms
            .iter()
            .flat_map(|form| form.windows(4).map(|w| w.try_into().unwrap()))
            .collect();
        let different_form: Pair = std::array::from_fn(|j| {
            all.iter()
                .find(|p| {
                    p.base.len() == sources[j].len() && validity(&p.base) != validity(&sources[j])
                })
                .map_or_else(|| equivalent[j].clone(), |p| p.base.clone())
        });
        let mut another = Runner::new(&different_form, &original);
        let mut base = Runner::new(&sources, &original);
        let mut changed = Runner::new(&replacements, &alternate);
        let peer_pair = [equivalent[0].clone(), sources[1].clone()];
        let second_pair = [sources[0].clone(), equivalent[1].clone()];
        let mut peer = Runner::new(&peer_pair, &original);
        let mut second_peer = Runner::new(&second_pair, &original);
        let mut decodable = vec![];
        for (j, name) in ["shared", "second"].into_iter().enumerate() {
            for format in ["hex", "base64", "base64url"] {
                if decoded(&sources[j], format).is_some() {
                    decodable.push((name, format));
                }
            }
        }
        let end = (i + 1) * 4096 / all.len();
        while count < end {
            let mut g = draw.graph(count);
            if count.is_multiple_of(8) && !decodable.is_empty() {
                let (name, format) = decodable[draw.index(decodable.len())];
                g[0] = node("decode", "", None, vec![secret(name)], format);
            }
            if !distinct.insert(graph_id(&g)) {
                continue;
            }
            count += 1;
            let a = base.run(&g);
            let b = changed.run(&g);
            compare_faults(&g, &sources, &replacements, &a, &b);
            fault_comparisons += 1;
            for (pair, runner) in [
                (&peer_pair, &mut peer),
                (&second_pair, &mut second_peer),
                (&different_form, &mut another),
            ] {
                compare_faults(&g, &sources, pair, &a, &runner.run(&g));
                fault_comparisons += 1;
            }
            for n in &g {
                if n.op == "hmac"
                    && let Some(Operand::Data(key)) = &n.key
                {
                    let family = usize::from(n.algorithm == "sha512");
                    let block = 64 << family;
                    for (j, size) in [block - 1, block, block + 1].into_iter().enumerate() {
                        key_sizes[family][j] |= key.len() == size;
                    }
                }
            }
            if matches!(a, Err("secret_leak")) {
                continue;
            }
            // The witness criterion judges the host alone, before any model of the rules.
            if let (Ok(out), Ok(other)) = (&a, &b) {
                let last = g.last().unwrap();
                let old = observable(last, out.clone(), &original);
                if old != observable(last, other.clone(), &alternate) {
                    assert!(
                        has_witness(&g, &mut base, &original, &old),
                        "no individual data witness"
                    );
                }
            }
            let Some((expected, constants)) = reference(&g, &sources, &original) else {
                assert!(a.is_err());
                continue;
            };
            let out = a.unwrap();
            assert!(out == expected && !constants.contains(&out));
            for form in &public_forms {
                assert!(memchr::memmem::find(&out, form).is_none());
            }
            four_byte_matches += out
                .windows(4)
                .filter(|w| windows.contains(<&[u8; 4]>::try_from(*w).unwrap()))
                .count();
            accepted += 1;
            secret_intermediates += usize::from(constants.len() > 2 * ENC.len());
            decodes += usize::from(g.iter().any(|n| n.op == "decode"));
            let last = g.last().unwrap();
            signatures += usize::from(last.op == "sign");
            let old = observable(last, out, &original);
            let alternate_bytes = match b {
                Ok(out) => out,
                Err("secret_leak") => reference(&g, &replacements, &alternate).unwrap().0,
                Err(code) => panic!("unexpected replacement fault {code}"),
            };
            let new = observable(last, alternate_bytes, &alternate);
            if old != new {
                assert!(
                    has_witness(&g, &mut base, &original, &old),
                    "no individual data witness"
                );
                witnesses += 1;
            } else {
                stable_signatures += usize::from(last.op == "sign");
            }
        }
    }
    assert_eq!(distinct.len(), 4096);
    assert!(key_sizes.iter().flatten().all(|hit| *hit));
    assert_eq!(fault_comparisons, 4 * count);
    assert!(
        accepted > 0
            && witnesses > 0
            && signatures > 0
            && stable_signatures > 0
            && decodes > 0
            && secret_intermediates > 0
    );
    eprintln!(
        "{count} distinct graphs, {accepted} accepted, {witnesses} data witnesses, {signatures} terminal signatures, {stable_signatures} stable recovered digests, {decodes} accepted with decode, {fault_comparisons} fault comparisons, {four_byte_matches} coincident four-byte matches"
    );
}
