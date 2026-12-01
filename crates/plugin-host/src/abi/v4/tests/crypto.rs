use super::*;
use crate::abi::v4::{
    common::kaivo::crypto::crypto::{Host as _, Node, Operand},
    runtime::Host as _,
};
use base64::prelude::*;
use rsa::{
    PrivateKey, PublicKey,
    pkcs8::{EncodePublicKey, LineEnding},
    traits::PublicKeyParts,
};
use sha2::{Digest, Sha256};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

mod boundary;
mod decode;
mod graphs;
mod keys;
mod property;

const LIMIT: usize = 1 << 20;
const CAPS: [&str; 5] = [
    "crypto.digest@1",
    "crypto.hmac@1",
    "crypto.rsa-sign@1",
    "crypto.rsa-verify@1",
    "crypto.aead-open@1",
];
const RSA: &str = "rsa-pkcs1-sha256";
const AES: &str = "aes-256-gcm";
const ENC: [&str; 5] = ["raw", "hex", "hex-upper", "base64", "base64url"];

fn random(len: usize) -> Vec<u8> {
    let mut b = vec![0; len];
    getrandom::fill(&mut b).unwrap();
    b
}
fn test_key() -> Arc<PrivateKey> {
    static KEY: OnceLock<Arc<PrivateKey>> = OnceLock::new();
    KEY.get_or_init(|| Arc::new(PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap()))
        .clone()
}
struct Env {
    shared: Zeroizing<Vec<u8>>,
    second: Option<Zeroizing<Vec<u8>>>,
    private: Option<Arc<PrivateKey>>,
    pem: String,
    reads: AtomicUsize,
    logs: Mutex<Vec<Value>>,
    mode: String,
}
impl Default for Env {
    fn default() -> Self {
        Self {
            shared: Zeroizing::new(random(32)),
            second: None,
            private: None,
            pem: String::new(),
            reads: AtomicUsize::new(0),
            logs: Mutex::new(vec![]),
            mode: "ok".into(),
        }
    }
}
impl Env {
    fn rsa() -> Self {
        let key = test_key();
        Self {
            pem: PublicKey::from(&*key)
                .to_public_key_pem(LineEnding::LF)
                .unwrap(),
            private: Some(key),
            ..Self::default()
        }
    }
}
impl Environment for Env {
    fn secret(&self, name: &str, _: &Cancellation) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        match name {
            "shared" => Ok(self.shared.clone()),
            "second" => Ok(self
                .second
                .as_ref()
                .expect("second credential declared")
                .clone()),
            _ => anyhow::bail!("unknown test credential"),
        }
    }
    fn private_key(&self, _: &str, _: &Cancellation) -> Option<Arc<PrivateKey>> {
        self.private.clone()
    }
    fn public_key_pem(
        &self,
        _: &str,
        deadline: Instant,
        cancel: &Cancellation,
    ) -> anyhow::Result<String> {
        assert_eq!(cancel.deadline, Some(deadline));
        self.reads.fetch_add(1, Ordering::Relaxed);
        Ok(self.pem.clone())
    }
    fn config(&self, _: &Cancellation) -> BTreeMap<String, String> {
        BTreeMap::from([("mode".into(), self.mode.clone())])
    }
    fn log(&self, event: &Value) {
        self.logs.lock().unwrap().push(event.clone());
    }
}
fn unprepared(env: Arc<Env>) -> State {
    let (_, loaded) = shared("verification");
    let mut s = State::new(loaded, env.clone(), Default::default(), &[]);
    s.manifest = Arc::new(manifest("verification", QUERIES, "standard"));
    let m = Arc::get_mut(&mut s.manifest).unwrap();
    m.requires = CAPS.map(str::to_owned).to_vec();
    m.credentials = [
        ("shared", "shared"),
        ("verify", "rsa-public"),
        ("set", "rsa-public-set"),
    ]
    .map(|(k, v)| (k.into(), v.into()))
    .into();
    if env.second.is_some() {
        m.credentials.insert("second".into(), "shared".into());
    }
    if env.private.is_some() {
        m.credentials.insert("sign".into(), "rsa-private".into());
    }
    s
}
fn setup(env: Arc<Env>) -> State {
    let mut s = unprepared(env);
    s.prepare(false).unwrap();
    s.deadline = Instant::now() + Duration::from_secs(3600);
    s
}
fn fresh() -> State {
    setup(Arc::new(Env::default()))
}
fn node(op: &str, alg: &str, key: Option<Operand>, operands: Vec<Operand>, enc: &str) -> Node {
    Node {
        op: op.into(),
        algorithm: alg.into(),
        key,
        operands,
        encoding: enc.into(),
    }
}
fn data(b: &[u8]) -> Operand {
    Operand::Data(b.to_vec())
}
fn secret(name: &str) -> Operand {
    Operand::Secret(name.into())
}
fn digest(ops: Vec<Operand>) -> Node {
    node("digest", "sha256", None, ops, "raw")
}
fn concat(ops: Vec<Operand>) -> Node {
    node("concat", "", None, ops, "raw")
}
fn signed(ops: Vec<Operand>) -> Node {
    node("sign", RSA, Some(secret("sign")), ops, "raw")
}
fn fault<T>(s: &mut State, result: wasmtime::Result<T>, expected: &str) {
    assert!(result.is_err());
    assert_eq!(result.err().unwrap().to_string(), expected);
    assert_eq!(s.fault, Some(expected));
}
fn graph_fault(s: &mut State, nodes: Vec<Node>, code: &str) {
    let result = s.compute(nodes);
    fault(s, result, code);
}
fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn published_digests_macs_and_encodings() {
    let mut s = fresh();
    // RFC 1321 and the FIPS 180 "abc" examples.
    for (alg, hex) in [
        ("md5", "900150983cd24fb0d6963f7d28e17f72"),
        ("sha1", "a9993e364706816aba3e25717850c26c9cd0d89d"),
        (
            "sha256",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            "sha384",
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        ),
        (
            "sha512",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
    ] {
        assert!(
            s.compute(vec![node(
                "digest",
                alg,
                None,
                vec![data(b"a"), data(b"bc")],
                "hex"
            )])
            .unwrap()
                == hex.as_bytes()
        );
    }
    // RFC 2202 and RFC 4231, test case 1.
    for (alg, hex) in [
        ("md5", "9294727a3638bb1c13f48ef8158bfc9d"),
        ("sha1", "b617318655057264e28bc0b6fb378c8ef146be00"),
        (
            "sha256",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            "sha384",
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
        ),
        (
            "sha512",
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        ),
    ] {
        let key = vec![0x0b; if alg == "md5" { 16 } else { 20 }];
        assert!(
            s.compute(vec![node(
                "hmac",
                alg,
                Some(data(&key)),
                vec![data(b"Hi There")],
                "hex"
            )])
            .unwrap()
                == hex.as_bytes()
        );
    }
    // RFC 4648 sections 4, 5 and 10. Include alphabet positions 62 and 63.
    for (bytes, expected) in [
        (&b"fo"[..], [&b"fo"[..], b"666f", b"666F", b"Zm8=", b"Zm8"]),
        (
            &[0xfb, 0xff],
            [&[0xfb, 0xff][..], b"fbff", b"FBFF", b"+/8=", b"-_8"],
        ),
    ] {
        for (enc, out) in ENC.into_iter().zip(expected) {
            assert!(
                s.compute(vec![node("encode", "", None, vec![data(bytes)], enc)])
                    .unwrap()
                    == out
            );
        }
    }
    assert!(s.compute_results.is_empty());
}

#[test]
fn protocol_compositions_and_replay_order() {
    use hmac::{Hmac, KeyInit, Mac};
    let env = Arc::new(Env::rsa());
    let mut s = setup(env.clone());
    let key = &env.shared;
    let params = b"a=1&b=2";
    let upper = s
        .compute(vec![node(
            "digest",
            "md5",
            None,
            vec![data(params), data(b"&key="), secret("shared")],
            "hex-upper",
        )])
        .unwrap();
    assert!(
        upper
            == crate::package::hex(&md5::Md5::digest([&params[..], b"&key=", key].concat()))
                .to_ascii_uppercase()
                .as_bytes()
    );
    let md = node("digest", "md5", None, vec![secret("shared")], "hex");
    let body = b"body";
    let digest = s
        .compute(vec![md.clone(), digest(vec![Operand::Node(0), data(body)])])
        .unwrap();
    assert!(
        digest
            == Sha256::digest(
                [crate::package::hex(&md5::Md5::digest(key)).as_bytes(), body].concat()
            )
            .as_slice()
    );
    let mac = s
        .compute(vec![
            md,
            node(
                "hmac",
                "sha256",
                Some(secret("shared")),
                vec![Operand::Node(0), data(body)],
                "raw",
            ),
        ])
        .unwrap();
    let mut expected = Hmac::<Sha256>::new_from_slice(key).unwrap();
    expected.update(crate::package::hex(&md5::Md5::digest(key)).as_bytes());
    expected.update(body);
    assert!(mac == expected.finalize().into_bytes().as_slice());
    let signature = s.compute(vec![signed(vec![data(params)])]).unwrap();
    PublicKey::from(&**env.private.as_ref().unwrap())
        .pkcs1v15_verify::<Sha256>(params, &signature)
        .unwrap();
    assert!(s.equal(vec![], vec![]).unwrap());
    assert!(s.equal(vec![1, 2], vec![1, 2]).unwrap());
    assert!(!s.equal(vec![1, 2], vec![1, 3]).unwrap());
    assert!(!s.equal(vec![], vec![0]).unwrap());
    assert!(
        s.compute_results
            .iter()
            .map(|b| b.as_slice())
            .eq([upper, digest, mac, signature].iter().map(Vec::as_slice))
    );
}

#[test]
fn actual_v3_sign_agrees_for_random_parts_and_keys() {
    use crate::abi::v3::{
        imports::{Host as _, Part},
        state::State as Old,
    };
    let base = &generations::latest_packages()["sim_form_md5"].0.manifest;
    for _ in 0..3 {
        let env = Arc::new(Env {
            private: Some(Arc::new(
                PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap(),
            )),
            ..Env::default()
        });
        let mut manifest = base.clone();
        manifest.config.clear();
        manifest.config.insert(
            "mode".into(),
            crate::package::Field {
                r#type: "string".into(),
                required: false,
            },
        );
        manifest.secrets = [
            ("shared".into(), "shared".into()),
            ("sign".into(), "rsa-private".into()),
        ]
        .into();
        let mut old = Old::new(
            Arc::new(manifest),
            env.clone(),
            Default::default(),
            "query_payment",
        );
        old.prepare().unwrap();
        old.deadline = Instant::now() + Duration::from_secs(60);
        let mut s = setup(env);
        for count in 0..10 {
            let mut parts: Vec<_> = (0..count)
                .map(|_| {
                    if getrandom::u32().unwrap().is_multiple_of(3) {
                        secret("shared")
                    } else {
                        Operand::Data(random((getrandom::u32().unwrap() % 97) as usize))
                    }
                })
                .collect();
            if count == 0 {
                parts = vec![secret("shared"), data(b""), secret("shared")];
            }
            let has_data = parts
                .iter()
                .any(|p| matches!(p,Operand::Data(b) if !b.is_empty()));
            let has_secret = parts.iter().any(|p| matches!(p, Operand::Secret(_)));
            for (alg, op, hash, key, enc) in [
                ("md5", "digest", "md5", None, "hex"),
                ("sha1", "digest", "sha1", None, "hex"),
                ("sha256", "digest", "sha256", None, "hex"),
                ("hmac-sha256", "hmac", "sha256", Some("shared"), "hex"),
                ("rsa-sha256", "sign", RSA, Some("sign"), "base64"),
            ] {
                let v3 = parts
                    .iter()
                    .map(|p| match p {
                        Operand::Data(b) => Part::Data(b.clone()),
                        Operand::Secret(n) => Part::Secret(n.clone()),
                        _ => unreachable!(),
                    })
                    .collect();
                let expected = old.sign(alg.into(), key.map(str::to_owned), v3).unwrap();
                let actual = s.compute(vec![node(op, hash, key.map(secret), parts.clone(), enc)]);
                if !has_data && (has_secret || key.is_some()) {
                    fault(&mut s, actual, "crypto_secret");
                } else {
                    assert!(actual.unwrap() == expected.as_bytes());
                }
            }
        }
    }
}
