use super::*;
use rsa::{
    PrivateKey,
    pkcs8::{EncodePublicKey, LineEnding},
};
use serde::Deserialize;
use zeroize::Zeroizing;

#[derive(Clone, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum Spec {
    Shared { format: Format, bytes: usize },
    Set { ids: Vec<String> },
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Format {
    Alnum,
    Hex,
    Base64,
}

impl Format {
    pub(super) fn decode(self, text: &[u8], size: usize) -> Result<Bytes> {
        let mut bytes = Zeroizing::new(Vec::new());
        match self {
            Self::Hex => {
                let (pairs, tail) = text.as_chunks::<2>();
                ensure!(tail.is_empty(), "invalid slot hex");
                for &[a, b] in pairs {
                    let digit = |c: u8| char::from(c).to_digit(16).context("invalid slot hex");
                    bytes.push((16 * digit(a)? + digit(b)?) as u8);
                }
            }
            Self::Base64 => BASE64_STANDARD.decode_vec(text, &mut bytes)?,
            Self::Alnum => bail!("invalid slot decode"),
        }
        ensure!(bytes.len() == size, "decoded credential length mismatch");
        Ok(bytes)
    }
    pub(super) fn size(self, bytes: usize) -> usize {
        match self {
            Self::Alnum => bytes,
            Self::Hex => bytes.saturating_mul(2),
            Self::Base64 => bytes.div_ceil(3).saturating_mul(4),
        }
    }
}

pub(super) type Specs = BTreeMap<String, Spec>;
pub(super) fn shared(spec: Option<&Spec>) -> (Format, usize) {
    match spec {
        Some(Spec::Shared { format, bytes }) => (*format, *bytes),
        _ => (Format::Alnum, 32),
    }
}
pub(super) fn ids(spec: Option<&Spec>) -> Vec<String> {
    match spec {
        Some(Spec::Set { ids }) => ids.clone(),
        _ => vec!["default".into()],
    }
}
pub(super) fn validate(m: &Manifest, specs: &Specs) -> Result<()> {
    for (name, spec) in specs {
        match (m.credentials.get(name).map(String::as_str), spec) {
            (Some("shared"), Spec::Shared { bytes, format }) => {
                let len = format.size(*bytes);
                ensure!(
                    (16..=16384).contains(&len),
                    "invalid encoded credential size"
                );
            }
            (Some("rsa-public-set"), Spec::Set { ids }) => {
                ensure!(
                    (1..=4).contains(&ids.len())
                        && ids.iter().collect::<BTreeSet<_>>().len() == ids.len()
                        && ids.iter().all(|s| (1..=128).contains(&s.len())
                            && s.bytes().all(|b| b.is_ascii_graphic())),
                    "invalid key ids"
                );
            }
            _ => bail!("credential specification disagrees with manifest"),
        }
    }
    Ok(())
}
type Bytes = Zeroizing<Vec<u8>>;
#[derive(Default)]
pub(super) struct RunKeys {
    shared: BTreeMap<(String, Format, usize), Bytes>,
    rsa: BTreeMap<(String, String), Arc<PrivateKey>>,
}
#[derive(Default)]
pub(super) struct Keys {
    pub secrets: BTreeMap<String, Bytes>,
    pub decoded: BTreeMap<String, Bytes>,
    pub private: BTreeMap<String, Arc<PrivateKey>>,
    pub public: BTreeMap<String, String>,
    pub signers: BTreeMap<(String, String), Arc<PrivateKey>>,
}

fn generate(format: Format, size: usize) -> Result<Bytes> {
    let mut bytes = Zeroizing::new(vec![0; size]);
    let fill =
        |b: &mut [u8]| getrandom::fill(b).map_err(|_| anyhow::anyhow!("entropy unavailable"));
    fill(&mut bytes)?;
    Ok(match format {
        Format::Alnum => {
            const ALPHABET: &[u8] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
            for b in bytes.iter_mut() {
                while *b >= 248 {
                    fill(std::slice::from_mut(b))?;
                }
                *b = ALPHABET[(*b % 62) as usize];
            }
            bytes
        }
        Format::Hex => Zeroizing::new(hex(&bytes).into_bytes()),
        Format::Base64 => Zeroizing::new(BASE64_STANDARD.encode(&bytes).into_bytes()),
    })
}

impl RunKeys {
    pub fn case(&mut self, m: &Manifest, specs: &Specs) -> Result<Keys> {
        let mut keys = Keys::default();
        for (name, kind) in &m.credentials {
            if kind == "shared" {
                let (format, size) = shared(specs.get(name));
                let entry = self.shared.entry((name.clone(), format, size));
                let bytes = match entry {
                    std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                    std::collections::btree_map::Entry::Vacant(e) => {
                        e.insert(generate(format, size)?)
                    }
                };
                keys.secrets.insert(name.clone(), bytes.clone());
                continue;
            }
            let set = kind == "rsa-public-set";
            let mut pems = BTreeMap::new();
            for id in if set {
                ids(specs.get(name))
            } else {
                vec![String::new()]
            } {
                let selector = (name.clone(), id.clone());
                let key = match self.rsa.entry(selector.clone()) {
                    std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                    std::collections::btree_map::Entry::Vacant(e) => {
                        e.insert(Arc::new(PrivateKey::new(&mut getrandom::SysRng, 2048)?))
                    }
                };
                if kind == "rsa-private" {
                    keys.private.insert(name.clone(), key.clone());
                } else {
                    pems.insert(id, key.to_public_key().to_public_key_pem(LineEnding::LF)?);
                    keys.signers.insert(selector, key.clone());
                }
            }
            if !pems.is_empty() {
                let pem = if set {
                    String::from_utf8(canonical(&json!(pems)))?
                } else {
                    pems.remove("").unwrap()
                };
                keys.public.insert(name.clone(), pem);
            }
        }
        Ok(keys)
    }
}
