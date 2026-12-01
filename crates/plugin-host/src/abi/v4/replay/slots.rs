//! Independent upstream computations. Slots never call the host graph evaluator.
use super::{
    keys::{Keys, Specs},
    *,
};
use hmac::{Hmac, KeyInit, Mac};
use ring::aead;
use serde::Deserialize;
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

#[derive(Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Part {
    Data(String),
    Secret(String),
    Slot(usize),
}
#[derive(Clone, Deserialize)]
#[serde(tag = "op", deny_unknown_fields, rename_all = "kebab-case")]
pub(super) enum Slot {
    Digest {
        algorithm: String,
        parts: Vec<Part>,
        encoding: Encoding,
    },
    Hmac {
        algorithm: String,
        key: Part,
        parts: Vec<Part>,
        encoding: Encoding,
    },
    RsaSign {
        algorithm: String,
        credential: String,
        key_id: Option<String>,
        parts: Vec<Part>,
        encoding: Encoding,
    },
    AeadSeal {
        algorithm: String,
        key: Part,
        nonce: String,
        aad: String,
        parts: Vec<Part>,
        encoding: Encoding,
    },
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Encoding {
    Raw,
    Hex,
    HexUpper,
    Base64,
    Base64url,
}

impl Slot {
    fn fields(&self) -> (&str, &str, &[Part], Encoding) {
        match self {
            Self::Digest {
                algorithm,
                parts,
                encoding,
            } => ("digest", algorithm, parts, *encoding),
            Self::Hmac {
                algorithm,
                parts,
                encoding,
                ..
            } => ("hmac", algorithm, parts, *encoding),
            Self::RsaSign {
                algorithm,
                parts,
                encoding,
                ..
            } => ("rsa_sign", algorithm, parts, *encoding),
            Self::AeadSeal {
                algorithm,
                parts,
                encoding,
                ..
            } => ("aead", algorithm, parts, *encoding),
        }
    }
    pub fn raw(&self) -> bool {
        matches!(self.fields().3, Encoding::Raw)
    }
    pub fn fixed(&self, earlier: &[bool]) -> bool {
        let public = |p: &Part| match p {
            Part::Data(_) => true,
            Part::Secret(_) => false,
            Part::Slot(i) => earlier[*i],
        };
        let key_known = match self {
            Self::RsaSign { .. } => false,
            Self::Hmac { key, .. } | Self::AeadSeal { key, .. } => public(key),
            Self::Digest { .. } => true,
        };
        key_known && self.fields().2.iter().all(public)
    }
    pub fn validate(
        &self,
        m: &Manifest,
        specs: &Specs,
        prev: &[usize],
        used: &mut [bool],
    ) -> Result<usize> {
        let (kind, alg, parts, encoding) = self.fields();
        ensure!(
            plugin_package::Registry::values(kind)
                .iter()
                .any(|a| a == alg),
            "invalid slot algorithm"
        );
        let mut len = |part: &Part| -> Result<usize> {
            match part {
                Part::Slot(i) => {
                    let n = prev.get(*i).context("slot reference must precede use")?;
                    used[*i] = true;
                    Ok(*n)
                }
                Part::Secret(name) => {
                    ensure!(
                        m.credentials.get(name).is_some_and(|k| k == "shared"),
                        "unknown slot secret"
                    );
                    let (format, n) = keys::shared(specs.get(name));
                    Ok(format.size(n))
                }
                Part::Data(s) => Ok(BASE64_STANDARD.decode(s)?.len()),
            }
        };
        let mut total = 0;
        for p in parts {
            total += len(p)?;
            ensure!(total <= super::SLOT_BYTES, "slot input limit");
        }
        let n = match self {
            Self::RsaSign {
                credential, key_id, ..
            } => {
                ensure!(
                    match (m.credentials.get(credential).map(String::as_str), key_id) {
                        (Some("rsa-public"), None) => true,
                        (Some("rsa-public-set"), Some(id)) =>
                            keys::ids(specs.get(credential)).contains(id),
                        _ => false,
                    },
                    "invalid slot signer"
                );
                256
            }
            Self::AeadSeal {
                key, nonce, aad, ..
            } => {
                ensure!(
                    len(key)? == 32 && BASE64_STANDARD.decode(nonce)?.len() == 12,
                    "invalid AES key or nonce length"
                );
                BASE64_STANDARD.decode(aad)?;
                total + 16
            }
            _ => {
                if let Self::Hmac { key, .. } = self {
                    len(key)?;
                }
                match alg {
                    "md5" => 16,
                    "sha1" => 20,
                    "sha256" => 32,
                    "sha384" => 48,
                    _ => 64,
                }
            }
        };
        Ok(match encoding {
            Encoding::Raw => n,
            Encoding::Hex | Encoding::HexUpper => 2 * n,
            Encoding::Base64 => 4 * n.div_ceil(3),
            Encoding::Base64url => (n * 4).div_ceil(3),
        })
    }
    pub fn compute(&self, keys: &Keys, prev: &[Zeroizing<Vec<u8>>]) -> Result<Zeroizing<Vec<u8>>> {
        let resolve = |p: &Part| -> Result<Zeroizing<Vec<u8>>> {
            Ok(match p {
                Part::Data(s) => Zeroizing::new(BASE64_STANDARD.decode(s)?),
                Part::Slot(i) => prev[*i].clone(),
                Part::Secret(n) => keys.secrets[n].clone(),
            })
        };
        let (_, alg, parts, encoding) = self.fields();
        let mut msg = Zeroizing::new(Vec::new());
        for p in parts {
            msg.extend_from_slice(&resolve(p)?);
        }
        let raw = match self {
            Self::RsaSign {
                credential, key_id, ..
            } => {
                let key = &keys.signers[&(credential.clone(), key_id.clone().unwrap_or_default())];
                match alg {
                    "rsa-pkcs1-sha1" => key.pkcs1v15_sign::<sha1::Sha1>(&msg)?,
                    "rsa-pkcs1-sha256" => key.pkcs1v15_sign::<Sha256>(&msg)?,
                    _ => key.pkcs1v15_sign::<Sha512>(&msg)?,
                }
            }
            Self::AeadSeal {
                key, nonce, aad, ..
            } => {
                let key = aead::UnboundKey::new(&aead::AES_256_GCM, &resolve(key)?)
                    .map_err(|_| anyhow::anyhow!("invalid AES key"))?;
                let nonce = aead::Nonce::try_assume_unique_for_key(&BASE64_STANDARD.decode(nonce)?)
                    .map_err(|_| anyhow::anyhow!("invalid nonce"))?;
                aead::LessSafeKey::new(key)
                    .seal_in_place_append_tag(
                        nonce,
                        aead::Aad::from(BASE64_STANDARD.decode(aad)?),
                        &mut *msg,
                    )
                    .map_err(|_| anyhow::anyhow!("seal failed"))?;
                std::mem::take(&mut *msg)
            }
            other => {
                let key = if let Self::Hmac { key, .. } = other {
                    Some(resolve(key)?)
                } else {
                    None
                };
                macro_rules! hash {
                    ($d:ty) => {
                        if let Some(k) = key {
                            let mut mac = Hmac::<$d>::new_from_slice(&k)?;
                            mac.update(&msg);
                            mac.finalize().into_bytes().to_vec()
                        } else {
                            <$d>::digest(&*msg).to_vec()
                        }
                    };
                }
                match alg {
                    "md5" => hash!(md5::Md5),
                    "sha1" => hash!(sha1::Sha1),
                    "sha256" => hash!(Sha256),
                    "sha384" => hash!(Sha384),
                    _ => hash!(Sha512),
                }
            }
        };
        let raw = Zeroizing::new(raw);
        Ok(match encoding {
            Encoding::Raw => raw,
            Encoding::Hex => Zeroizing::new(hex(&raw).into_bytes()),
            Encoding::HexUpper => Zeroizing::new(hex(&raw).to_ascii_uppercase().into_bytes()),
            Encoding::Base64 => Zeroizing::new(BASE64_STANDARD.encode(&raw).into_bytes()),
            Encoding::Base64url => Zeroizing::new(BASE64_URL_SAFE_NO_PAD.encode(&raw).into_bytes()),
        })
    }
}
