use super::{BYTE_LIMIT, Bytes, Check};
use base64::prelude::*;
use hmac::{Hmac, KeyInit, Mac};
use rsa::Pkcs1v15Sign;
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::{Zeroize, Zeroizing};

pub(in crate::abi::v4) fn encode(raw: Bytes, encoding: &str) -> Check<Bytes> {
    // A full base64 quantum maps three input bytes to four output bytes.
    let base64_limit = BYTE_LIMIT / 4 * 3;
    let encoded = match encoding {
        "raw" if raw.len() <= BYTE_LIMIT => return Ok(raw),
        "hex" | "hex-upper" if raw.len() <= BYTE_LIMIT / 2 => {
            let mut hex = crate::package::hex(&raw);
            if encoding == "hex-upper" {
                hex.make_ascii_uppercase();
            }
            hex.into_bytes()
        }
        "base64" if raw.len() <= base64_limit => BASE64_STANDARD.encode(&*raw).into_bytes(),
        "base64url" if raw.len() <= base64_limit => {
            BASE64_URL_SAFE_NO_PAD.encode(&*raw).into_bytes()
        }
        _ => return Err("crypto_graph"),
    };
    Ok(Zeroizing::new(encoded))
}

pub(super) fn decode(input: &[u8], encoding: &str) -> Check<Bytes> {
    let invalid = "crypto_decode";
    let mut out = Zeroizing::new(Vec::new());
    match encoding {
        "hex" => {
            let (pairs, remainder) = input.as_chunks::<2>();
            if !remainder.is_empty() {
                return Err(invalid);
            }
            out.reserve_exact(pairs.len());
            for &[hi, lo] in pairs {
                let high = char::from(hi).to_digit(16).ok_or(invalid)?;
                let low = char::from(lo).to_digit(16).ok_or(invalid)?;
                out.push((high * 16 + low) as u8);
            }
        }
        "base64" | "base64url" => {
            let engine = match (encoding, input.ends_with(b"=")) {
                ("base64", true) => BASE64_STANDARD,
                ("base64", false) => BASE64_STANDARD_NO_PAD,
                (_, true) => BASE64_URL_SAFE,
                (_, false) => BASE64_URL_SAFE_NO_PAD,
            };
            engine.decode_vec(input, &mut out).map_err(|_| invalid)?;
        }
        _ => return Err("crypto_graph"),
    }
    if out.is_empty() {
        return Err(invalid);
    }
    Ok(out)
}

pub(in crate::abi::v4) fn hash(name: &str, data: &[u8], key: Option<&[u8]>) -> Check<Bytes> {
    macro_rules! hash {
        ($d:ty) => {{
            let mut result = match key {
                None => <$d>::digest(data),
                Some(key) => {
                    let mut mac = Hmac::<$d>::new_from_slice(key).map_err(|_| "crypto_key")?;
                    mac.update(data);
                    mac.finalize().into_bytes()
                }
            };
            let bytes = Zeroizing::new(result.to_vec());
            result.as_mut_slice().zeroize();
            bytes
        }};
    }
    Ok(match name {
        "md5" => hash!(md5::Md5),
        "sha1" => hash!(sha1::Sha1),
        "sha256" => hash!(Sha256),
        "sha384" => hash!(Sha384),
        "sha512" => hash!(Sha512),
        _ => return Err("crypto_algorithm"),
    })
}

pub(super) fn rsa_hash(name: &str, data: &[u8]) -> Check<(Pkcs1v15Sign, Bytes)> {
    let (scheme, hash_name) = match name {
        "rsa-pkcs1-sha1" => (Pkcs1v15Sign::new::<sha1::Sha1>(), "sha1"),
        "rsa-pkcs1-sha256" => (Pkcs1v15Sign::new::<Sha256>(), "sha256"),
        "rsa-pkcs1-sha512" => (Pkcs1v15Sign::new::<Sha512>(), "sha512"),
        _ => return Err("crypto_algorithm"),
    };
    Ok((scheme, hash(hash_name, data, None)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_decode_vectors_and_faults() {
        for (format, text, expected) in [
            ("hex", "00fFAa", &[0, 255, 170][..]),
            ("hex", "aB", &[171]),
            ("base64", "Zg==", b"f"),
            ("base64", "Zg", b"f"),
            ("base64", "+/8=", &[251, 255]),
            ("base64", "+/8", &[251, 255]),
            ("base64url", "-_8=", &[251, 255]),
            ("base64url", "-_8", &[251, 255]),
            ("base64url", "Zm8=", b"fo"),
            ("base64url", "Zm8", b"fo"),
            ("base64", "Zm9v", b"foo"),
            ("base64url", "Zm9v", b"foo"),
        ] {
            assert!(decode(text.as_bytes(), format).unwrap().as_slice() == expected);
        }
        for format in ["hex", "base64", "base64url"] {
            for bad in [
                b"".as_slice(),
                b" ",
                b"\n",
                b"00 00",
                b"0011 ",
                b" 0011",
                b"0011\n",
                b"0011\r\n",
                b"00\t00",
                b"\xff\xff",
                b"00\0",
            ] {
                assert!(matches!(decode(bad, format), Err("crypto_decode")));
            }
        }
        for bad in ["a", "abc", "0x00", "+1", "0G", "00:00"] {
            assert!(matches!(
                decode(bad.as_bytes(), "hex"),
                Err("crypto_decode")
            ));
        }
        for enc in ["base64", "base64url"] {
            for bad in [
                "A", "AAAAA", "Zg=", "Zg===", "=Zg=", "Z=g=", "Zg==AA", "Zm9v=", "====", "Zh==",
                "Zh", "Zm9=", "Zm9",
            ] {
                assert!(matches!(decode(bad.as_bytes(), enc), Err("crypto_decode")));
            }
        }
        for (enc, bad) in [("base64", "-_8="), ("base64url", "+/8")] {
            assert!(matches!(decode(bad.as_bytes(), enc), Err("crypto_decode")));
        }
    }
}
