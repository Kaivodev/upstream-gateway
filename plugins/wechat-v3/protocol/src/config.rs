use kaivo_upstream_sdk::types::Failure;

#[derive(Clone, Copy)]
pub enum Role {
    Trade,
    Verify,
}

pub struct Config {
    pub(crate) http_gateway: bool,
    pub(crate) mchid: String,
    pub(crate) appid: String,
    pub(crate) serial: String,
    pub(crate) signing_key: &'static str,
    pub(crate) product_name: Option<String>,
}

impl Config {
    pub fn from_lookup(
        role: Role,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, Failure> {
        let invalid = || Failure::Failed("config_invalid".into());
        let field = |name, max| {
            lookup(name)
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= max
                        && !s
                            .chars()
                            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                })
                .ok_or_else(invalid)
        };

        // A path prefix would change the RequestURI after signing. Egress policy is host-owned.
        let gateway = field("gateway", 2048)?;
        if !gateway_origin(&gateway) {
            return Err(invalid());
        }
        let mchid = field("mchid", 32)?;
        if !mchid.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        let appid = field("appid", 64)?;
        let (serial_name, signing_key, product_name) = match role {
            Role::Trade => (
                "merchant_serial_no",
                "merchant_private_key",
                Some(field("product_name", 127)?),
            ),
            Role::Verify => ("query_serial_no", "query_private_key", None),
        };
        let serial = field(serial_name, 64)?;
        if !serial
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\' | b','))
        {
            return Err(invalid());
        }
        Ok(Self {
            http_gateway: gateway.starts_with("http://"),
            mchid,
            appid,
            serial,
            signing_key,
            product_name,
        })
    }
}

fn gateway_origin(url: &str) -> bool {
    let Some(authority) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    let host = match authority.split_once(':') {
        Some((host, port))
            if port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|n| n != 0) =>
        {
            host
        }
        Some(_) => return false,
        None => authority,
    };
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
