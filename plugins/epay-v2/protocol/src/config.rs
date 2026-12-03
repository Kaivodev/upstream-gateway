use kaivo_upstream_sdk::types::Failure;

pub struct Config {
    pub(crate) pid: String,
    pub(crate) role: Role,
}

pub(crate) enum Role {
    Trade {
        product_name: String,
        api_method: String,
    },
    Verify,
}

fn invalid() -> Failure {
    Failure::Failed("config_invalid".into())
}

impl Config {
    /// Read only the keys declared by the verification role.
    pub fn query_from_lookup(
        mut lookup: impl FnMut(&str) -> Option<String>,
    ) -> Result<Self, Failure> {
        let pid = lookup("pid").ok_or_else(invalid)?;
        if pid.starts_with('0')
            || !pid.bytes().all(|b| b.is_ascii_digit())
            || pid.parse::<i64>().is_err()
        {
            return Err(invalid());
        }
        // The host resolves this base URL and enforces development/production egress.
        if !lookup("gateway").is_some_and(|url| valid_gateway(&url)) {
            return Err(invalid());
        }
        Ok(Self {
            pid,
            role: Role::Verify,
        })
    }

    pub fn from_lookup(mut lookup: impl FnMut(&str) -> Option<String>) -> Result<Self, Failure> {
        let mut config = Self::query_from_lookup(&mut lookup)?;
        let product_name = lookup("product_name").ok_or_else(invalid)?;
        let api_method = lookup("api_method").ok_or_else(invalid)?;
        if !(1..=127).contains(&product_name.len())
            || product_name.contains(['&', '='])
            || product_name
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
            || !matches!(api_method.as_str(), "jump" | "web")
        {
            return Err(invalid());
        }
        config.role = Role::Trade {
            product_name,
            api_method,
        };
        Ok(config)
    }
}

// Match the host's base URL grammar. Scheme approval and host membership belong to the host.
fn valid_gateway(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = match authority.split_once(':') {
        None => authority,
        Some((host, port))
            if port.bytes().all(|c| c.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|n| n > 0) =>
        {
            host
        }
        _ => return false,
    };
    url.len() <= 2048
        && host.len() <= 253
        && host.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
        && path.split('/').all(|segment| {
            let mut bytes = segment.bytes();
            while let Some(b) = bytes.next() {
                if b == b'%' {
                    if !(0..2).all(|_| bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())) {
                        return false;
                    }
                } else if !b.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@".contains(&b) {
                    return false;
                }
            }
            !matches!(segment, "." | "..")
        })
}
