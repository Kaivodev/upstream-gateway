use kaivo_upstream_sdk::types::Failure;

#[derive(Clone, Copy)]
pub enum Role {
    Trade,
    Verify,
}

pub(crate) enum App {
    Trade { mode: CreateMode, subject: String },
    Verify { query_app_id: String },
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CreateMode {
    Page,
    Precreate,
}

pub struct Config {
    pub(crate) gateway: String,
    pub(crate) trade_id: String,
    pub(crate) seller_id: String,
    pub(crate) app: App,
    pub(crate) serials: Option<(String, String)>,
    pub(crate) margin: i64,
}

fn invalid() -> Failure {
    Failure::Failed("config_invalid".into())
}

fn valid_gateway(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = if let Some((host, port)) = authority.split_once(':') {
        if !port.bytes().all(|b| b.is_ascii_digit()) || !port.parse::<u16>().is_ok_and(|n| n > 0) {
            return false;
        }
        host
    } else {
        authority
    };
    url.len() <= 2048
        && host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && path.split('/').all(|segment| {
            if matches!(segment, "." | "..") {
                return false;
            }
            let mut bytes = segment.bytes();
            while let Some(b) = bytes.next() {
                if b == b'%' {
                    if !(0..2).all(|_| bytes.next().is_some_and(|x| x.is_ascii_hexdigit())) {
                        return false;
                    }
                } else if !b.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@".contains(&b) {
                    return false;
                }
            }
            true
        })
}

impl Config {
    pub fn from_lookup(
        role: Role,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, Failure> {
        let required = |key| lookup(key).filter(|s| !s.is_empty()).ok_or_else(invalid);
        let digits = |key| {
            let s = required(key)?;
            if s.len() <= 32 && s.bytes().all(|b| b.is_ascii_digit()) {
                Ok(s)
            } else {
                Err(invalid())
            }
        };
        let gateway = required("gateway")?;
        if !valid_gateway(&gateway) {
            return Err(invalid());
        }
        let trade_id = digits("app_id")?;
        let seller_id = digits("seller_id")?;
        let app = match role {
            Role::Trade => {
                let mode = match required("create_mode")?.as_str() {
                    "page_pay" => CreateMode::Page,
                    "precreate" => CreateMode::Precreate,
                    _ => return Err(invalid()),
                };
                let subject = required("product_name")?;
                if !valid_text(&subject, 256) {
                    return Err(invalid());
                }
                App::Trade { mode, subject }
            }
            Role::Verify => App::Verify {
                query_app_id: digits("query_app_id")?,
            },
        };
        let serials = match (
            required("cert_mode")?.as_str(),
            lookup("app_cert_sn"),
            lookup("alipay_root_cert_sn"),
        ) {
            ("true", Some(app), Some(root)) if valid_text(&app, 128) && valid_text(&root, 1024) => {
                Some((app, root))
            }
            ("false", None, None) => None,
            _ => return Err(invalid()),
        };
        let timeout = required("unpaid_timeout_seconds")?;
        let margin: i64 = timeout.parse().map_err(|_| invalid())?;
        if !(3600..=2592000).contains(&margin) || margin.to_string() != timeout {
            return Err(invalid());
        }
        Ok(Self {
            gateway,
            trade_id,
            seller_id,
            app,
            serials,
            margin,
        })
    }

    pub(crate) fn signer(&self) -> (&str, &'static str) {
        match &self.app {
            App::Trade { .. } => (&self.trade_id, "app_private_key"),
            App::Verify { query_app_id } => (query_app_id, "query_private_key"),
        }
    }
}

fn valid_text(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len())
        && !s
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
}
