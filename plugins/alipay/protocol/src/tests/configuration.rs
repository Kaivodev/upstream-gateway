use super::*;

#[test]
fn each_role_reads_only_declared_keys_and_requires_all_mandatory_values() {
    for role in [Role::Trade, Role::Verify] {
        let values = values(role);
        for missing in values.keys() {
            let cfg = Config::from_lookup(role, |k| {
                assert!(
                    values.contains_key(k) || matches!(k, "app_cert_sn" | "alipay_root_cert_sn"),
                    "undeclared lookup {k}"
                );
                if k == *missing {
                    None
                } else {
                    values.get(k).cloned()
                }
            });
            assert!(
                matches!(cfg,Err(Failure::Failed(ref code)) if code=="config_invalid"),
                "{missing}"
            );
        }
    }
}

#[test]
fn config_enforces_manifest_limits_and_certificate_pairs() {
    for (key, value) in [
        ("gateway", "ftp://gateway.invalid"),
        ("gateway", "https:///x"),
        ("gateway", "https://user@gateway.invalid"),
        ("gateway", "https://gateway.invalid:0"),
        ("gateway", "https://gateway.invalid?x=y"),
        ("gateway", "https://gateway.invalid/x#y"),
        ("gateway", "https://gateway.invalid/a/../b"),
        ("gateway", "https://gateway.invalid/%zz"),
        ("app_id", "１２"),
        ("seller_id", "1x"),
        ("app_id", ""),
        ("cert_mode", "True"),
        ("cert_mode", "true"),
        ("app_cert_sn", "fake"),
        ("alipay_root_cert_sn", ""),
        ("create_mode", "mobile"),
        ("product_name", ""),
        ("product_name", "bad\u{7}"),
        ("unpaid_timeout_seconds", "3599"),
        ("unpaid_timeout_seconds", "2592001"),
        ("unpaid_timeout_seconds", "+3600"),
        ("unpaid_timeout_seconds", "03600"),
        ("unpaid_timeout_seconds", "3600.0"),
    ] {
        let mut v = values(Role::Trade);
        v.insert(key, value.into());
        assert!(
            Config::from_lookup(Role::Trade, |k| v.get(k).cloned()).is_err(),
            "{key} {value:?}"
        );
    }
    for (key, n) in [
        ("product_name", 256),
        ("app_id", 32),
        ("seller_id", 32),
        ("query_app_id", 32),
        ("app_cert_sn", 128),
        ("alipay_root_cert_sn", 1024),
    ] {
        let role = if key == "query_app_id" {
            Role::Verify
        } else {
            Role::Trade
        };
        let mut v = values(role);
        for (k, s) in [
            ("cert_mode", "true"),
            ("app_cert_sn", "fake-app"),
            ("alipay_root_cert_sn", "fake-root"),
        ] {
            v.insert(k, s.into());
        }
        for len in [n, n + 1] {
            v.insert(key, "0".repeat(len));
            assert_eq!(
                Config::from_lookup(role, |k| v.get(k).cloned()).is_ok(),
                len == n,
                "{key}/{len}"
            );
        }
    }
    for (app, root) in [
        (None, Some("fake")),
        (Some("fake"), None),
        (Some(""), Some("fake")),
        (Some("fake"), Some("")),
    ] {
        let mut v = values(Role::Verify);
        v.insert("cert_mode", "true".into());
        if let Some(x) = app {
            v.insert("app_cert_sn", x.into());
        }
        if let Some(x) = root {
            v.insert("alipay_root_cert_sn", x.into());
        }
        assert!(Config::from_lookup(Role::Verify, |k| v.get(k).cloned()).is_err());
    }
    for timeout in ["3600", "2592000"] {
        let cfg = config(
            Role::Verify,
            &[
                ("gateway", "http://localhost:9080/a%20b/"),
                ("unpaid_timeout_seconds", timeout),
            ],
        );
        assert_eq!(cfg.margin.to_string(), timeout);
    }
}

#[test]
fn exact_china_time_syntax_and_calendar_boundaries() {
    use crate::wire::china_time;
    assert_eq!(
        china_time("1970-01-01 07:59:59").map(timestamp),
        Some((-1, 0))
    );
    assert_eq!(
        china_time("2000-02-29 00:00:00").map(timestamp),
        time::parse("2000-02-28T16:00:00Z")
    );
    for s in [
        "1969-12-31T12:30:00",
        "2024-02-30 12:00:00",
        "2024-02-29 24:00:00",
        "2024-02-29 08:00:00Z",
        "2024-02-29 08:00:00.0",
        "0001-01-01 00:00:00",
        "雪",
    ] {
        assert!(china_time(s).is_none(), "{s}");
    }
}
