use super::super::{
    Config, attributes,
    http::{BODY_LIMIT, Template},
    identifiers::{identity, platform, wire},
    scan::Scanner,
    state::Secrets,
};
use super::*;
use base64::prelude::*;
use plugin_package::{Endpoint, Identifier};
use zeroize::Zeroizing;

fn key(bytes: Vec<u8>) -> Secrets {
    let mut secrets = Secrets::default();
    secrets.shared.insert("key".into(), Zeroizing::new(bytes));
    secrets
}
fn request(target: &str) -> Request {
    Request {
        transport: "http".into(),
        endpoint: "api".into(),
        method: "POST".into(),
        target: target.into(),
        headers: vec![],
        body: vec![],
    }
}
fn headers(name: &str, value: &str) -> Headers {
    vec![(name.into(), vec![value.into()])]
}
fn code(m: &Manifest, r: Request) -> Option<&'static str> {
    Template::validate(m, r, &Config::new(), &Options::production("payment")).err()
}

#[test]
fn endpoints_and_targets() {
    let mut m = transport_manifest();
    let mut options = Options::production("payment");
    options
        .development_hosts
        .extend(["localhost:8123".into(), "dev.local".into()]);
    m.endpoints.insert(
        "api".into(),
        Endpoint::Config {
            config: "url".into(),
            hosts: vec!["api.example.com".into()],
        },
    );
    for (url, want) in [
        (None, Some("config_unavailable")),
        (Some("https://elsewhere.com"), Some("domain_forbidden")),
        (Some("http://api.example.com"), Some("https_required")),
        (Some("http://localhost"), Some("domain_forbidden")),
        (Some("http://dev.local:8123"), Some("domain_forbidden")),
        (Some("http://localhost:8123"), None),
        (Some("https://api.example.com:9000/a/"), None),
        (
            Some("https://api.example.com/{{secret:key}}"),
            Some("request_url"),
        ),
        (Some("http://dev.local"), None),
        (
            Some("https://api.example.com@elsewhere.com"),
            Some("request_url"),
        ),
    ] {
        let config = url.into_iter().map(|u| ("url".into(), u.into())).collect();
        assert_eq!(
            Template::validate(&m, request("/"), &config, &options).err(),
            want,
            "{url:?}"
        );
    }
    m.endpoints.insert(
        "api".into(),
        Endpoint::Fixed {
            fixed: "http://dev.local".into(),
        },
    );
    assert_eq!(
        Template::validate(&m, request("/"), &Config::new(), &options).err(),
        Some("https_required")
    );

    let m = transport_manifest();
    assert_eq!(
        code(
            &m,
            Request {
                endpoint: "none".into(),
                ..request("/")
            }
        ),
        Some("endpoint_unknown")
    );
    assert_eq!(
        code(
            &m,
            Request {
                transport: "grpc".into(),
                ..request("/")
            }
        ),
        Some("output_structure")
    );
    for target in [
        "", "abc", "/?#", "/a#b", "/..", "/./b", "/x/../", "/%a", "/%zz", "/a b", "/é", "/a\\x",
        "/a?x=\\", "/a?x=\n", "/a?x=<", "/a?x=>", "/a?x=\"",
    ] {
        assert_eq!(code(&m, request(target)), Some("request_url"), "{target:?}");
    }
    for target in [
        "/",
        "//other.example/x",
        "/%2e/%2E%2e",
        "//a///",
        "/!$&'()*+,;=:@~_-.0",
        "/?x=??&%=;&y=%zz",
        "/?{x}={a}&y=}}&z={{",
        "/?q={{secret:key}}",
    ] {
        assert_eq!(code(&m, request(target)), None, "{target}");
    }
    let len = 65534 - "https://api.example.com:8443/base/".len();
    for (n, want) in [(len, None), (len + 1, Some("request_url"))] {
        assert_eq!(code(&m, request(&format!("/{}", "x".repeat(n)))), want);
    }
}

#[test]
fn generated_targets_preserve_the_transport_origin_and_path_bytes() {
    let m = transport_manifest();
    let base: http::Uri = "https://api.example.com:8443/base".parse().unwrap();
    let opts = Options::production("payment");
    let mut seed = 132847u32;
    for prefix in ["//", "/\\", "/@", "/:", "/", "///", "/?q=", "/%2e/"] {
        for _ in 0..512 {
            let mut target = prefix.to_string();
            for _ in 0..(seed % 24) {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                target.push(char::from(32 + (seed >> 24) as u8 % 95));
            }
            seed = seed.rotate_left(3).wrapping_add(19);
            if let Ok(t) = Template::validate(&m, request(&target), &Config::new(), &opts) {
                let uri: http::Uri = t.request.url.parse().unwrap();
                assert_eq!(
                    (uri.scheme(), uri.host(), uri.port()),
                    (base.scheme(), base.host(), base.port())
                );
                assert_eq!(
                    uri.path_and_query().unwrap().as_str(),
                    format!("/base{target}")
                );
            }
        }
    }
}

#[test]
fn method_header_and_body_rules() {
    let m = transport_manifest();
    for (method, want) in [
        ("GET", None),
        ("POST", None),
        ("PUT", None),
        ("PATCH", None),
        ("DELETE", None),
        ("HEAD", None),
        ("OPTIONS", None),
        ("PROPFIND", None),
        ("M-SEARCH", None),
        ("A!2", None),
        ("CONNECT", Some("request_method")),
        ("TRACE", Some("request_method")),
        ("get", Some("request_method")),
        ("Get", Some("request_method")),
        ("", Some("request_method")),
        ("BAD METHOD", Some("request_method")),
        ("BAD/METHOD", Some("request_method")),
        ("BAD\r", Some("request_method")),
    ] {
        assert_eq!(
            code(
                &m,
                Request {
                    method: method.into(),
                    ..request("/")
                }
            ),
            want,
            "{method:?}"
        );
    }
    for name in [
        "Host",
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "Proxy-Authorization",
        "Proxy-Connection",
        "upGrade",
        "Trailer",
        "tE",
        "a:b",
        "{{secret:key}}",
        "",
    ] {
        assert_eq!(
            code(
                &m,
                Request {
                    headers: headers(name, "x"),
                    ..request("/")
                }
            ),
            Some("request_headers"),
            "{name}"
        );
    }
    for h in [
        vec![("X".into(), vec![])],
        vec![
            ("X".into(), vec!["a".into()]),
            ("x".into(), vec!["b".into()]),
        ],
        headers("x", "a\rb"),
        headers("x", "\x7f"),
        headers("x", &"a".repeat(16384)),
    ] {
        assert_eq!(
            code(
                &m,
                Request {
                    headers: h,
                    ..request("/")
                }
            ),
            Some("request_headers")
        );
    }
    for (n, want) in [(BODY_LIMIT, None), (BODY_LIMIT + 1, Some("request_limit"))] {
        assert_eq!(
            code(
                &m,
                Request {
                    body: vec![0; n],
                    headers: headers("x", &"x".repeat(16383)),
                    ..request("/")
                }
            ),
            want
        );
    }
}

#[test]
fn misplaced_and_malformed_markers() {
    let m = transport_manifest();
    let json = "application/vnd.order+json; charset=utf-8";
    let form = "application/x-www-form-urlencoded";
    for target in [
        "/%7b%7bsecret:key%7d%7d",
        "/?x=%7B%7Bsecret:key}}",
        "/?{{secret:key}}=x",
        "/?q=x{{secret:key}}",
        "/?q={{secret:other}}",
        "/?q={{secret:key}}&%71=x",
        "/?q=%7D%7D",
        "/?q={x}",
    ] {
        assert_eq!(
            code(&m, request(target)),
            Some("secret_placeholder"),
            "{target}"
        );
    }
    for (field, value) in [
        ("authorization", "{{"),
        ("authorization", "x}}"),
        ("authorization", "{{secret:key}}{{secret:key}}"),
        ("authorization", "{{secret:wrong}}"),
        ("x", "%7B%7Bsecret:key}}"),
        ("x", "{{secret:key}}"),
    ] {
        assert_eq!(
            code(
                &m,
                Request {
                    headers: headers(field, value),
                    ..request("/")
                }
            ),
            Some("secret_placeholder")
        );
    }
    assert_eq!(
        code(
            &m,
            Request {
                method: "%7b%7bsecret:key}}".into(),
                ..request("/")
            }
        ),
        Some("secret_placeholder")
    );
    for (ct, body) in [
        (form, "else=%7b%7bsecret:key}}"),
        (form, "%7b%7bsecret:key}}=x"),
        (form, "%E5%95%86+%2B%26%3D={{secret:key}}&商+%2B%26%3D=x"),
        ("text/plain", "x=%7b%7bsecret:key}}"),
        ("text/plain", r"x=\u007b\u007bsecret:key}}"),
        ("text/plain", r#"{"x":"\u007b{secret:key}}"}"#),
        (json, r#"{"data":[{"a/b":"\u007b{secret:key}}"}]}"#),
        (
            json,
            r#"{"data":[{"a/b":"{{secret:key}}"}],"x":"{{secret:key}}"}"#,
        ),
        (json, r#"{"data":[{"a/b":"{{secret:wrong}}"}]}"#),
        (json, r#"{"data":[{"a/b":"{{"}]}"#),
        (json, r#"{"\u007b{secret:key}}":0}"#),
        (json, r#"{"a":0,"\u0061":1}"#),
        (json, r#"{"a":"{{secret:key}}"}[]"#),
    ] {
        assert_eq!(
            code(
                &m,
                Request {
                    headers: headers("Content-Type", ct),
                    body: body.as_bytes().into(),
                    ..request("/")
                }
            ),
            Some("secret_placeholder"),
            "{body}"
        );
    }
}

#[test]
fn expansion_limits_and_credentials() {
    let m = transport_manifest();
    let opts = Options::production("payment");
    let q = "/?q={{secret:key}}";
    for (r, s, want) in [
        (
            Request {
                headers: headers("authorization", "{{secret:key}}"),
                ..request("/")
            },
            vec![b'a'; 16384],
            Some("request_headers"),
        ),
        (
            Request {
                headers: headers("authorization", "{{secret:key}}"),
                ..request("/")
            },
            vec![b'\t'; 16],
            None,
        ),
        (
            Request {
                headers: headers("authorization", "{{secret:key}}"),
                ..request("/")
            },
            vec![0xff; 16],
            Some("secret_placeholder"),
        ),
        (request(q), vec![0xff; 16384], None),
        (
            Request {
                headers: headers("content-type", "application/json"),
                body: br#"{"data":[{"a/b":"{{secret:key}}"}]}"#.into(),
                ..request("/")
            },
            vec![0xff; 16],
            Some("secret_placeholder"),
        ),
    ] {
        let t = Template::validate(&m, r, &Config::new(), &opts).unwrap();
        assert_eq!(t.expand(&key(s)).err(), want);
    }
    let mut m = m;
    m.secret_placements.push(plugin_package::Placement::Query {
        name: "more".into(),
        credential: "key".into(),
    });
    let t = Template::validate(
        &m,
        request("/?q={{secret:key}}&more={{secret:key}}"),
        &Config::new(),
        &opts,
    )
    .unwrap();
    assert_eq!(
        t.expand(&key(vec![0xff; 16384])).err(),
        Some("request_limit")
    );
    let mut r = request("/");
    r.headers = headers("content-type", "application/x-www-form-urlencoded");
    r.body = vec![b'x'; BODY_LIMIT - 50];
    r.body.extend(b"&%E5%95%86+%2B%26%3D={{secret:key}}");
    let t = Template::validate(&m, r, &Config::new(), &opts).unwrap();
    assert_eq!(t.expand(&key(vec![0; 1024])).err(), Some("request_limit"));
}

#[test]
fn scanner_covers_v3_and_wire_encodings() {
    let mut secret = vec![0; 32];
    getrandom::fill(&mut secret).unwrap();
    for s in [
        &secret[..],
        format!("{} +/é\\\"", getrandom::u64().unwrap()).as_bytes(),
    ] {
        let mut v3 = crate::replay::Scanner::default();
        let mut v4 = Scanner::default();
        v3.add(s);
        v4.add(s);
        let mut samples = vec![s.to_vec(), crate::form::query_escape(s).into_bytes()];
        for engine in [
            BASE64_STANDARD,
            BASE64_STANDARD_NO_PAD,
            BASE64_URL_SAFE,
            BASE64_URL_SAFE_NO_PAD,
        ] {
            samples.push(engine.encode(s).into_bytes());
        }
        for upper in [true, false] {
            let hex = s
                .iter()
                .map(|b| {
                    if upper {
                        format!("{b:02X}")
                    } else {
                        format!("{b:02x}")
                    }
                })
                .collect::<String>();
            samples.push(hex.into_bytes());
        }
        for b in &samples {
            assert!(v3.bytes(b) && v4.bytes(b));
            let encoded = b.iter().map(|b| format!("%{b:02x}")).collect::<String>();
            assert!(v4.bytes(format!("x={encoded}").as_bytes()));
            if let Ok(text) = std::str::from_utf8(b) {
                let escaped = text
                    .encode_utf16()
                    .map(|u| format!("\\u{u:04x}"))
                    .collect::<String>();
                let doc = format!(r#"{{"x":"{escaped}","x":0}}"#);
                assert!(v3.bytes(doc.as_bytes()) && v4.bytes(doc.as_bytes()));
                let form = crate::form::query_escape(doc.as_bytes());
                assert!(v4.bytes(format!("nested={form}").as_bytes()));
            }
        }
    }
}

#[test]
fn id_roundtrip_canonical_and_injective() {
    let config = Config::from([("prefix".into(), "AB".into())]);
    for (mapping, len) in [
        ("strip_hyphens", 32),
        ("hex_upper", 32),
        ("base36", 25),
        ("decimal", 39),
    ] {
        let rule = Identifier {
            mapping: mapping.into(),
            max_length: 50,
            charset: "alnum".into(),
            prefix: Some("prefix".into()),
        };
        let mut seen = BTreeMap::new();
        for n in [0, u128::MAX].into_iter().chain((0..500).map(|_| {
            ((getrandom::u64().unwrap() as u128) << 64) | getrandom::u64().unwrap() as u128
        })) {
            let h = format!("{n:032x}");
            let id = format!(
                "{}-{}-{}-{}-{}",
                &h[..8],
                &h[8..12],
                &h[12..16],
                &h[16..20],
                &h[20..]
            );
            let v = wire(&id, &rule, &config).unwrap();
            assert!(v.starts_with("AB"));
            assert_eq!(v.len(), len + 2);
            assert_eq!(platform(&v, &rule, &config), Some(id.clone()));
            assert!(seen.insert(v, n).is_none());
            if h != h.to_uppercase() {
                assert_eq!(
                    wire(&id.to_uppercase(), &rule, &config),
                    Err("identifier_unmappable")
                );
            }
        }
        let zero = format!("AB{}", "0".repeat(len));
        for bad in [
            zero[1..].into(),
            format!("AB{zero}"),
            format!("{zero}0"),
            format!("A{}", &zero[2..]),
            format!("AB+{}", "0".repeat(len - 1)),
            format!(
                "AB{}",
                match mapping {
                    "decimal" => "9",
                    "base36" => "Z",
                    "hex_upper" => "f",
                    _ => "F",
                }
                .repeat(len)
            ),
        ] {
            assert!(platform(&bad, &rule, &config).is_none());
        }
        if mapping == "base36" {
            assert!(platform(&format!("AB{}a", "0".repeat(24)), &rule, &config).is_none());
        }
    }
    let id = identity();
    for bad in ["", "a/b", "é", &"a".repeat(101)] {
        assert_eq!(wire(bad, &id, &config), Err("identifier_unmappable"));
    }
    assert_eq!(wire("AZ-az_09", &id, &config).unwrap(), "AZ-az_09");
    for (charset, prefix, ok) in [
        ("digits", "1", true),
        ("digits", "A", false),
        ("alnum", "z", true),
        ("alnum_upper", "z", false),
        ("alnum_upper", "Z", true),
        ("token", "_", true),
        ("token", "!", false),
        ("visible", "!", true),
        ("visible", " ", false),
    ] {
        let rule = Identifier {
            charset: charset.into(),
            prefix: Some("p".into()),
            max_length: 2,
            ..identity()
        };
        let config = Config::from([("p".into(), prefix.into())]);
        assert_eq!(wire("1", &rule, &config).is_ok(), ok);
        assert_eq!(wire("12", &rule, &config), Err("identifier_unmappable"));
        assert_eq!(
            wire("1", &rule, &Config::new()),
            Err("identifier_unmappable")
        );
    }
}

#[test]
fn attributes_validate_before_filtering() {
    for (kind, max, good, bad) in [
        ("ip", None, "2001:db8::1", "::ffff:1.2.3.4"),
        ("ip", None, "1.2.3.4", "2001:DB8::1"),
        ("enum", None, "web", "Web"),
        ("enum", None, "app", ""),
        ("token", Some(3), "!A~", "a b"),
        ("digits", Some(3), "012", "1234"),
        ("digits", Some(3), "1", "١"),
        ("digits", Some(3), "1", "1a"),
        (
            "https_url",
            Some(19),
            "https://example.com",
            "https://example.comm",
        ),
        (
            "https_url",
            Some(120),
            "https://Example.com/end",
            "https://me@example.com",
        ),
        (
            "https_url",
            Some(120),
            "https://[::1]:99/?a",
            "https://example.com/#x",
        ),
        (
            "https_url",
            Some(120),
            "https://example.com",
            "http://example.com",
        ),
        ("text", Some(2), "é猫", "abc"),
        ("text", Some(2), "一", "a\n"),
    ] {
        for required in [true, false] {
            let rule = plugin_package::Attribute {
                r#type: kind.into(),
                required,
                max,
                values: (kind == "enum").then(|| vec!["web".into(), "app".into()]),
                privacy: None,
            };
            let rules = BTreeMap::from([("buyer.x".into(), rule)]);
            let attr = |v: &str| Attribute {
                name: "buyer.x".into(),
                value: v.into(),
            };
            let mut attrs = vec![
                attr(good),
                Attribute {
                    name: "other".into(),
                    value: "ignored".into(),
                },
            ];
            attributes::filter(&mut attrs, &rules).unwrap();
            assert_eq!(attrs.len(), 1);
            assert_eq!(
                attributes::filter(&mut vec![attr(bad)], &rules),
                Err("attribute_invalid")
            );
            assert_eq!(
                attributes::filter(&mut vec![attr(good), attr(good)], &rules),
                Err("attribute_invalid")
            );
            assert_eq!(
                attributes::filter(&mut vec![], &rules).err(),
                required.then_some("attribute_unavailable")
            );
            if kind == "text" {
                for c in (0x202a..=0x202e).chain(0x2066..=0x2069) {
                    assert_eq!(
                        attributes::filter(
                            &mut vec![attr(&char::from_u32(c).unwrap().to_string())],
                            &rules
                        ),
                        Err("attribute_invalid")
                    );
                }
            }
        }
    }
}

#[test]
fn an_enum_without_values_and_a_mapped_id_outside_the_token_set_are_refused() {
    let rule = plugin_package::Attribute {
        r#type: "enum".into(),
        required: false,
        max: None,
        values: None,
        privacy: None,
    };
    let mut attrs = vec![Attribute {
        name: "buyer.x".into(),
        value: "web".into(),
    }];
    let rules = BTreeMap::from([("buyer.x".into(), rule)]);
    assert_eq!(
        attributes::filter(&mut attrs, &rules),
        Err("attribute_invalid")
    );
    // The charset limits what the upstream accepts, the mapping what a platform id is.
    let rule = Identifier {
        charset: "visible".into(),
        ..identity()
    };
    for (id, valid) in [("a-b_1", true), ("a!b", false), ("!", false)] {
        assert_eq!(
            wire(id, &rule, &Config::new()).err(),
            (!valid).then_some("identifier_unmappable")
        );
    }
}

#[test]
fn every_archived_request_passes_v4_transport_rules() {
    let dir = root().join("testdata/corpus");
    let blob = |hash: &Value| -> Value {
        serde_json::from_slice(&fs::read(dir.join("blobs").join(hash.as_str().unwrap())).unwrap())
            .unwrap()
    };
    let mut refused = vec![];
    let mut count = 0;
    for file in fs::read_dir(dir.join("packages")).unwrap() {
        let file = file.unwrap();
        let rec: Value = serde_json::from_slice(&fs::read(file.path()).unwrap()).unwrap();
        let legacy = blob(&rec["manifest"]);
        let mut m = manifest("payment", ALL, "standard");
        m.credentials = serde_json::from_value(legacy["secrets"].clone()).unwrap();
        m.endpoints.insert(
            "api".into(),
            Endpoint::Config {
                config: "gateway".into(),
                hosts: vec!["api.example.com".into()],
            },
        );
        m.config.insert(
            "gateway".into(),
            serde_json::from_value(json!({"type":"base_url","required":true})).unwrap(),
        );
        if let Some(names) = legacy["secret_fields"]["query"].as_array() {
            for name in names {
                m.secret_placements.push(plugin_package::Placement::Query {
                    name: name.as_str().unwrap().into(),
                    credential: "merchant_key".into(),
                });
            }
        }
        let m = Manifest::parse(&canonical(&serde_json::to_value(m).unwrap())).unwrap();
        for (name, hash) in rec["fixtures"].as_object().unwrap() {
            let fixture = blob(hash);
            for (i, ex) in fixture["exchanges"]
                .as_array()
                .into_iter()
                .flatten()
                .enumerate()
            {
                let r = &ex["request"];
                let url = r["url"].as_str().unwrap();
                let gateway = fixture["config"]["gateway"].as_str().unwrap();
                let uri: http::Uri = gateway.parse().unwrap();
                assert!(
                    legacy["domains"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|v| v.as_str() == uri.host())
                );
                let Some(target) = url.strip_prefix(gateway.strip_suffix('/').unwrap_or(gateway))
                else {
                    refused.push((file.file_name(), name.clone(), i, "endpoint_mismatch"));
                    continue;
                };
                let cfg = Config::from([("gateway".into(), gateway.into())]);
                let mut opts = Options::production("payment");
                opts.development_hosts
                    .insert(uri.authority().unwrap().as_str().into());
                let r = Request {
                    method: r["method"].as_str().unwrap().into(),
                    body: BASE64_STANDARD.decode(r["body"].as_str().unwrap()).unwrap(),
                    headers: serde_json::from_value::<BTreeMap<String, Vec<String>>>(
                        r["headers"].clone(),
                    )
                    .unwrap()
                    .into_iter()
                    .collect(),
                    ..request(target)
                };
                match Template::validate(&m, r, &cfg, &opts) {
                    Err(code) => refused.push((file.file_name(), name.clone(), i, code)),
                    Ok(t) => assert_eq!(t.request.url, url),
                }
                count += 1;
            }
        }
    }
    assert!(count >= 760);
    assert!(refused.is_empty(), "{refused:?}");
}

#[test]
fn raw_json_tokens_and_unused_placements() {
    let m = transport_manifest();
    for body in [
        r#"{"data":[{"a/b":"unused"}],"ordinary":"{{literal}}"}"#,
        r#"[1e99999, {"trailing":null}]"#,
    ] {
        let t = Template::validate(
            &m,
            Request {
                headers: headers("content-type", "application/json"),
                body: body.as_bytes().into(),
                ..request("/")
            },
            &Config::new(),
            &Options::production("payment"),
        )
        .unwrap();
        assert_eq!(t.expand(&Secrets::default()).unwrap().body, body.as_bytes());
    }
}

#[test]
fn expansion_accepts_exact_url_limit() {
    let mut m = transport_manifest();
    m.secret_placements.push(plugin_package::Placement::Query {
        name: "second".into(),
        credential: "key".into(),
    });
    let base = "https://api.example.com:8443/base";
    let keys = key(vec![0xff; 10_900]);
    let path_len = 65534 - base.len() - "/?q=&second=".len() - 2 * 10900 * 3;
    for extra in [0, 1] {
        let target = format!(
            "/{}?q={{{{secret:key}}}}&second={{{{secret:key}}}}",
            "x".repeat(path_len + extra)
        );
        let t = Template::validate(
            &m,
            request(&target),
            &Config::new(),
            &Options::production("payment"),
        )
        .unwrap();
        match t.expand(&keys) {
            Ok(w) => {
                assert_eq!(extra, 0);
                assert_eq!(w.url.len(), 65534);
                assert!(w.url.parse::<http::Uri>().is_ok());
            }
            Err(code) => {
                assert_eq!(extra, 1);
                assert_eq!(code, "request_limit");
            }
        }
    }
}

#[test]
fn expansion_limits_depend_on_credential_length_alone() {
    let m = transport_manifest();
    let form = "application/x-www-form-urlencoded";
    let name = "%E5%95%86+%2B%26%3D";
    let (open, close) = (r#"{"data":[{"a/b":"#, r#"}],"pad":"#);
    let base = "https://api.example.com:8443/base";
    for len in [16, 31, 1000] {
        for (place, fixed, worst) in [
            ("query", base.len() + "/?q=".len(), 3 * len),
            ("form", name.len() + "=&pad=".len(), 3 * len),
            (
                "json",
                open.len() + close.len() + r#"""}"#.len(),
                6 * len + 2,
            ),
        ] {
            let limit = if place == "query" { 65534 } else { BODY_LIMIT };
            let room = limit - fixed - worst;
            for (pad, want) in [(room, None), (room + 1, Some("request_limit"))] {
                let pad = "x".repeat(pad);
                let r = match place {
                    "query" => request(&format!("/{pad}?q={{{{secret:key}}}}")),
                    "form" => Request {
                        headers: headers("content-type", form),
                        body: format!("{name}={{{{secret:key}}}}&pad={pad}").into(),
                        ..request("/")
                    },
                    _ => Request {
                        headers: headers("content-type", "application/json"),
                        body: format!(r#"{open}"{{{{secret:key}}}}"{close}"{pad}"}}"#).into(),
                        ..request("/")
                    },
                };
                let t = Template::validate(&m, r, &Config::new(), &Options::production("payment"))
                    .unwrap();
                for byte in [b'a', b' ', b'+', b'/', b'"', 1] {
                    for other in [b'a', byte] {
                        let mut value = vec![byte; len];
                        value[len / 2..].fill(other);
                        assert_eq!(t.expand(&key(value)).err(), want, "{place} {len}");
                    }
                }
            }
        }
    }
}

#[test]
fn scanner_finds_base64_at_every_alignment() {
    for len in 16..22 {
        let mut secret = vec![0; len];
        getrandom::fill(&mut secret).unwrap();
        let mut scanner = Scanner::default();
        scanner.add(&secret);
        for before in 0..7 {
            for after in 0..4 {
                let mut text = vec![b'~'; before];
                text.extend_from_slice(&secret);
                text.resize(before + len + after, 0xff);
                for engine in [
                    BASE64_STANDARD,
                    BASE64_STANDARD_NO_PAD,
                    BASE64_URL_SAFE,
                    BASE64_URL_SAFE_NO_PAD,
                ] {
                    assert!(scanner.bytes(engine.encode(&text).as_bytes()));
                }
                for (at, bit) in [(before, 1), (before + len - 1, 0x80)] {
                    text[at] ^= bit;
                    assert!(!scanner.bytes(BASE64_STANDARD.encode(&text).as_bytes()));
                    text[at] ^= bit;
                }
            }
        }
        // Short values keep the exact forms, so a few shared characters never match.
        let mut scanner = Scanner::default();
        scanner.add(&secret[..15]);
        assert!(scanner.bytes(BASE64_STANDARD.encode(&secret[..15]).as_bytes()));
        let shifted = [b"~", &secret[..15]].concat();
        assert!(!scanner.bytes(BASE64_STANDARD.encode(shifted).as_bytes()));
    }
}

#[test]
fn query_byte_rule_agrees_with_the_transport() {
    let m = transport_manifest();
    let options = Options::production("payment");
    let base: http::Uri = "https://api.example.com:8443/base".parse().unwrap();
    let mut alphabet = String::new();
    for byte in 0..=127u8 {
        let target = format!("/endpoint?x={}", char::from(byte));
        let result = Template::validate(&m, request(&target), &Config::new(), &options);
        if !(0x21..=0x7e).contains(&byte) || b"\"#<>\\".contains(&byte) {
            assert_eq!(result.err(), Some("request_url"), "byte {byte}");
            continue;
        }
        alphabet.push(char::from(byte));
        let uri: http::Uri = result.unwrap().request.url.parse().unwrap();
        assert_eq!(uri.scheme(), base.scheme());
        assert_eq!(uri.authority(), base.authority());
        assert_eq!(
            uri.path_and_query().unwrap().as_str(),
            format!("/base{target}")
        );
    }
    let target = format!("/?{alphabet}");
    let t = Template::validate(&m, request(&target), &Config::new(), &options).unwrap();
    let uri: http::Uri = t.request.url.parse().unwrap();
    assert_eq!(
        uri.path_and_query().unwrap().as_str(),
        format!("/base{target}")
    );
}

#[test]
fn body_placement_uses_form_media_or_json_syntax() {
    let m = transport_manifest();
    let options = Options::production("payment");
    let content_type = |v: &[&str]| -> Headers {
        if v.is_empty() {
            vec![]
        } else {
            vec![(
                "content-type".into(),
                v.iter().map(|s| s.to_string()).collect(),
            )]
        }
    };
    let secret = format!("k{:016x}\"", getrandom::u64().unwrap());
    let keys = key(secret.as_bytes().to_vec());
    let json = br#"{ "data": [{"a/b":"{{secret:key}}"}] }"#;
    for types in [
        &[][..],
        &["text/plain"],
        &["application/json"],
        &["application/json", "application/x-www-form-urlencoded"],
    ] {
        let r = Request {
            headers: content_type(types),
            body: json.to_vec(),
            ..request("/")
        };
        let t = Template::validate(&m, r, &Config::new(), &options).unwrap();
        let expected = format!(
            r#"{{ "data": [{{"a/b":{}}}] }}"#,
            serde_json::to_string(&secret).unwrap()
        );
        assert!(t.expand(&keys).unwrap().body == expected.as_bytes());
    }
    for body in [
        &b""[..],
        &[0xff],
        b"{\"v\":\"\xff\"}",
        b"not json",
        br#"{"a":0}[]"#,
        br#"{"a":0,"a":1,"tail":"\uD800"}"#,
    ] {
        let r = Request {
            headers: headers("content-type", "application/json"),
            body: body.into(),
            ..request("/")
        };
        let t = Template::validate(&m, r, &Config::new(), &options).unwrap();
        assert_eq!(t.expand(&keys).unwrap().body, body);
    }
    let form = b"%E5%95%86+%2B%26%3D={{secret:key}}";
    let form_type = "application/x-www-form-urlencoded";
    for (body, types) in [
        (json.as_slice(), vec![form_type]),
        (form.as_slice(), vec!["text/plain"]),
        (form.as_slice(), vec![form_type, form_type]),
        (
            b"bad:%7B%7Bsecret:key}}".as_slice(),
            vec!["application/json"],
        ),
    ] {
        assert_eq!(
            code(
                &m,
                Request {
                    headers: content_type(&types),
                    body: body.into(),
                    ..request("/")
                }
            ),
            Some("secret_placeholder")
        );
    }
    let mut no_json = m;
    no_json
        .secret_placements
        .retain(|p| !matches!(p, plugin_package::Placement::Json { .. }));
    for (body, want) in [
        (json.as_slice(), Some("secret_placeholder")),
        (br#"{"a":0,"a":1}"#.as_slice(), None),
    ] {
        assert_eq!(
            code(
                &no_json,
                Request {
                    headers: headers("content-type", "application/json"),
                    body: body.into(),
                    ..request("/")
                }
            ),
            want
        );
    }
}

#[test]
fn binary_secrets_expand_in_query_and_form() {
    let m = transport_manifest();
    let r = Request {
        headers: headers("content-type", "application/x-www-form-urlencoded"),
        body: b"%E5%95%86+%2B%26%3D={{secret:key}}".into(),
        ..request("/?q={{secret:key}}")
    };
    let t = Template::validate(&m, r, &Config::new(), &Options::production("payment")).unwrap();
    let mut bytes = vec![0; 16];
    getrandom::fill(&mut bytes).unwrap();
    bytes.extend([0, 0xff, b' ']);
    let keys = key(bytes.clone());
    let wire = t.expand(&keys).unwrap();
    let form = crate::form::query_escape(&bytes);
    assert!(
        wire.url
            .ends_with(&format!("?q={}", form.replace('+', "%20")))
    );
    assert!(wire.body == format!("%E5%95%86+%2B%26%3D={form}").as_bytes());
}

fn field_request(query: bool, fields: &str) -> Request {
    if query {
        request(&format!("/?{fields}"))
    } else {
        Request {
            headers: headers("content-type", "application/x-www-form-urlencoded"),
            body: fields.as_bytes().into(),
            ..request("/")
        }
    }
}

#[test]
fn field_placements_only_apply_in_the_declared_location() {
    for (kind, query) in [("query", true), ("form", false)] {
        let mut m = transport_manifest();
        m.secret_placements = serde_json::from_value(json!([
            {"in":kind, "name":"pin", "credential":"key"}
        ]))
        .unwrap();
        let fields = "pin={{secret:key}}";
        assert_eq!(code(&m, field_request(query, fields)), None, "{kind}");
        assert_eq!(
            code(&m, field_request(!query, fields)),
            Some("secret_placeholder"),
            "{kind}"
        );
    }
}

#[test]
fn declared_fields_cannot_repeat_after_decoding() {
    let mut m = transport_manifest();
    m.secret_placements = serde_json::from_value(json!([
        {"in":"query","name":"pin","credential":"key"},
        {"in":"form","name":"pin","credential":"key"}
    ]))
    .unwrap();
    for query in [true, false] {
        assert_eq!(
            code(
                &m,
                field_request(query, "pin={{secret:key}}&p%69n={{secret:key}}")
            ),
            Some("secret_placeholder"),
            "query={query}"
        );
    }
}

#[test]
fn secret_header_requires_a_single_value() {
    let m = transport_manifest();
    for values in [
        ["fixed", "Bearer {{secret:key}}"],
        ["Bearer {{secret:key}}", "fixed"],
    ] {
        let r = Request {
            headers: vec![("authorization".into(), values.map(String::from).into())],
            ..request("/")
        };
        assert_eq!(code(&m, r), Some("secret_placeholder"));
    }
}

#[test]
fn json_placement_uses_the_declared_array_index() {
    let mut m = transport_manifest();
    m.secret_placements = vec![plugin_package::Placement::Json {
        pointer: "/items/2/key".into(),
        credential: "key".into(),
    }];
    let secret = format!("{:016x}", getrandom::u64().unwrap());
    let keys = key(secret.as_bytes().into());
    for index in 0..3 {
        let mut items = json!({"items":[{"key":"zero"},{"key":"one"},{"key":"two"}]});
        items["items"][index]["key"] = json!("{{secret:key}}");
        let r = Request {
            body: serde_json::to_vec(&items).unwrap(),
            ..request("/")
        };
        let template = Template::validate(&m, r, &Config::new(), &Options::production("payment"));
        if index == 2 {
            items["items"][index]["key"] = json!(secret);
            assert!(
                template.unwrap().expand(&keys).unwrap().body
                    == serde_json::to_vec(&items).unwrap()
            );
        } else {
            assert_eq!(template.err(), Some("secret_placeholder"), "index={index}");
        }
    }
}
