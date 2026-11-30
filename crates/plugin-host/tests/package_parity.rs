//! Compare v4's byte-level primitives directly with the frozen v3 implementation.
use anyhow::{Result, ensure};
use plugin_host::{
    json as v3,
    package::{Manifest, Package, hex},
};
use plugin_package::{fixtures_sha256, generation, json as v4, package_sha256};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
struct Record {
    manifest: String,
    wasm: String,
    fixtures: BTreeMap<String, String>,
    fixtures_sha256: String,
    report: String,
}

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/corpus")
}

fn blob(key: &str) -> Result<Vec<u8>> {
    ensure!(
        key.len() == 64 && key.bytes().all(|c| c.is_ascii_hexdigit()),
        "invalid corpus reference"
    );
    Ok(fs::read(corpus().join("blobs").join(key))?)
}

fn compare_json(raw: &[u8]) -> bool {
    let old = v3::object(raw).ok();
    let new = v4::object(raw).ok();
    assert_eq!(old, new);
    assert_eq!(
        old.as_ref().map(v3::canonical),
        new.as_ref().map(v4::canonical)
    );
    old.is_some()
}

fn compare_hashes(canonical: &[u8], p: &Package) {
    assert_eq!(hex(&package_sha256(canonical, &p.wasm)), p.hash());
    assert_eq!(hex(&fixtures_sha256(&p.fixtures)), p.fixture_hash());
}

#[test]
fn every_released_package() -> Result<()> {
    let mut count = 0;
    for file in fs::read_dir(corpus().join("packages"))? {
        let path = file?.path();
        let record = fs::read(&path)?;
        assert!(compare_json(&record));
        let r: Record = serde_json::from_slice(&record)?;
        let manifest = blob(&r.manifest)?;
        assert!(compare_json(&manifest));
        assert_eq!(generation(&manifest)?, 3);
        assert!(compare_json(&blob(&r.report)?));
        let mut fixtures = BTreeMap::new();
        for (name, key) in r.fixtures {
            let bytes = blob(&key)?;
            assert!(compare_json(&bytes));
            fixtures.insert(name, bytes);
        }
        let p = Package {
            manifest: Manifest::parse(&manifest)?,
            fixtures,
            wasm: blob(&r.wasm)?,
        };
        compare_hashes(&manifest, &p);
        assert_eq!(p.hash(), path.file_stem().unwrap().to_str().unwrap());
        assert_eq!(p.fixture_hash(), r.fixtures_sha256);
        count += 1;
    }
    assert!(count > 0);
    Ok(())
}

#[test]
fn strict_json_and_hash_edges() -> Result<()> {
    let path = fs::read_dir(corpus().join("packages"))?
        .next()
        .unwrap()?
        .path();
    let rec: Record = serde_json::from_slice(&fs::read(path)?)?;
    let manifest = blob(&rec.manifest)?;
    let cases: &[(&str, &[u8], bool)] = &[
        ("duplicate", br#"{"x":1,"x":2}"#, false),
        ("escaped duplicate", br#"{"a":{"x":1,"\u0078":2}}"#, false),
        ("float", br#"{"n":1.0}"#, false),
        ("exponent", br#"{"n":1e0}"#, false),
        ("negative zero", br#"{"n":-0}"#, false),
        ("i64 minimum", br#"{"n":-9223372036854775808}"#, true),
        ("below i64", br#"{"n":-9223372036854775809}"#, false),
        ("u64 maximum", br#"{"n":18446744073709551615}"#, true),
        ("above u64", br#"{"n":18446744073709551616}"#, false),
        ("trailing bytes", b"{}x", false),
        ("trailing whitespace", b"{} \n", true),
        ("empty input", b"", false),
        ("array", b"[]", false),
        ("scalar", b"null", false),
        ("lone lead surrogate", br#"{"s":"\ud800"}"#, false),
        ("lone trail surrogate", br#"{"s":"\udfff"}"#, false),
        ("surrogate pair", br#"{"s":"\ud83d\ude00"}"#, true),
        (
            "control escapes",
            br#"{"q":"\u0000\b\f\n\r\t\u001f\u007f\u0022\\"}"#,
            true,
        ),
        ("raw control", b"{\"s\":\"\x01\"}", false),
        (
            "unicode keys",
            r#"{"é":"雪","a":"<>&","𝄞":[true,null]}"#.as_bytes(),
            true,
        ),
        ("BOM", b"\xef\xbb\xbf{}", false),
        ("invalid UTF-8", b"{\"s\":\"\xff\"}", false),
    ];
    let mut p = Package {
        manifest: Manifest::parse(&manifest)?,
        wasm: vec![],
        fixtures: BTreeMap::new(),
    };
    compare_hashes(&manifest, &p);
    let mut check = |label: &str, bytes: &[u8], valid: bool| {
        assert_eq!(compare_json(bytes), valid, "{label}");
        p.wasm = bytes.to_vec();
        p.fixtures
            .insert(format!("fixtures/{label}.json"), bytes.to_vec());
        compare_hashes(&manifest, &p);
    };
    for &(label, bytes, valid) in cases {
        check(label, bytes, valid);
    }
    for depth in [63, 64, 65] {
        let raw = format!("{}0{}", r#"{"x":"#.repeat(depth), "}".repeat(depth));
        check(&format!("depth {depth}"), raw.as_bytes(), depth <= 64);
    }
    for n in [(1 << 20) - 1, 1 << 20, (1 << 20) + 1] {
        let mut bytes = b"{}".to_vec();
        bytes.resize(n, b' ');
        check(&format!("bytes {n}"), &bytes, n <= 1 << 20);
    }
    Ok(())
}

/// A currency code that v3 accepts in an order can be declared by a v4 package, and no other.
#[test]
fn currency_codes_match_the_v3_money_rule() {
    let manifest = |code: &str| {
        let text = format!(
            r#"{{"abi_rc":1,"abi_version":4,"attributes":{{}},"build":{{"builder":"b/1","rust":"1.0.0","sdk":"1.0.0","source_commit":"uncommitted","source_tree_sha256":"{}","target":"wasm32-unknown-unknown","wasm_tools":"1.0.0"}},"code":"sample","config":{{}},"credentials":{{}},"critical":[],"currencies":{{{}:18}},"endpoints":{{}},"instructions":[],"operations":["query_payment"],"payment_methods":[],"requires":[],"resource_class":"standard","secret_placements":[],"type":"verification","version":"1.0.0"}}"#,
            "0".repeat(64),
            serde_json::to_string(code).unwrap()
        );
        plugin_package::Manifest::parse(&v4::canonical(&v4::object(text.as_bytes()).unwrap()))
            .is_ok()
    };
    let mut accepted = 0;
    let mut check = |code: String| {
        let expected = plugin_host::valid_money("1", &code);
        assert_eq!(manifest(&code), expected, "{code:?}");
        accepted += usize::from(expected);
    };
    // Every length around the limits, with every ASCII character in the first, a middle and the last place.
    for length in 1..=14 {
        for c in (0..128u8).map(char::from) {
            for at in [0, length / 2, length - 1] {
                let mut code = vec!['A'; length];
                code[at] = c;
                check(code.into_iter().collect());
            }
        }
    }
    for code in [
        "",
        "USDT",
        "T1234567890X",
        "\u{ff35}SD",
        "U\u{0}D",
        "\u{391}BC",
    ] {
        check(code.into());
    }
    assert!(accepted > 500);
}
