use super::*;

fn dummy(wit: &str, world: &str) -> Vec<u8> {
    dummy_with_dependency(wit, world, None)
}

fn dummy_with_dependency(wit: &str, world: &str, dependency: Option<&str>) -> Vec<u8> {
    let tmp = Scratch::new();
    let src = tmp.0.join("wit");
    fs::create_dir(&src).unwrap();
    fs::write(
        src.join("probe.wit"),
        format!("{wit}\nworld probe {{ {world} }}\n"),
    )
    .unwrap();
    if let Some(interface) = dependency {
        fs::create_dir(src.join("deps")).unwrap();
        fs::write(src.join("deps/other.wit"), interface).unwrap();
    }
    let core = tmp.0.join("dummy.wasm");
    run(Command::new("wasm-tools")
        .args(["component", "embed"])
        .arg(src)
        .args(["--world", "probe", "--dummy", "-o"])
        .arg(&core));
    component(&tmp.0, &core)
}
fn ping_interface(interface: &str) -> String {
    let (path, version) = interface.rsplit_once('@').unwrap();
    let (package, name) = path.split_once('/').unwrap();
    format!("package {package}@{version}; interface {name} {{ ping: func(); }}")
}
fn name(op: &str) -> String {
    format!("kaivo:upstream/{op}@4.0.0-rc.1")
}
fn reject(host: &Host, m: Manifest, wasm: &[u8], code: &'static str, mut names: Vec<String>) {
    names.sort();
    assert_eq!(load(host, m, wasm).err(), Some(LoadError { code, names }));
}
#[test]
fn operation_sets_and_cache() {
    // This host is private because the test deliberately poisons its cache lock.
    let h = Host::new(Options::production("payment")).unwrap();
    for op in ALL {
        let ops: &[&str] = if *op == "create_refund" {
            &["create_refund", "query_refund"]
        } else {
            std::slice::from_ref(op)
        };
        let exports = ops
            .iter()
            .map(|op| format!("export {};", op.replace('_', "-")))
            .collect::<String>();
        load(
            &h,
            manifest("payment", ops, "standard"),
            &dummy(WIT, &exports),
        )
        .unwrap();
    }
    let exports = ALL
        .iter()
        .map(|op| format!("export {};", op.replace('_', "-")))
        .collect::<String>();
    let all = dummy(WIT, &exports);
    let cached = || load(&h, manifest("payment", ALL, "standard"), &all).unwrap();
    let a = cached();
    assert!(Arc::ptr_eq(&a, &cached()));
    // A compiler unwind while holding the cache lock must preserve loaded packages.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _locked = h.v4.lock().unwrap();
        panic!("simulated compiler unwind");
    }));
    assert!(Arc::ptr_eq(&a, &cached()));
    load(&h, manifest("payment", ALL, "large"), &all).unwrap();
    let (_, verify) = shared("verification");
    assert_eq!(verify.manifest().operations, QUERIES);
}
#[test]
fn cache_keys_include_component_bytes() {
    let h = Host::new(Options::production("payment")).unwrap();
    let m = admitted(manifest("payment", &["query_payment"], "standard")).unwrap();
    let raw = m.original_bytes();
    let first = dummy(WIT, "export query-payment;");
    let second = dummy(WIT, "import runtime; export query-payment;");
    let a = h.load_v4(&m, &first).unwrap();
    let b = h.load_v4(&m, &second).unwrap();
    assert!(std::ptr::eq(b.manifest(), m.manifest().as_ref()));
    assert_eq!(a.digest(), plugin_package::package_sha256(raw, &first));
    assert_eq!(b.digest(), plugin_package::package_sha256(raw, &second));
    assert_ne!(a.digest(), b.digest());
    assert!(!Arc::ptr_eq(&a, &b));
    assert!(Arc::ptr_eq(&b, &h.load_v4(&m, &second).unwrap()));
}

#[test]
fn exact_names_and_shapes() {
    let (h, _) = shared("payment");
    let m = || manifest("payment", &["query_payment"], "standard");
    for (wit, world, code, names) in [
        (
            WIT.to_owned(),
            "",
            "component_export",
            vec![name("query-payment")],
        ),
        (
            WIT.to_owned(),
            "export close-payment;",
            "component_export",
            vec![name("query-payment"), name("close-payment")],
        ),
        (
            WIT.into(),
            "export query-payment; export close-payment;",
            "component_export",
            vec![name("close-payment")],
        ),
        (
            WIT.into(),
            "export query-payment; export another: func();",
            "component_export",
            vec!["another".into()],
        ),
        (
            format!("{WIT}\ninterface unrelated {{ f: func(); }}"),
            "export query-payment; export unrelated;",
            "component_export",
            vec![name("unrelated")],
        ),
        (
            WIT.replace("4.0.0-rc.1", "4.0.0-rc.2"),
            "export query-payment;",
            "component_import",
            vec![name("types").replace("rc.1", "rc.2")],
        ),
        (
            WIT.replace("binding: string,", "new-field: string, binding: string,"),
            "export query-payment;",
            "component_type",
            vec![name("query-payment"), name("types")],
        ),
        (
            WIT.replace(
                "config: func(name: string) -> option<string>",
                "config: func(name: string) -> u32",
            ),
            "import runtime; export query-payment;",
            "component_type",
            vec![name("runtime")],
        ),
        (
            WIT.replace(
                "config: func(name: string) -> option<string>",
                "config: func(name: u32) -> option<string>",
            ),
            "import runtime; export query-payment;",
            "component_type",
            vec![name("runtime")],
        ),
        (
            WIT.replace(
                "run: func(order: order, responses: list<response>) -> step;",
                "run: func(order: order, responses: list<string>) -> step;",
            ),
            "export query-payment;",
            "component_type",
            vec![name("query-payment")],
        ),
        (
            WIT.replace(
                "run: func(order: order, responses: list<response>) -> step;",
                "run: func(order: order, responses: list<response>) -> step; another: func();",
            ),
            "export query-payment;",
            "component_type",
            vec![name("query-payment")],
        ),
    ] {
        reject(h, m(), &dummy(&wit, world), code, names);
    }
    // An export that lacks one of its functions.
    let without = WIT.replace(
        "verify: func(input: input) -> result<verified, string>;",
        "",
    );
    assert_ne!(without, WIT);
    reject(
        h,
        manifest("payment", &["callback"], "standard"),
        &dummy(&without, "export callback;"),
        "component_type",
        vec![name("callback")],
    );
    // Independent packages exercise the exact root name, including its version.
    for import in [
        "wasi:cli/environment@0.2.0",
        "kaivo:upstream-draft/runtime@4.0.0-rc.1",
        "kaivo:upstream-draft/runtime-ext@0.1.0",
        "kaivo:crypto-draft/crypto-ext@0.1.0",
        "kaivo:crypto/crypto@1.0.0-rc.2",
        "kaivo:upstream/runtime@4.0.0-rc.2",
        "kaivo:upstream/types@4.0.0",
    ] {
        let wasm = dummy_with_dependency(
            WIT,
            &format!("import {import}; export query-payment;"),
            Some(&ping_interface(import)),
        );
        reject(h, m(), &wasm, "component_import", vec![import.into()]);
    }
    let draft = "kaivo:upstream-draft/advance-payment@0.1.0";
    let wasm = dummy_with_dependency(
        WIT,
        &format!("export query-payment; export {draft};"),
        Some(&ping_interface(draft)),
    );
    reject(h, m(), &wasm, "component_export", vec![draft.into()]);
    let other = name("query-payment").replace("rc.1", "rc.2");
    let wasm = dummy_with_dependency(
        WIT,
        &format!("export {other};"),
        Some(&ping_interface(&other)),
    );
    reject(
        h,
        m(),
        &wasm,
        "component_export",
        vec![name("query-payment"), other],
    );
    let wasm = dummy(WIT, "export query-payment;");
    let long = "z".repeat(129);
    let bytes = dummy(
        WIT,
        &format!("export query-payment; export {long}: func();"),
    );
    reject(
        h,
        m(),
        &bytes,
        "component_export",
        vec!["invalid-name".into()],
    );
    assert!(load(h, m(), &wasm).is_ok());
}

#[test]
fn invalid_components_limits_and_role() {
    let (h, _) = shared("payment");
    let m = || manifest("payment", &["query_payment"], "standard");
    for core in [
        "(module)",
        r#"(component (import "asynchronous" (func async)))"#,
        "(component (core module (memory 1 1 shared)))",
        "(component (core module (func (drop (v128.const i32x4 0 0 0 0)))))",
        "(component (core module (type (struct (field i32)))))",
    ] {
        reject(
            h,
            m(),
            &wat::parse_str(core).unwrap(),
            "component_invalid",
            vec![],
        );
    }
    reject(h, m(), b"\0asm", "component_invalid", vec![]);
    reject(h, m(), &[], "component_size", vec![]);
    let query = dummy(WIT, "export query-payment;");
    let mut wasm = query.clone();
    // One custom section with an empty name. Its payload length uses four LEB bytes.
    let mut len = (4 << 20) - wasm.len() - 5;
    wasm.push(0);
    while len >= 128 {
        wasm.push((len as u8) | 128);
        len >>= 7;
    }
    wasm.push(len as u8);
    wasm.resize(4 << 20, 0);
    load(h, m(), &wasm).unwrap();
    wasm.push(0);
    reject(h, m(), &wasm, "component_size", vec![]);
    reject(
        h,
        manifest("verification", &["query_payment"], "standard"),
        &query,
        "plugin_role",
        vec![],
    );
    let mut uncommitted = m();
    uncommitted.build.source_commit = "uncommitted".into();
    reject(h, uncommitted, &query, "plugin_role", vec![]);
    let mut uncommitted = m();
    uncommitted.build.source_commit = "uncommitted".into();
    load(
        &Host::new(Options::replay("payment")).unwrap(),
        uncommitted,
        &query,
    )
    .unwrap();
}

/// Append component definitions without changing indices in the dummy world.
fn extend(wasm: &[u8], definitions: &str) -> Vec<u8> {
    let tmp = Scratch::new();
    let file = tmp.0.join("base.wasm");
    fs::write(&file, wasm).unwrap();
    let output = Command::new("wasm-tools")
        .arg("print")
        .arg(file)
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let body = text.trim_end().strip_suffix(')').unwrap();
    wat::parse_str(format!("{body}\n{definitions}\n)")).unwrap()
}

#[test]
fn all_root_export_kinds_and_partial_runtime() {
    let (h, _) = shared("payment");
    let m = || manifest("payment", &["query_payment"], "standard");
    let wasm = dummy(WIT, "export query-payment;");
    for extra in [
        "(core module $x) (export \"extra\" (core module $x))",
        "(type $x (list u8)) (export \"extra\" (type $x))",
    ] {
        reject(
            h,
            m(),
            &extend(&wasm, extra),
            "component_export",
            vec!["extra".into()],
        );
    }
    reject(
        h,
        m(),
        &extend(&wasm, r#"(component $x) (export "extra" (component $x))"#),
        "component_invalid",
        vec![],
    );
    let subset = WIT
        .replace("    now: func() -> utc-time;", "")
        .replace("    random: func(len: u32) -> list<u8>;", "")
        .replace(
            "    log: func(level: string, message: string, fields: list<tuple<string, string>>);",
            "",
        );
    load(
        h,
        m(),
        &dummy(&subset, "import runtime; export query-payment;"),
    )
    .unwrap();
    let extra = subset.replace(
        "config: func(name:",
        "other: func();\n    config: func(name:",
    );
    reject(
        h,
        m(),
        &dummy(&extra, "import runtime; export query-payment;"),
        "component_type",
        vec![name("runtime")],
    );
    let export = name("query-payment");
    let wrong_kind = wat::parse_str(format!(
        "(component (core module $x) (export \"{export}\" (core module $x)))"
    ))
    .unwrap();
    reject(h, m(), &wrong_kind, "component_type", vec![export]);
}

#[test]
fn aggregate_memories_and_core_traps() {
    let (h, good) = shared("payment");
    let wasm = dummy(WIT, "export query-payment;");
    for (cores, code) in [
        (
            "(core module $a (memory 256)) (core instance (instantiate $a)) (core module $b (memory 257)) (core instance (instantiate $b))",
            "memory_limit",
        ),
        (
            "(core module $a (memory 0) (func $start i32.const 0 i32.load drop) (start $start)) (core instance (instantiate $a))",
            "invalid_memory",
        ),
    ] {
        let loaded = load(
            h,
            manifest("payment", &["query_payment"], "standard"),
            &extend(&wasm, cores),
        )
        .unwrap();
        assert_eq!(
            h.step_v4(&loaded, state(&loaded, "ok"), &query(), &[])
                .1
                .err(),
            Some(code)
        );
        h.step_v4(good, state(good, "ok"), &query(), &[]).1.unwrap();
    }
}

#[test]
fn crypto_import_requires_a_declaration_and_matches_the_reference_subset() {
    const IMPORT: &str = "kaivo:crypto/crypto@1.0.0-rc.1";
    let (h, _) = shared("payment");
    let m = || manifest("payment", &["query_payment"], "standard");
    let world = format!("import {IMPORT}; export query-payment;");
    for (interface, correct) in [
        ("equal: func(a: list<u8>, b: list<u8>) -> bool;", true),
        ("equal: func(a: list<u8>, b: list<u8>) -> string;", false),
        ("other: func();", false),
        (
            "variant operand { data(list<u8>), secret(string), node(u32) } open: func(algorithm: string, key: operand, nonce: list<u8>, aad: list<u8>, sealed: list<u8>) -> result<list<u8>, string>;",
            false,
        ),
    ] {
        let dep = format!("package kaivo:crypto@1.0.0-rc.1; interface crypto {{ {interface} }}");
        let wasm = dummy_with_dependency(WIT, &world, Some(&dep));
        reject(h, m(), &wasm, "capability_undeclared", vec![IMPORT.into()]);
        let mut declared = m();
        declared.requires.push("crypto.digest@1".into());
        if correct {
            load(h, declared, &wasm).unwrap();
        } else {
            reject(h, declared, &wasm, "component_type", vec![IMPORT.into()]);
        }
    }
}
