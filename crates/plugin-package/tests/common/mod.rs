use serde_json::{Value, json};

pub fn verification() -> Value {
    json!({
        "type":"verification", "code":"sample", "version":"1.0.0", "abi_version":4, "abi_rc":1,
        "operations":["query_payment"], "requires":[],
        "endpoints":{"api":{"fixed":"https://api.example.com"}},
        "credentials":{}, "secret_placements":[], "config":{}, "attributes":{},
        "payment_methods":[], "currencies":{"USD":2}, "instructions":[],
        "resource_class":"standard","critical":[],
        "build":{"builder":"sample-build/1","sdk":"1.0.2","rust":"1.2.3-pre.1",
            "wasm_tools":"0.1.0+test","target":"wasm32-unknown-unknown",
            "source_commit":"uncommitted","source_tree_sha256":"a".repeat(64)}
    })
}

pub fn payment() -> Value {
    let mut m = verification();
    m["type"] = json!("payment");
    m["operations"] = json!([
        "create_payment",
        "query_payment",
        "close_payment",
        "create_refund",
        "query_refund",
        "callback"
    ]);
    m["payment_methods"] = json!(["card"]);
    m["instructions"] = json!(["redirect"]);
    m["callback"] = json!({"methods":["POST"],"body":{"content_types":["application/json"]},"allow_query":false,
        "headers":["content-type"],"routing":"content","events":["payment"],
        "acks":{"ok":{"status":200,"body":"OK","content_type":"text/plain"}}});
    m["requires"] = json!([
        "instruction.redirect@1",
        "callback.route-content@1",
        "callback.event-payment@1"
    ]);
    m
}
