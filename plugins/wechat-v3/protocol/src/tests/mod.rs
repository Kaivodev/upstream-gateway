use super::*;
use kaivo_upstream_sdk::encoding::base64_encode;
use std::cell::RefCell;

mod callbacks;
mod requests;
mod responses;

const WIRE: &str = "00000000000000000000000000000001";
const REFUND_WIRE: &str = "00000000-0000-0000-0000-000000000002";
const TX: &str = "0000000000000003";
const REFUND_TX: &str = "0000000000000004";
const APP: &str = "wx0000000000000000";
const MCH: &str = "00000001";
const NONCE: &str = "000102030405060708090A0B0C0D0E0F";
const TS: i64 = 1704067200;
const CALLBACK: &str = "https://merchant.invalid/callback/fake";
const SIGNATURE: &str = "ZmFrZS1zaWduYXR1cmU=";

#[derive(Default)]
struct Fake {
    signed: RefCell<Vec<(String, Vec<u8>)>>,
    verify_message: Vec<u8>,
    verify_serial: &'static str,
    plaintext: Option<Vec<u8>>,
    opens: std::cell::Cell<u32>,
}

impl Crypto for Fake {
    fn sign_base64(&self, key: &str, message: &[u8]) -> Result<String, Failure> {
        self.signed
            .borrow_mut()
            .push((key.into(), message.to_vec()));
        Ok(base64_encode(b"fake-signature"))
    }
    fn verify(&self, key: &str, serial: &str, message: &[u8], signature: &[u8]) -> bool {
        key == "wechatpay_public_keys"
            && serial == self.verify_serial
            && message == self.verify_message
            && signature == b"fake-signature"
    }
    fn open(&self, key: &str, nonce: &[u8], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        self.opens.set(self.opens.get() + 1);
        if key == "api_v3_key"
            && nonce == b"000000000001"
            && aad == b"transaction"
            && sealed == b"fake-sealed-resource"
        {
            self.plaintext.clone()
        } else {
            None
        }
    }
}

fn setting(key: &str) -> Option<String> {
    Some(
        match key {
            "gateway" => "https://api.mch.weixin.qq.com",
            "mchid" => MCH,
            "appid" => APP,
            "merchant_serial_no" => "FA0001",
            "query_serial_no" => "FA0002",
            "product_name" => "Fake \"item\"\n",
            _ => return None,
        }
        .into(),
    )
}

fn call(role: Role) -> Call<Fake> {
    Call {
        config: Config::from_lookup(role, setting).unwrap(),
        crypto: Fake::default(),
        now: (TS, 0),
        nonce: NONCE.into(),
    }
}

fn fen(s: &str) -> Money {
    Money {
        amount: s.into(),
        currency: "CNY".into(),
    }
}
fn order() -> Order {
    Order {
        order_id: "00000000-0000-0000-0000-000000000001".into(),
        wire_id: WIRE.into(),
        money: fen("150"),
        created_at: utc((TS, 0)),
        pay_before: None,
        upstream_id: None,
        references: vec![],
        facts: vec![],
        state: None,
    }
}
fn sale(order: &Order) -> Sale<'_> {
    Sale {
        order,
        method: "wxpay",
        intent: "sale",
        callback_url: Some(CALLBACK),
    }
}
fn refund_input<'a>(order: &'a Order, money: &'a Money) -> RefundInput<'a> {
    RefundInput {
        order,
        refund_id: REFUND_WIRE,
        wire_refund_id: REFUND_WIRE,
        upstream_refund_id: None,
        total: &order.money,
        money,
    }
}
fn header(name: &str, value: &str) -> (String, Vec<String>) {
    (name.into(), vec![value.into()])
}

fn signed_response(c: &mut Call<Fake>, status: u16, body: &str) -> Response {
    let headers = vec![
        header("Wechatpay-Timestamp", "1704067200"),
        header("Wechatpay-Nonce", "fake-response-nonce"),
        header("Wechatpay-Serial", "FA0010"),
        header("Wechatpay-Signature", SIGNATURE),
    ];
    c.crypto.verify_serial = "FA0010";
    c.crypto.verify_message = [
        b"1704067200\nfake-response-nonce\n".as_slice(),
        body.as_bytes(),
        b"\n",
    ]
    .concat();
    Response {
        transport: "http".into(),
        status,
        headers,
        body: body.as_bytes().to_vec(),
    }
}
fn done<T>(outcome: Outcome<T>) -> T {
    match outcome.unwrap() {
        Step::Done(t) => t,
        Step::Request(_) => panic!("expected result"),
    }
}
fn assert_failure<T: std::fmt::Debug>(outcome: Outcome<T>, kind: &str, code: &str) {
    let failure = outcome.unwrap_err();
    let actual = match failure {
        Failure::Unknown(c) => ("unknown", c),
        Failure::Rejected(c) => ("rejected", c),
        Failure::Failed(c) => ("failed", c),
    };
    assert_eq!((actual.0, actual.1.as_str()), (kind, code));
}
fn transaction(state: &str) -> String {
    format!(
        r#"{{"out_trade_no":"{WIRE}","appid":"{APP}","mchid":"{MCH}","trade_state":"{state}","transaction_id":"{TX}","amount":{{"total":150,"currency":"CNY"}}}}"#
    )
}
fn refund_doc(status: &str) -> String {
    format!(
        r#"{{"out_trade_no":"{WIRE}","out_refund_no":"{REFUND_WIRE}","refund_id":"{REFUND_TX}","transaction_id":"{TX}","status":"{status}","amount":{{"total":150,"refund":50,"currency":"CNY"}}}}"#
    )
}
fn append_field(body: &str, field: &str) -> String {
    format!("{},{field}}}", body.strip_suffix('}').unwrap())
}

#[test]
fn config_reads_only_declared_required_fields_for_each_role() {
    for (role, fields) in [
        (
            Role::Trade,
            vec![
                "gateway",
                "mchid",
                "appid",
                "merchant_serial_no",
                "product_name",
            ],
        ),
        (
            Role::Verify,
            vec!["gateway", "mchid", "appid", "query_serial_no"],
        ),
    ] {
        for missing in &fields {
            let cfg = Config::from_lookup(role, |k| {
                assert!(fields.contains(&k));
                if k == *missing { None } else { setting(k) }
            });
            assert!(
                matches!(cfg, Err(Failure::Failed(s)) if s == "config_invalid"),
                "{missing}"
            );
        }
        assert!(
            Config::from_lookup(role, |k| {
                assert!(fields.contains(&k));
                setting(k)
            })
            .is_ok()
        );
    }
}

#[test]
fn config_enforces_byte_limits_and_authorization_syntax() {
    let valid = |key, s: &str| {
        Config::from_lookup(Role::Trade, |k| {
            if k == key { Some(s.into()) } else { setting(k) }
        })
        .is_ok()
    };
    for (key, c, max) in [
        ("mchid", "0", 32),
        ("appid", "x", 64),
        ("product_name", "x", 127),
        ("merchant_serial_no", "0", 64),
    ] {
        assert!(valid(key, c));
        assert!(valid(key, &c.repeat(max)));
        assert!(!valid(key, ""));
        assert!(!valid(key, &c.repeat(max + 1)));
    }
    assert!(!valid("product_name", &"é".repeat(64)));
    for (k, s) in [
        ("mchid", "123A"),
        ("appid", "x\0"),
        ("product_name", "\u{7f}"),
        ("merchant_serial_no", "A\nB"),
        ("merchant_serial_no", "A\"B"),
        ("merchant_serial_no", "A\\B"),
        ("merchant_serial_no", "A,B"),
    ] {
        assert!(!valid(k, s), "{k}");
    }
    for s in ["https://api2.mch.weixin.qq.com/", "http://localhost:9080"] {
        assert!(valid("gateway", s));
    }
    for s in [
        "",
        "localhost",
        "ftp://localhost",
        "https://",
        "https://a?b",
        "https://a#f",
        "https://a/prefix",
        "https://a:0",
        "https://a:65536",
        "https://a:no",
        "https://user@a",
        "https://-a",
        "https://a..b",
    ] {
        assert!(!valid("gateway", s));
    }
}
