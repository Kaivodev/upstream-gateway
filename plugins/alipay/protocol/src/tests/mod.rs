use super::*;
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    fmt::Debug,
};

mod callbacks;
mod configuration;
mod requests;
mod responses;

// Wire expectations are independent of the method names used by the implementation.
const PRECREATE: &str = "alipay.trade.precreate";
const PAGE: &str = "alipay.trade.page.pay";
const QUERY: &str = "alipay.trade.query";
const CLOSE: &str = "alipay.trade.close";
const REFUND: &str = "alipay.trade.refund";
const QUERY_REFUND: &str = "alipay.trade.fastpay.refund.query";

const APP: &str = "0000000000000001";
const READ_APP: &str = "0000000000000002";
const SELLER: &str = "2088000000000001";
const WIRE: &str = "00000000000000000000000000000001";
const REFUND_WIRE: &str = "00000000000000000000000000000002";
const TX: &str = "fake-trade";
const SIG: &str = "ZmFrZS1zaWduYXR1cmU=";
const NOTIFY: &str = "https://merchant.invalid/notify";
const NOW: time::Timestamp = (0, 123);

fn values(role: Role) -> BTreeMap<&'static str, String> {
    let mut values: BTreeMap<_, _> = [
        ("gateway", "https://gateway.invalid/base/"),
        ("app_id", APP),
        ("seller_id", SELLER),
        ("cert_mode", "false"),
        ("unpaid_timeout_seconds", "3600"),
    ]
    .into_iter()
    .map(|(k, v)| (k, v.into()))
    .collect();
    match role {
        Role::Trade => {
            values.insert("create_mode", "precreate".into());
            values.insert("product_name", "Fake item".into());
        }
        Role::Verify => {
            values.insert("query_app_id", READ_APP.into());
        }
    }
    values
}
fn config(role: Role, changes: &[(&'static str, &str)]) -> Config {
    let mut v = values(role);
    v.extend(changes.iter().map(|(k, s)| (*k, s.to_string())));
    Config::from_lookup(role, |k| v.get(k).cloned()).unwrap()
}

struct Fake<'a> {
    signing: Option<(&'a str, &'a str)>,
    signed: Cell<usize>,
    expected: &'a [u8],
    active: &'a str,
    verify_calls: RefCell<Vec<Option<String>>>,
}
impl<'a> Fake<'a> {
    fn verifying(expected: &'a str, active: &'a str) -> Self {
        Self {
            signing: None,
            signed: Cell::new(0),
            expected: expected.as_bytes(),
            active,
            verify_calls: RefCell::new(vec![]),
        }
    }
    fn signing(key: &'a str, expected: &'a str) -> Self {
        Self {
            signing: Some((key, expected)),
            ..Self::verifying("", "")
        }
    }
}
impl Crypto for Fake<'_> {
    fn sign_base64(&self, key: &str, msg: &[u8]) -> Result<String, Failure> {
        let (expected_key, expected) = self.signing.expect("unexpected signing call");
        assert_eq!(key, expected_key);
        assert_eq!(msg, expected.as_bytes());
        self.signed.set(self.signed.get() + 1);
        Ok(SIG.into())
    }
    fn verify(&self, key: &str, id: Option<&str>, msg: &[u8], signature: &[u8]) -> bool {
        assert_eq!(key, "alipay_public_keys");
        self.verify_calls.borrow_mut().push(id.map(str::to_owned));
        msg == self.expected
            && id.is_none_or(|id| id == self.active)
            && signature == b"fake-signature"
    }
}

fn api<'a>(config: &'a Config, crypto: &'a dyn Crypto) -> Gateway<'a> {
    Gateway {
        config,
        crypto,
        now: NOW,
    }
}
fn cash(amount: &str) -> Money {
    Money {
        amount: amount.into(),
        currency: "CNY".into(),
    }
}
fn order() -> Order {
    Order {
        order_id: "00000000-0000-0000-0000-000000000001".into(),
        wire_id: WIRE.into(),
        money: cash("150"),
        created_at: utc((0, 0)),
        pay_before: Some(utc((7200, 123))),
        upstream_id: None,
        references: vec![],
        facts: vec![],
        state: None,
    }
}
fn create(order: &Order) -> CreatePayment<'_> {
    CreatePayment {
        order,
        method: "alipay",
        intent: "sale",
        callback_url: Some(NOTIFY),
        attributes: &[],
    }
}
fn refund_input<'a>(order: &'a Order, money: &'a Money) -> RefundInput<'a> {
    RefundInput {
        order,
        refund_id: "00000000-0000-0000-0000-000000000002",
        wire_refund_id: REFUND_WIRE,
        total: &order.money,
        money,
    }
}
fn envelope(name: &str, node: &str, metadata: &str) -> String {
    format!(r#"{{"{name}": {node}{metadata}}}"#)
}
fn wrap(method: &str, node: &str) -> Response {
    let name = format!("{}_response", method.replace('.', "_"));
    http_response(envelope(&name, node, &format!(r#","sign":"{SIG}""#)))
}
fn http_response(body: String) -> Response {
    Response {
        transport: "http".into(),
        status: 200,
        headers: vec![],
        body: body.into_bytes(),
    }
}
fn completed<T: Debug>(step: Step<T>) -> (T, Extra) {
    match step.unwrap() {
        Next::Done(v, e) => (v, e),
        r => panic!("expected result, got {r:?}"),
    }
}
fn request<T: Debug>(step: Step<T>) -> Request {
    match step.unwrap() {
        Next::Request(r) => r,
        v => panic!("expected request, got {v:?}"),
    }
}
fn assert_failure<T: Debug>(step: Step<T>, category: &str, expected: &str) {
    let (kind, code) = match step.unwrap_err() {
        Failure::Unknown(s) => ("unknown", s),
        Failure::Failed(s) => ("failed", s),
        Failure::Rejected(s) => ("rejected", s),
    };
    assert_eq!((kind, code.as_str()), (category, expected));
}
fn node(fields: &str) -> String {
    format!(r#"{{"code":"10000"{fields}}}"#)
}
fn query_node(status: &str, other: &str) -> String {
    node(&format!(
        r#","out_trade_no":"{WIRE}","trade_no":"{TX}","trade_status":"{status}"{other}"#
    ))
}

fn check_movements(p: &Payment, total: &str, refund: &str) {
    assert_eq!(
        p.movements
            .iter()
            .map(|m| (
                m.kind.as_str(),
                m.money.amount.as_str(),
                m.money.currency.as_str(),
                m.final_
            ))
            .collect::<Vec<_>>(),
        [
            ("charge", total, "CNY", true),
            ("refund", refund, "CNY", true)
        ]
    );
}
