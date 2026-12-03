//! Sorted URL-encoded request fields signed by the simulator.
use super::positive_minor;
use kaivo_upstream_sdk::{
    form::{self, set},
    graph::{self, Encoding, Graph, Hash},
    request::{SecretName, http},
    types::{Failure, Money, Request},
};
#[derive(Default)]
pub(super) struct RequestFields<'a> {
    pub operation: &'a str,
    pub order_id: &'a str,
    pub money: Option<&'a Money>,
    pub method: &'a str,
    pub callback_url: &'a str,
    pub refund_id: &'a str,
}

impl RequestFields<'_> {
    fn encode(&self, account: &str) -> Option<Vec<u8>> {
        let mut fields = form::Values::new();
        for (k, v) in [
            ("account_id", account),
            ("operation", self.operation),
            ("order_id", self.order_id),
        ] {
            set(&mut fields, k.as_bytes(), v.as_bytes());
        }
        for (k, v) in [
            ("method", self.method),
            ("callback_url", self.callback_url),
            ("refund_id", self.refund_id),
        ] {
            if !v.is_empty() {
                set(&mut fields, k.as_bytes(), v.as_bytes());
            }
        }
        if let Some(m) = self.money {
            if m.currency != "CNY" || !positive_minor(&m.amount) {
                return None;
            }
            set(&mut fields, b"amount", m.amount.as_bytes());
            set(&mut fields, b"currency", m.currency.as_bytes());
        }
        Some(form::encode(&fields).into_bytes())
    }
}

impl RequestFields<'_> {
    pub(super) fn signed(
        &self,
        account: &str,
        key: &str,
        sign: impl FnOnce(&str, &[u8]) -> String,
    ) -> Result<Request, Failure> {
        let mut body = self
            .encode(account)
            .ok_or_else(|| Failure::Failed("amount".into()))?;
        let signature = sign(key, &body);
        let mut request = http(
            "api",
            "POST",
            &format!("/api/{}/{}", form::path_escape(account), self.operation),
        );
        request.headers.push((
            "Content-Type".into(),
            vec!["application/x-www-form-urlencoded".into()],
        ));
        body.extend_from_slice(b"&sign=");
        body.extend_from_slice(signature.as_bytes());
        request.body = body;
        Ok(request)
    }
}

pub fn sign(key: &str, body: &[u8]) -> String {
    let key = SecretName::new(key).expect("manifest credential name");
    let mut graph = Graph::default();
    graph
        .digest(
            Hash::Md5,
            vec![graph::data(body), graph::data(b"&key="), graph::secret(key)],
            Encoding::Hex,
        )
        .expect("single digest node");
    String::from_utf8(graph.compute().expect("connected graph")).expect("ASCII signature")
}
