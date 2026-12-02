//! Opaque v4 state. The order lock spans the read, execution and terminal commit.
use crate::{
    Role,
    crypto::{Vault, aad},
    db::Db,
    encoding::hash,
};
use plugin_host::{abi::v4::Input, environment::Cancellation};
use std::time::Duration;
use tokio_postgres::Transaction;
use tonic::Status;

pub(crate) fn state_read<T>(result: Result<T, Status>) -> Result<T, &'static str> {
    result.map_err(|_| "state_unavailable")
}

#[derive(Clone)]
pub(crate) struct Key {
    pub role: Role,
    pub channel: String,
    pub order: String,
    pub code: String,
    pub schema: u16,
}

pub(crate) struct Access {
    pub key: Key,
    pub write: bool,
}

impl Access {
    pub fn for_input(
        role: Role,
        channel: &str,
        code: &str,
        declaration: Option<&plugin_package::State>,
        input: &Input,
    ) -> Option<Self> {
        let declaration = declaration?;
        if role != Role::Trade {
            return None;
        }
        let (op, order) = match input {
            Input::CreatePayment(i) => ("create_payment", &i.order),
            Input::QueryPayment(o) => ("query_payment", o),
            Input::ClosePayment(o) => ("close_payment", o),
            Input::CreateRefund(i) => ("create_refund", &i.order),
            Input::QueryRefund(i) => ("query_refund", &i.order),
            Input::Verify(i) => ("callback", i.order.as_ref()?),
            Input::Route(_) => return None,
        };
        Some(Self {
            key: Key {
                role,
                channel: channel.into(),
                order: order.order_id.clone(),
                code: code.into(),
                schema: declaration.schema,
            },
            // Admission restricts write to the release candidate's three writer operations.
            write: declaration.write.iter().any(|s| s == op),
        })
    }
}

impl Key {
    pub fn aad(&self, version: i64) -> Vec<u8> {
        aad(
            "aipay.upstream.order-state.v1",
            self.role,
            &[
                &self.channel,
                &self.order,
                &self.code,
                &self.schema.to_string(),
                &version.to_string(),
            ],
        )
    }

    pub async fn lock(&self, tx: &Transaction<'_>, cancel: &Cancellation) -> Result<bool, Status> {
        // Different packages and state schemas on the same physical order share a lock.
        let name = aad(
            "aipay.upstream.order-lock.v1",
            self.role,
            &[&self.channel, &self.order],
        );
        let id = i64::from_be_bytes(hash(&name)[..8].try_into().unwrap());
        while !cancel.cancelled() {
            if tx
                .query_one("SELECT pg_try_advisory_xact_lock($1)", &[&id])
                .await
                .db()?
                .get(0)
            {
                return Ok(!cancel.cancelled());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok(false)
    }

    pub async fn latest(
        &self,
        client: &impl deadpool_postgres::GenericClient,
        vault: &Vault,
    ) -> Result<Option<Vec<u8>>, Status> {
        let row = client
            .query_opt(
                "SELECT version,sealed,state_sha256 FROM order_states
            WHERE role=$1 AND channel=$2 AND order_id=$3 AND code=$4 AND state_schema=$5
            ORDER BY version DESC LIMIT 1",
                &[
                    &self.role.name(),
                    &self.channel,
                    &self.order,
                    &self.code,
                    &i32::from(self.schema),
                ],
            )
            .await
            .db()?;
        let Some(row) = row else { return Ok(None) };
        self.open(vault, row.get(0), row.get(1), row.get(2))
            .map(Some)
    }

    pub(crate) fn open(
        &self,
        vault: &Vault,
        version: i64,
        sealed: &[u8],
        digest: &[u8],
    ) -> Result<Vec<u8>, Status> {
        let mut bytes = vault.open(sealed, &self.aad(version))?;
        if bytes.len() > plugin_host::abi::v4::Limits::ORDER_STATE_BYTES || hash(&bytes) != digest {
            return Err(Status::data_loss("invalid sealed order state"));
        }
        Ok(std::mem::take(&mut *bytes))
    }

    pub async fn append(
        &self,
        tx: &Transaction<'_>,
        vault: &Vault,
        bytes: &[u8],
    ) -> Result<(), Status> {
        if bytes.len() > plugin_host::abi::v4::Limits::ORDER_STATE_BYTES {
            return Err(Status::internal("invalid reviewed state"));
        }
        let schema = i32::from(self.schema);
        let version: i64 = tx
            .query_one(
                "SELECT COALESCE(max(version), 0) + 1 FROM order_states
            WHERE role=$1 AND channel=$2 AND order_id=$3 AND code=$4 AND state_schema=$5",
                &[
                    &self.role.name(),
                    &self.channel,
                    &self.order,
                    &self.code,
                    &schema,
                ],
            )
            .await
            .db()?
            .get(0);
        let sealed = vault.seal(bytes, &self.aad(version))?;
        tx.execute("INSERT INTO order_states(role,channel,order_id,code,state_schema,version,sealed,state_sha256)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8)", &[&self.role.name(), &self.channel, &self.order, &self.code, &schema,
                &version, &sealed, &hash(bytes)]).await.db()?;
        Ok(())
    }
}

/// The same PostgreSQL transaction owns the advisory lock and commits the terminal record.
pub(crate) struct Writer<'a> {
    pub tx: deadpool_postgres::Transaction<'a>,
    pub key: Key,
}

impl<'a> Writer<'a> {
    pub async fn acquire(
        key: Key,
        client: &'a mut deadpool_postgres::Client,
        cancel: &Cancellation,
    ) -> Result<Option<Self>, Status> {
        // The latest-state SELECT needs a fresh snapshot after a competing writer commits.
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::ReadCommitted)
            .start()
            .await
            .db()?;
        // A sandbox operation can spend 30 seconds between SQL statements.
        tx.batch_execute("SET LOCAL idle_in_transaction_session_timeout='60s'")
            .await
            .db()?;
        if !key.lock(&tx, cancel).await? {
            return Ok(None);
        }
        Ok(Some(Self { tx, key }))
    }
}

mod evidence;
pub(crate) use evidence::{EvidencePart, WireEvidence};
