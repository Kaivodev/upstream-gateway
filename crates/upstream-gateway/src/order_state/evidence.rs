use crate::encoding::{Encoder, hash};
use plugin_host::abi::v4::OrderStateScan;
use std::{borrow::Cow, collections::BTreeMap, sync::Mutex};
use tonic::Status;
use zeroize::Zeroizing;

/// Keep the v1 layout of each wire fragment. If its contents repeat state, retain the
/// digest of the complete fragment in the body slot, together with its receipt metadata.
pub(crate) enum EvidencePart<'a> {
    Attempt(usize),
    Reception(&'a str),
    Callback,
}
impl EvidencePart<'_> {
    pub fn screen<'a>(
        &self,
        bytes: &'a [u8],
        scan: &OrderStateScan,
    ) -> Result<Cow<'a, [u8]>, Status> {
        if !scan.matches(bytes) {
            return Ok(Cow::Borrowed(bytes));
        }
        Ok(Cow::Owned(self.commitment(bytes)?))
    }

    pub(crate) fn commitment(&self, bytes: &[u8]) -> Result<Vec<u8>, Status> {
        let mut e = Encoder::default();
        match self {
            Self::Attempt(n) => {
                e.u32(*n as u32);
                e.string("");
                e.string("");
                e.u32(0);
                e.bytes(&hash(bytes));
            }
            Self::Callback => {
                e.string("");
                e.bytes(&[]);
                e.u32(0);
                e.bytes(&hash(bytes));
                e.0.push(0);
            }
            Self::Reception(code) => {
                if bytes.first() == Some(&0) {
                    // An absent response carries only a trusted classification.
                    return Ok(bytes.to_vec());
                }
                let bad = || Status::data_loss("invalid sealed receipt");
                let prefix = bytes.get(..5).ok_or_else(bad)?;
                let tail = bytes.len().checked_sub(8 + code.len()).ok_or_else(bad)?;
                e.0.extend(prefix);
                e.u32(0);
                e.bytes(&hash(bytes));
                e.0.extend(&bytes[tail..]); // completeness and the journal outcome
            }
        }
        Ok(e.0)
    }
}

type Fragments = BTreeMap<(usize, bool), Zeroizing<Vec<u8>>>;

#[derive(Default)]
pub(crate) struct WireEvidence {
    pub prior: OrderStateScan,
    // Only a live writer can review raw wire against the state the guest eventually returns.
    // At most one request and one receipt per permitted dispatch.
    pending: Option<Mutex<Fragments>>,
}
impl WireEvidence {
    pub fn new(bytes: Option<&[u8]>, writer: bool) -> Self {
        Self {
            prior: OrderStateScan::new(bytes),
            pending: writer.then(Mutex::default),
        }
    }

    pub fn capture(
        &self,
        n: usize,
        part: &EvidencePart<'_>,
        bytes: Vec<u8>,
    ) -> Result<Vec<u8>, Status> {
        if let Some(pending) = &self.pending {
            let commitment = part.commitment(&bytes)?;
            pending.lock().unwrap().insert(
                (n, matches!(part, EvidencePart::Reception(_))),
                Zeroizing::new(bytes),
            );
            Ok(commitment)
        } else if self.prior.matches(&bytes) {
            part.commitment(&bytes)
        } else {
            Ok(bytes)
        }
    }

    pub fn publish(
        &self,
        e: &mut Encoder,
        n: usize,
        part: &EvidencePart<'_>,
        stored: &[u8],
        returned: &OrderStateScan,
        successful: bool,
    ) -> Result<(), Status> {
        if successful && let Some(pending) = &self.pending {
            let fragments = pending.lock().unwrap();
            let raw = fragments
                .get(&(n, matches!(part, EvidencePart::Reception(_))))
                .ok_or_else(|| Status::data_loss("missing writer receipt"))?;
            if part.commitment(raw)? != stored {
                return Err(Status::data_loss("writer receipt digest mismatch"));
            }
            if !self.prior.matches(raw) && !returned.matches(raw) {
                e.0.extend_from_slice(raw);
                return Ok(());
            }
        }
        e.0.extend_from_slice(stored);
        Ok(())
    }
}
