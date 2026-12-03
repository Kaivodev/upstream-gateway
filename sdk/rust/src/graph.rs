//! Construct bounded computations. Only the host resolves keys and executes nodes.
pub use crate::crypto::Operand;
use crate::{
    crypto::{self, Node},
    request::SecretName,
};
names!(Hash { Md5=>"md5", Sha1=>"sha1", Sha256=>"sha256", Sha384=>"sha384", Sha512=>"sha512" });
names!(Rsa { Sha1=>"rsa-pkcs1-sha1", Sha256=>"rsa-pkcs1-sha256", Sha512=>"rsa-pkcs1-sha512" });
names!(Encoding { Raw=>"raw", Hex=>"hex", HexUpper=>"hex-upper", Base64=>"base64", Base64Url=>"base64url" });
names!(Decode { Hex=>"hex", Base64=>"base64", Base64Url=>"base64url" });
pub fn data(b: &[u8]) -> Operand {
    Operand::Data(b.to_vec())
}
pub fn secret(name: SecretName<'_>) -> Operand {
    Operand::Secret(name.as_str().into())
}
pub fn operand_node(i: u32) -> Operand {
    Operand::Node(i)
}
#[derive(Debug, PartialEq, Eq)]
pub enum GraphError {
    Limit,
    Reference,
    UnusedNode,
}
#[derive(Default)]
pub struct Graph {
    nodes: Vec<Node>,
    operands: usize,
}
impl Graph {
    fn push(
        &mut self,
        op: &str,
        algorithm: &str,
        key: Option<Operand>,
        parts: Vec<Operand>,
        encoding: &str,
    ) -> Result<Operand, GraphError> {
        let next = self.nodes.len();
        let count = self.operands + parts.len() + usize::from(key.is_some());
        if next >= 16 || count > 64 {
            return Err(GraphError::Limit);
        }
        if parts
            .iter()
            .chain(&key)
            .any(|p| matches!(p,Operand::Node(i) if *i as usize>=next))
        {
            return Err(GraphError::Reference);
        }
        self.nodes.push(Node {
            op: op.into(),
            algorithm: algorithm.into(),
            key,
            operands: parts,
            encoding: encoding.into(),
        });
        self.operands = count;
        Ok(Operand::Node(next as u32))
    }
    pub fn digest(
        &mut self,
        alg: Hash,
        parts: Vec<Operand>,
        encoding: Encoding,
    ) -> Result<Operand, GraphError> {
        self.push("digest", alg.as_str(), None, parts, encoding.as_str())
    }
    pub fn hmac(
        &mut self,
        alg: Hash,
        key: Operand,
        parts: Vec<Operand>,
        encoding: Encoding,
    ) -> Result<Operand, GraphError> {
        self.push("hmac", alg.as_str(), Some(key), parts, encoding.as_str())
    }
    pub fn sign(
        &mut self,
        alg: Rsa,
        key: SecretName<'_>,
        parts: Vec<Operand>,
        encoding: Encoding,
    ) -> Result<Operand, GraphError> {
        self.push(
            "sign",
            alg.as_str(),
            Some(secret(key)),
            parts,
            encoding.as_str(),
        )
    }
    pub fn concat(&mut self, parts: Vec<Operand>) -> Result<Operand, GraphError> {
        self.push("concat", "", None, parts, "raw")
    }
    pub fn encode(
        &mut self,
        parts: Vec<Operand>,
        encoding: Encoding,
    ) -> Result<Operand, GraphError> {
        self.push("encode", "", None, parts, encoding.as_str())
    }
    pub fn decode(&mut self, key: SecretName<'_>, kind: Decode) -> Result<Operand, GraphError> {
        self.push("decode", "", None, vec![secret(key)], kind.as_str())
    }
    fn connected(&self, terminal: &Operand) -> Result<(), GraphError> {
        let mut used = [false; 16];
        for operand in self
            .nodes
            .iter()
            .flat_map(|n| n.operands.iter().chain(&n.key))
            .chain([terminal])
        {
            if let Operand::Node(i) = operand {
                if *i as usize >= self.nodes.len() {
                    return Err(GraphError::Reference);
                }
                used[*i as usize] = true;
            }
        }
        if used[..self.nodes.len()].contains(&false) {
            return Err(GraphError::UnusedNode);
        }
        Ok(())
    }
    pub fn compute(&self) -> Result<Vec<u8>, GraphError> {
        let last = self
            .nodes
            .len()
            .checked_sub(1)
            .ok_or(GraphError::Reference)?;
        self.connected(&Operand::Node(last as u32))?;
        Ok(crypto::compute(&self.nodes))
    }
    pub fn open(
        &self,
        key: &Operand,
        nonce: &[u8],
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Vec<u8>, String> {
        if self.operands >= 64 || nonce.len() != 12 {
            return Err("crypto_graph".into());
        }
        self.connected(key).map_err(|_| "crypto_graph")?;
        crypto::open("aes-256-gcm", &self.nodes, key, nonce, aad, sealed)
    }
}
pub fn verify(
    alg: Rsa,
    key: SecretName<'_>,
    id: Option<&str>,
    parts: &[Operand],
    signature: &[u8],
) -> bool {
    crypto::verify(alg.as_str(), key.as_str(), id, parts, signature)
}
pub use crypto::equal;
