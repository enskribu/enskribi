use monero_oxide::transaction::Transaction;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TxError {
  #[error("transaction bytes did not parse")]
  Parse,
  #[error("trailing bytes after transaction")]
  Trailing,
  #[error("not a version 2 transaction")]
  Version,
}

#[derive(Debug, Clone)]
pub struct ParsedTx {
  pub txid: [u8; 32],
  pub extra: Vec<u8>,
}

pub fn parse(bytes: &[u8]) -> Result<ParsedTx, TxError> {
  let mut r = bytes;
  let tx = Transaction::read(&mut r).map_err(|_| TxError::Parse)?;
  if !r.is_empty() {
    return Err(TxError::Trailing);
  }
  if !matches!(tx, Transaction::V2 { .. }) {
    return Err(TxError::Version);
  }
  Ok(ParsedTx { txid: tx.hash(), extra: tx.prefix().extra.clone() })
}

#[cfg(test)]
mod tests {
  use super::*;
  use monero_oxide::{
    ed25519::CompressedPoint,
    transaction::{Input, Output, Timelock, TransactionPrefix},
  };

  #[test]
  fn rejects_v1() {
    let prefix = TransactionPrefix {
      additional_timelock: Timelock::None,
      inputs: vec![Input::Gen(0)],
      outputs: vec![Output { amount: Some(1), key: CompressedPoint::G, view_tag: None }],
      extra: vec![],
    };
    let tx: Transaction = Transaction::V1 { prefix, signatures: vec![] };
    assert_eq!(parse(&tx.serialize()).unwrap_err(), TxError::Version);
  }
}
