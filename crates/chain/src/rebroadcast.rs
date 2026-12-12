use crate::backend::{ChainBackend, TxStatus};

#[derive(Clone, Debug)]
pub struct HeldTx {
  pub txid: [u8; 32],
  pub bytes: Vec<u8>,
}

pub async fn rebroadcast_pass(backend: &dyn ChainBackend, txs: &[HeldTx]) -> Vec<([u8; 32], TxStatus)> {
  let mut out = Vec::with_capacity(txs.len());
  for tx in txs {
    let status = match backend.tx_status(tx.txid).await {
      Ok(s) => s,
      Err(e) => {
        tracing::warn!(txid = %hex::encode(tx.txid), "status check failed: {e}");
        continue;
      }
    };
    if status == TxStatus::NotFound {
      match backend.broadcast(&tx.bytes).await {
        Ok(()) => tracing::info!(txid = %hex::encode(tx.txid), "re-broadcast"),
        Err(e) => tracing::warn!(txid = %hex::encode(tx.txid), "re-broadcast failed: {e}"),
      }
    }
    out.push((tx.txid, status));
  }
  out
}
