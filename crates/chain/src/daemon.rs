use monero_daemon_rpc::{HttpTransport, MoneroDaemon};
use monero_oxide::transaction::Transaction;
use monero_wallet::interface::prelude::*;
use serde_json::Value;

use crate::{
  backend::{FeeRates, PoolStats, TxStatus},
  error::ChainError,
};

const RESPONSE_LIMIT: usize = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct Daemon<T: HttpTransport> {
  inner: MoneroDaemon<T>,
}

impl<T: HttpTransport + Send + Sync + 'static> Daemon<T> {
  pub fn from_inner(inner: MoneroDaemon<T>) -> Self {
    Daemon { inner }
  }

  pub fn inner(&self) -> &MoneroDaemon<T> {
    &self.inner
  }

  pub async fn tip(&self) -> Result<u64, ChainError> {
    Ok(self.inner.latest_block_number().await? as u64)
  }

  pub async fn hardfork_version(&self) -> Result<u8, ChainError> {
    let tip = self.inner.latest_block_number().await?;
    Ok(self.inner.block_by_number(tip).await?.header.hardfork_version)
  }

  pub async fn fee_rates(&self) -> Result<FeeRates, ChainError> {
    let res = self
      .inner
      .json_rpc_call("get_fee_estimate", Some(r#"{ "grace_blocks": 10 }"#.to_string()), 4096)
      .await?;
    let v: Value = serde_json::from_str(&res).map_err(|e| ChainError::Daemon(e.to_string()))?;
    if v.get("status").and_then(Value::as_str) != Some("OK") {
      return Err(ChainError::Daemon("get_fee_estimate status not OK".into()));
    }
    let mask = v.get("quantization_mask").and_then(Value::as_u64).unwrap_or(1).max(1);
    let per_byte: [u64; 4] = if let Some(fees) = v.get("fees").and_then(Value::as_array) {
      let f: Vec<u64> = fees.iter().filter_map(Value::as_u64).collect();
      if f.len() < 4 {
        return Err(ChainError::Daemon("get_fee_estimate returned fewer than 4 tiers".into()));
      }
      [f[0], f[1], f[2], f[3]]
    } else {
      // pre-`fees[]` daemons: wallet2's multipliers on the base fee
      let base = v.get("fee").and_then(Value::as_u64).ok_or_else(|| ChainError::Daemon("no fee".into()))?;
      [base, base.saturating_mul(5), base.saturating_mul(25), base.saturating_mul(1000)]
    };
    if per_byte.contains(&0) {
      return Err(ChainError::Daemon("daemon returned a zero fee rate".into()));
    }
    Ok(FeeRates { per_byte, quantization_mask: mask })
  }

  pub async fn pool_stats(&self) -> Result<PoolStats, ChainError> {
    let res = self.inner.rpc_call("get_transaction_pool_stats", None, 1 << 16).await?;
    let v: Value = serde_json::from_str(&res).map_err(|e| ChainError::Daemon(e.to_string()))?;
    let stats = v.get("pool_stats").ok_or_else(|| ChainError::Daemon("no pool_stats".into()))?;
    Ok(PoolStats {
      bytes_total: stats.get("bytes_total").and_then(Value::as_u64).unwrap_or(0),
      txs_total: stats.get("txs_total").and_then(Value::as_u64).unwrap_or(0),
    })
  }

  pub async fn key_images_spent(&self, key_images: &[[u8; 32]]) -> Result<Vec<bool>, ChainError> {
    if key_images.is_empty() {
      return Ok(vec![]);
    }
    let list: Vec<String> = key_images.iter().map(|k| format!("\"{}\"", hex::encode(k))).collect();
    let res = self
      .inner
      .rpc_call("is_key_image_spent", Some(format!(r#"{{ "key_images": [{}] }}"#, list.join(","))), 1 << 20)
      .await?;
    let v: Value = serde_json::from_str(&res).map_err(|e| ChainError::Daemon(e.to_string()))?;
    let statuses = v
      .get("spent_status")
      .and_then(Value::as_array)
      .ok_or_else(|| ChainError::Daemon("no spent_status".into()))?;
    if statuses.len() != key_images.len() {
      return Err(ChainError::Daemon("spent_status length mismatch".into()));
    }
    Ok(statuses.iter().map(|s| s.as_u64().unwrap_or(0) != 0).collect())
  }

  pub async fn transaction_info(&self, txid: [u8; 32]) -> Result<Option<(Vec<u8>, TxStatus)>, ChainError> {
    let res = self
      .inner
      .rpc_call(
        "get_transactions",
        Some(format!(r#"{{ "txs_hashes": ["{}"], "decode_as_json": false }}"#, hex::encode(txid))),
        RESPONSE_LIMIT,
      )
      .await?;
    let v: Value = serde_json::from_str(&res).map_err(|e| ChainError::Daemon(e.to_string()))?;
    let Some(txs) = v.get("txs").and_then(Value::as_array) else { return Ok(None) };
    let Some(tx) = txs.first() else { return Ok(None) };
    let as_hex = tx.get("as_hex").and_then(Value::as_str).unwrap_or("");
    let pruned = tx.get("pruned_as_hex").and_then(Value::as_str).unwrap_or("");
    let bytes = hex::decode(if as_hex.is_empty() { pruned } else { as_hex })
      .map_err(|_| ChainError::Daemon("tx hex invalid".into()))?;
    if bytes.is_empty() {
      return Ok(None);
    }
    let in_pool = tx.get("in_pool").and_then(Value::as_bool).unwrap_or(false);
    let status = if in_pool {
      TxStatus::InPool
    } else {
      TxStatus::Confirmed { height: tx.get("block_height").and_then(Value::as_u64).unwrap_or(0) }
    };
    Ok(Some((bytes, status)))
  }

  pub async fn publish_raw(&self, bytes: &[u8]) -> Result<(), ChainError> {
    let mut r = bytes;
    let tx = Transaction::read(&mut r).map_err(|e| ChainError::Build(format!("invalid tx bytes: {e}")))?;
    Ok(self.inner.publish_transaction(&tx).await?)
  }

  pub async fn publish(&self, tx: &Transaction) -> Result<(), ChainError> {
    Ok(self.inner.publish_transaction(tx).await?)
  }
}

/// Public nodes can take a minute to serve the output distribution.
pub const DEFAULT_TIMEOUT: core::time::Duration = core::time::Duration::from_secs(120);

#[cfg(feature = "http")]
impl Daemon<monero_simple_request_rpc::SimpleRequestTransport> {
  /// `http://user:pass@host:port` for digest auth.
  pub async fn connect(url: &str) -> Result<Self, ChainError> {
    Self::connect_with_timeout(url, DEFAULT_TIMEOUT).await
  }

  pub async fn connect_with_timeout(url: &str, timeout: core::time::Duration) -> Result<Self, ChainError> {
    let inner =
      monero_simple_request_rpc::SimpleRequestTransport::with_custom_timeout(url.to_string(), timeout)
        .await?;
    Ok(Daemon { inner })
  }
}
