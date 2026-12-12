use async_trait::async_trait;
use monero_wallet::{address::Network, interface::FeeRate};
use serde::{Deserialize, Serialize};

use crate::error::ChainError;

/// Index into `get_fee_estimate`'s `fees` (`fees[t-1]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum FeeTier {
  Low = 1,
  Normal = 2,
  Elevated = 3,
  Priority = 4,
}

impl FeeTier {
  pub fn index(self) -> usize {
    self as usize - 1
  }
  pub fn from_u8(v: u8) -> Option<FeeTier> {
    match v {
      1 => Some(FeeTier::Low),
      2 => Some(FeeTier::Normal),
      3 => Some(FeeTier::Elevated),
      4 => Some(FeeTier::Priority),
      _ => None,
    }
  }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeRates {
  pub per_byte: [u64; 4],
  pub quantization_mask: u64,
}

impl FeeRates {
  pub fn tier(&self, t: FeeTier) -> u64 {
    self.per_byte[t.index()]
  }

  pub fn fee_rate(&self, t: FeeTier) -> Option<FeeRate> {
    FeeRate::new(self.tier(t), self.quantization_mask)
  }

  /// `ceil(weight × rate / mask) × mask`
  pub fn fee_for_weight(&self, t: FeeTier, weight: u64) -> u64 {
    quantize_fee(weight, self.tier(t), self.quantization_mask)
  }
}

/// `ceil(weight × per_byte / mask) × mask`, saturating.
pub fn quantize_fee(weight: u64, per_byte: u64, mask: u64) -> u64 {
  let mask = mask.max(1);
  let raw = u128::from(weight) * u128::from(per_byte);
  let q = raw.div_ceil(u128::from(mask)) * u128::from(mask);
  u64::try_from(q).unwrap_or(u64::MAX)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeSpec {
  pub per_byte: u64,
  pub quantization_mask: u64,
}

impl FeeSpec {
  pub fn fee_rate(&self) -> Result<FeeRate, ChainError> {
    FeeRate::new(self.per_byte, self.quantization_mask)
      .ok_or_else(|| ChainError::Build("fee rate must be non-zero".into()))
  }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolStats {
  pub bytes_total: u64,
  pub txs_total: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservedInput {
  /// `txid_hex:index`
  pub id: String,
  pub amount: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTx {
  pub txid: [u8; 32],
  pub bytes: Vec<u8>,
  pub weight: usize,
  pub fee: u64,
  pub extra_len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxStatus {
  NotFound,
  InPool,
  Confirmed { height: u64 },
}

impl TxStatus {
  pub fn confirmations(&self, tip: u64) -> u64 {
    match self {
      TxStatus::Confirmed { height } => tip.saturating_sub(*height) + 1,
      _ => 0,
    }
  }
}

#[async_trait]
pub trait ChainBackend: Send + Sync {
  fn network(&self) -> Network;
  async fn sync(&self) -> Result<(), ChainError>;
  async fn tip(&self) -> Result<u64, ChainError>;
  async fn fee_rates(&self) -> Result<FeeRates, ChainError>;
  async fn pool_stats(&self) -> Result<PoolStats, ChainError>;
  async fn available_inputs(&self) -> Result<usize, ChainError>;
  async fn reserve_inputs(&self, n: usize, token: &str) -> Result<Vec<ReservedInput>, ChainError>;
  async fn release_inputs(&self, token: &str) -> Result<(), ChainError>;
  /// Never broadcasts. `inputs`: exactly `chunk::INPUTS_PER_CHUNK_TX` reserved outputs.
  async fn build_chunk_tx(
    &self,
    token: &str,
    inputs: &[ReservedInput],
    data: &[u8],
    fee: FeeSpec,
  ) -> Result<SignedTx, ChainError>;
  async fn broadcast(&self, tx_bytes: &[u8]) -> Result<(), ChainError>;
  async fn tx_status(&self, txid: [u8; 32]) -> Result<TxStatus, ChainError>;
  async fn raw_transaction(&self, txid: [u8; 32]) -> Result<Option<Vec<u8>>, ChainError>;
  /// One split per call. Returns the number of outputs created, 0 if none.
  async fn replenish_pool(&self, target: usize) -> Result<usize, ChainError>;
  async fn balance(&self) -> Result<crate::wallet::Balance, ChainError>;
  async fn reservation_tokens(&self) -> Result<Vec<String>, ChainError>;
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn quantization_rounds_up() {
    assert_eq!(quantize_fee(10, 3, 10000), 10000);
    assert_eq!(quantize_fee(10000, 1, 10000), 10000);
    assert_eq!(quantize_fee(10001, 1, 10000), 20000);
    assert_eq!(quantize_fee(0, 5, 10000), 0);
  }
}
