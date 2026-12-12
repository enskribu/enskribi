use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

pub const STATE_VERSION: u32 = 1;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct OwnedOutput {
  /// `txid_hex:index`
  pub id: String,
  pub txid_hex: String,
  pub index_in_tx: u64,
  /// `WalletOutput::serialize()` as hex.
  pub wallet_output_hex: String,
  pub height: u64,
  pub unlock_height: u64,
  pub amount: u64,
  pub coinbase: bool,
  pub subaddress: Option<(u32, u32)>,
  pub key_image_hex: String,
  /// Spending txid hex, or "external" if seen on chain.
  pub spent_by: Option<String>,
  pub reserved_by: Option<String>,
}

impl OwnedOutput {
  pub fn is_available(&self) -> bool {
    self.spent_by.is_none() && self.reserved_by.is_none()
  }

  pub fn is_unlocked(&self, tip: u64) -> bool {
    tip >= self.unlock_height
  }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct WalletState {
  pub version: u32,
  pub network: String,
  /// (number, hash hex)
  pub scanned_tip: Option<(u64, String)>,
  pub birth_height: u64,
  pub outputs: Vec<OwnedOutput>,
  /// Burning-bug guard.
  pub seen_output_keys: BTreeSet<String>,
}

impl WalletState {
  pub fn new(network: &str, birth_height: u64) -> Self {
    WalletState { version: STATE_VERSION, network: network.to_string(), birth_height, ..Default::default() }
  }

  pub fn find_mut(&mut self, id: &str) -> Option<&mut OwnedOutput> {
    self.outputs.iter_mut().find(|o| o.id == id)
  }

  pub fn find(&self, id: &str) -> Option<&OwnedOutput> {
    self.outputs.iter().find(|o| o.id == id)
  }
}
