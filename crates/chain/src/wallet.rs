use std::sync::{
  atomic::{AtomicBool, Ordering},
  Mutex,
};

use async_trait::async_trait;
use curve25519_dalek::Scalar as DScalar;
use monero_daemon_rpc::HttpTransport;
use monero_wallet::{
  address::{Network, SubaddressIndex},
  ed25519::{Point, Scalar},
  interface::prelude::*,
  transaction::Timelock,
  OutputWithDecoys, Scanner, WalletOutput, COINBASE_LOCK_WINDOW, DEFAULT_LOCK_WINDOW,
};
use rand_core::OsRng;

use crate::{
  backend::{ChainBackend, FeeRates, FeeSpec, FeeTier, PoolStats, ReservedInput, SignedTx, TxStatus},
  chunk::{self, RING_LEN},
  daemon::Daemon,
  error::ChainError,
  keys::{network_name, WalletKeys},
  persist::Persist,
  pool,
  store::{OwnedOutput, WalletState},
};

#[derive(Clone, Debug)]
pub struct WalletConfig {
  pub scan_batch: u64,
  /// Piconero.
  pub nominal_payment: u64,
  /// Piconero. Derived from the fee rate when `None`.
  pub min_pool_amount: Option<u64>,
  /// Piconero. Derived from the fee rate when `None`.
  pub split_denomination: Option<u64>,
  pub rewind_blocks: u64,
}

impl Default for WalletConfig {
  fn default() -> Self {
    WalletConfig {
      scan_batch: 50,
      nominal_payment: 1,
      min_pool_amount: None,
      split_denomination: None,
      rewind_blocks: 60,
    }
  }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScanReport {
  pub from: u64,
  pub to: u64,
  pub new_outputs: usize,
  pub newly_spent: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Balance {
  pub tip: u64,
  pub unlocked: u64,
  pub locked: u64,
  pub reserved: u64,
  pub pool_available: usize,
  pub pool_reserved: usize,
  pub pool_locked: usize,
  pub outputs_total: usize,
  pub pool_floor: u64,
  pub pool_denomination: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolParams {
  /// Smallest output spent as a chunk input: one chunk's fee at `FLOOR_TIER` plus the nominal payment.
  pub floor: u64,
  pub denomination: u64,
  pub chunk_fee: u64,
  pub weight: u64,
  pub fee_rate: u64,
}

pub const FLOOR_TIER: FeeTier = FeeTier::Normal;
pub const DENOMINATION_MULTIPLE: u64 = 4;

pub fn derive_pool_params(
  rates: &FeeRates,
  weight: u64,
  nominal_payment: u64,
  cfg: &WalletConfig,
) -> PoolParams {
  let chunk_fee = rates.fee_for_weight(FLOOR_TIER, weight);
  let derived_floor = chunk_fee.saturating_add(nominal_payment);
  let floor = cfg.min_pool_amount.unwrap_or(derived_floor);
  let denomination =
    cfg.split_denomination.unwrap_or(derived_floor.saturating_mul(DENOMINATION_MULTIPLE)).max(floor);
  PoolParams { floor, denomination, chunk_fee, weight, fee_rate: rates.tier(FLOOR_TIER) }
}

pub struct Wallet<T: HttpTransport> {
  keys: WalletKeys,
  daemon: Daemon<T>,
  config: WalletConfig,
  state: Mutex<WalletState>,
  persist: Option<Box<dyn Persist>>,
  scanning: AtomicBool,
  pool: Mutex<PoolParams>,
  decoys: crate::decoys::DecoyCache<T>,
  /// Splits broadcast but not yet scanned: (txid, outputs created). Counted toward the pool target.
  pending_splits: Mutex<Vec<([u8; 32], usize)>>,
  weight: std::sync::OnceLock<u64>,
  watched: Mutex<Vec<(u32, u32)>>,
}

impl<T: HttpTransport + Send + Sync + 'static> Wallet<T> {
  pub fn new(
    keys: WalletKeys,
    daemon: Daemon<T>,
    config: WalletConfig,
    state: WalletState,
    persist: Option<Box<dyn Persist>>,
  ) -> Result<Self, ChainError> {
    if state.network != network_name(keys.network()) {
      return Err(ChainError::Key(format!(
        "state is for {} but keys are for {}",
        state.network,
        network_name(keys.network())
      )));
    }
    let decoys = crate::decoys::DecoyCache::new(daemon.inner().clone());
    Ok(Wallet {
      keys,
      daemon,
      config,
      decoys,
      state: Mutex::new(state),
      persist,
      scanning: AtomicBool::new(false),
      pool: Mutex::new(PoolParams::default()),
      weight: std::sync::OnceLock::new(),
      pending_splits: Mutex::new(Vec::new()),
      watched: Mutex::new(Vec::new()),
    })
  }

  pub fn pool_params(&self) -> PoolParams {
    *self.pool.lock().expect("poisoned")
  }

  pub async fn refresh_pool_params(&self) -> Result<PoolParams, ChainError> {
    let rates = self.daemon.fee_rates().await?;
    let weight = match self.weight.get() {
      Some(w) => *w,
      None => {
        let fr = rates.fee_rate(FLOOR_TIER).ok_or_else(|| ChainError::Daemon("zero fee rate".into()))?;
        let w = chunk::measure_chunk_weight(chunk::CHUNK_DATA_LEN, fr)?.weight as u64;
        *self.weight.get_or_init(|| w)
      }
    };
    let p = derive_pool_params(&rates, weight, self.config.nominal_payment, &self.config);
    *self.pool.lock().expect("poisoned") = p;
    Ok(p)
  }

  pub fn keys(&self) -> &WalletKeys {
    &self.keys
  }

  pub fn daemon(&self) -> &Daemon<T> {
    &self.daemon
  }

  pub fn config(&self) -> &WalletConfig {
    &self.config
  }

  pub fn snapshot(&self) -> WalletState {
    self.state.lock().expect("poisoned").clone()
  }

  fn persist(&self) -> Result<(), ChainError> {
    if let Some(p) = &self.persist {
      let st = self.state.lock().expect("poisoned");
      p.save(&st)?;
    }
    Ok(())
  }

  fn key_image(&self, o: &WalletOutput) -> [u8; 32] {
    let input_key: DScalar = *self.keys.spend_dalek() + Scalar::into(o.key_offset());
    let hp = Point::into(Point::biased_hash(o.key().compress().to_bytes()));
    Point::from(input_key * hp).compress().to_bytes()
  }

  fn scanner(&self) -> Scanner {
    let mut scanner = Scanner::new(self.keys.view_pair());
    for (account, index) in self.watched.lock().expect("poisoned").iter() {
      if let Some(idx) = SubaddressIndex::new(*account, *index) {
        scanner.register_subaddress(idx);
      }
    }
    scanner
  }

  /// Concurrent calls are coalesced: the second returns immediately.
  pub async fn scan(&self) -> Result<ScanReport, ChainError> {
    if self.scanning.swap(true, Ordering::AcqRel) {
      return Ok(ScanReport::default());
    }
    let res = self.scan_inner().await;
    self.scanning.store(false, Ordering::Release);
    res
  }

  async fn scan_inner(&self) -> Result<ScanReport, ChainError> {
    let tip = self.daemon.tip().await?;

    loop {
      let scanned = self.state.lock().expect("poisoned").scanned_tip.clone();
      let Some((h, hash_hex)) = scanned else { break };
      let actual = self.daemon.inner().block_hash(h as usize).await?;
      if hex::encode(actual) == hash_hex {
        break;
      }
      tracing::warn!(height = h, "scanned tip not on chain; rewinding");
      let new_h = h.saturating_sub(self.config.rewind_blocks);
      let rewound_to_birth = {
        let mut st = self.state.lock().expect("poisoned");
        rewind_outputs(&mut st, new_h);
        if new_h == 0 || new_h < st.birth_height {
          st.scanned_tip = None;
          true
        } else {
          false
        }
      };
      if rewound_to_birth {
        break;
      }
      let hash = self.daemon.inner().block_hash(new_h as usize).await?;
      self.state.lock().expect("poisoned").scanned_tip = Some((new_h, hex::encode(hash)));
    }

    let mut start = {
      let st = self.state.lock().expect("poisoned");
      match &st.scanned_tip {
        None => st.birth_height,
        Some((h, _)) => h + 1,
      }
    };
    let from = start;
    let mut scanner = self.scanner();
    let mut new_outputs = 0usize;

    while start <= tip {
      let end = (start + self.config.scan_batch - 1).min(tip);
      let blocks = self.daemon.inner().contiguous_scannable_blocks(start as usize..=end as usize).await?;
      for block in blocks {
        let number = block.block.number() as u64;
        let hash = block.block.hash();
        let miner_txid = block.block.miner_transaction().hash();
        let outputs = scanner.scan(block)?.ignore_additional_timelock();
        let mut st = self.state.lock().expect("poisoned");
        for o in outputs {
          let key_hex = hex::encode(o.key().compress().to_bytes());
          if !st.seen_output_keys.insert(key_hex.clone()) {
            tracing::warn!(key = %key_hex, "output key seen before (burning bug); ignoring");
            continue;
          }
          let id = format!("{}:{}", hex::encode(o.transaction()), o.index_in_transaction());
          if st.find(&id).is_some() {
            continue;
          }
          let coinbase = o.transaction() == miner_txid;
          let mut unlock_height =
            number + if coinbase { COINBASE_LOCK_WINDOW as u64 } else { DEFAULT_LOCK_WINDOW as u64 };
          match o.additional_timelock() {
            Timelock::None => {}
            Timelock::Block(b) => unlock_height = unlock_height.max(b as u64),
            Timelock::Time(_) => continue, // time-locked outputs are ignored
          }
          let key_image_hex = hex::encode(self.key_image(&o));
          st.outputs.push(OwnedOutput {
            id,
            txid_hex: hex::encode(o.transaction()),
            index_in_tx: o.index_in_transaction(),
            wallet_output_hex: hex::encode(o.serialize()),
            height: number,
            unlock_height,
            amount: o.commitment().amount,
            coinbase,
            subaddress: o.subaddress().map(|s| (s.account(), s.address())),
            key_image_hex,
            spent_by: None,
            reserved_by: None,
          });
          new_outputs += 1;
        }
        st.scanned_tip = Some((number, hex::encode(hash)));
      }
      self.persist()?;
      start = end + 1;
    }

    let unspent: Vec<(String, [u8; 32])> = {
      let st = self.state.lock().expect("poisoned");
      st.outputs
        .iter()
        .filter(|o| o.spent_by.is_none())
        .filter_map(|o| {
          hex::decode(&o.key_image_hex).ok().and_then(|k| k.try_into().ok()).map(|k| (o.id.clone(), k))
        })
        .collect()
    };
    let mut newly_spent = 0;
    for batch in unspent.chunks(100) {
      let kis: Vec<[u8; 32]> = batch.iter().map(|(_, k)| *k).collect();
      let spent = self.daemon.key_images_spent(&kis).await?;
      let mut st = self.state.lock().expect("poisoned");
      for ((id, _), is_spent) in batch.iter().zip(spent) {
        if is_spent {
          if let Some(o) = st.find_mut(id) {
            o.spent_by = Some("external".into());
            o.reserved_by = None;
            newly_spent += 1;
          }
        }
      }
    }
    if newly_spent > 0 {
      self.persist()?;
    }
    self.refresh_pool_params().await?;
    Ok(ScanReport { from, to: tip, new_outputs, newly_spent })
  }

  pub fn balance(&self, tip: u64) -> Balance {
    let params = self.pool_params();
    let floor = params.floor;
    let st = self.state.lock().expect("poisoned");
    let mut b = Balance {
      tip,
      outputs_total: st.outputs.len(),
      pool_floor: floor,
      pool_denomination: params.denomination,
      ..Default::default()
    };
    for o in st.outputs.iter().filter(|o| o.spent_by.is_none()) {
      let pool_sized = o.amount >= floor;
      if o.reserved_by.is_some() {
        b.reserved += o.amount;
        if pool_sized {
          b.pool_reserved += 1;
        }
      } else if o.is_unlocked(tip) {
        b.unlocked += o.amount;
        if pool_sized {
          b.pool_available += 1;
        }
      } else {
        b.locked += o.amount;
        if pool_sized {
          b.pool_locked += 1;
        }
      }
    }
    b
  }

  pub fn outputs(&self) -> Vec<OwnedOutput> {
    self.state.lock().expect("poisoned").outputs.clone()
  }

  pub fn received_at(&self, account: u32, index: u32) -> Vec<OwnedOutput> {
    let st = self.state.lock().expect("poisoned");
    st.outputs.iter().filter(|o| o.subaddress == Some((account, index))).cloned().collect()
  }

  /// Smallest sufficient outputs first, so large ones stay available for splitting.
  pub fn reserve(&self, n: usize, token: &str, tip: u64) -> Result<Vec<ReservedInput>, ChainError> {
    let mut st = self.state.lock().expect("poisoned");
    let min = self.pool_params().floor;
    let mut idx: Vec<usize> = st
      .outputs
      .iter()
      .enumerate()
      .filter(|(_, o)| o.is_available() && o.is_unlocked(tip) && o.amount >= min)
      .map(|(i, _)| i)
      .collect();
    if idx.len() < n {
      return Err(ChainError::InsufficientInputs { need: n, have: idx.len() });
    }
    idx.sort_by_key(|i| st.outputs[*i].amount);
    let mut out = Vec::with_capacity(n);
    for i in idx.into_iter().take(n) {
      let o = &mut st.outputs[i];
      o.reserved_by = Some(token.to_string());
      out.push(ReservedInput { id: o.id.clone(), amount: o.amount });
    }
    drop(st);
    self.persist()?;
    Ok(out)
  }

  /// Also un-spends outputs spent under `token`: only call for tokens whose transactions were never broadcast.
  pub fn release(&self, token: &str) -> Result<(), ChainError> {
    {
      let mut st = self.state.lock().expect("poisoned");
      for o in st.outputs.iter_mut().filter(|o| o.reserved_by.as_deref() == Some(token)) {
        o.reserved_by = None;
        if o.spent_by.as_deref().is_some_and(|s| s != "external") {
          o.spent_by = None;
        }
      }
    }
    self.persist()
  }

  pub fn reservation_tokens(&self) -> Vec<String> {
    let st = self.state.lock().expect("poisoned");
    let mut v: Vec<String> =
      st.outputs.iter().filter(|o| o.spent_by.is_none()).filter_map(|o| o.reserved_by.clone()).collect();
    v.sort();
    v.dedup();
    v
  }

  /// Subaddresses the scanner recognises, as (account, index). Replaces the previous set.
  pub fn watch_subaddresses(&self, subaddresses: Vec<(u32, u32)>) {
    *self.watched.lock().expect("poisoned") = subaddresses;
  }

  /// Reserves exactly these outputs under `token`, or none of them.
  pub async fn reserve_outputs(&self, ids: &[String], token: &str) -> Result<Vec<ReservedInput>, ChainError> {
    let tip = self.daemon.tip().await?;
    let out = {
      let mut st = self.state.lock().expect("poisoned");
      let mut out = Vec::with_capacity(ids.len());
      for id in ids {
        let o = st.find(id).ok_or_else(|| ChainError::NotReserved(id.clone()))?;
        if !o.is_available() || !o.is_unlocked(tip) {
          return Err(ChainError::NotReserved(id.clone()));
        }
        out.push(ReservedInput { id: o.id.clone(), amount: o.amount });
      }
      for id in ids {
        st.find_mut(id).expect("just found").reserved_by = Some(token.to_string());
      }
      out
    };
    self.persist()?;
    Ok(out)
  }

  /// A reserved output with a decoy ring, ready to sign.
  pub async fn input_with_decoys(&self, token: &str, id: &str) -> Result<OutputWithDecoys, ChainError> {
    let tip = self.daemon.tip().await?;
    let output = self.take_reserved(token, id)?;
    Ok(OutputWithDecoys::new(&mut OsRng, &self.decoys, RING_LEN, tip as usize, output).await?)
  }

  fn take_reserved(&self, token: &str, id: &str) -> Result<WalletOutput, ChainError> {
    let st = self.state.lock().expect("poisoned");
    let o = st.find(id).ok_or_else(|| ChainError::NotReserved(id.to_string()))?;
    if o.reserved_by.as_deref() != Some(token) {
      return Err(ChainError::NotReserved(id.to_string()));
    }
    if o.spent_by.is_some() {
      return Err(ChainError::AlreadySpent(id.to_string()));
    }
    let bytes = hex::decode(&o.wallet_output_hex).map_err(|e| ChainError::Persist(e.to_string()))?;
    WalletOutput::read(&mut bytes.as_slice()).map_err(|e| ChainError::Persist(e.to_string()))
  }

  pub fn mark_spent(&self, id: &str, txid: [u8; 32]) -> Result<(), ChainError> {
    {
      let mut st = self.state.lock().expect("poisoned");
      if let Some(o) = st.find_mut(id) {
        o.spent_by = Some(hex::encode(txid));
      }
    }
    self.persist()
  }

  pub async fn build_chunk_tx(
    &self,
    token: &str,
    input_ids: &[String],
    data: &[u8],
    fee: FeeSpec,
  ) -> Result<SignedTx, ChainError> {
    if input_ids.len() != chunk::INPUTS_PER_CHUNK_TX {
      return Err(ChainError::Build(format!(
        "chunk tx needs {} inputs, got {}",
        chunk::INPUTS_PER_CHUNK_TX,
        input_ids.len()
      )));
    }
    let entries = chunk::extra_entries(data);
    chunk::check_extra_budget(&entries)?;
    let outputs = input_ids.iter().map(|id| self.take_reserved(token, id)).collect::<Result<Vec<_>, _>>()?;
    let tip = self.daemon.tip().await?;
    let mut inputs = Vec::with_capacity(outputs.len());
    for output in outputs {
      inputs.push(OutputWithDecoys::new(&mut OsRng, &self.decoys, RING_LEN, tip as usize, output).await?);
    }
    let signed =
      chunk::sign_chunk(&self.keys, inputs, entries, fee.fee_rate()?, self.config.nominal_payment)?;
    for id in input_ids {
      self.mark_spent(id, signed.txid)?;
    }
    Ok(signed)
  }

  pub async fn build_split_tx(
    &self,
    want: usize,
    fee: FeeSpec,
  ) -> Result<(SignedTx, usize, u64), ChainError> {
    let tip = self.daemon.tip().await?;
    let denomination = self.refresh_pool_params().await?.denomination;
    let id = {
      let st = self.state.lock().expect("poisoned");
      st.outputs
        .iter()
        // a single piece plus change is a fee for nothing
        .filter(|o| o.is_available() && o.is_unlocked(tip) && o.amount >= denomination.saturating_mul(2))
        .max_by_key(|o| o.amount)
        .map(|o| (o.id.clone(), o.amount))
        .ok_or(ChainError::InsufficientInputs { need: 1, have: 0 })?
    };
    let (id, source_amount) = id;
    let token = format!("split:{id}");
    {
      let mut st = self.state.lock().expect("poisoned");
      st.find_mut(&id).expect("just found").reserved_by = Some(token.clone());
    }
    let output = match self.take_reserved(&token, &id) {
      Ok(o) => o,
      Err(e) => {
        self.release(&token)?;
        return Err(e);
      }
    };
    let input = match OutputWithDecoys::new(&mut OsRng, &self.decoys, RING_LEN, tip as usize, output).await {
      Ok(i) => i,
      Err(e) => {
        self.release(&token)?;
        return Err(e.into());
      }
    };
    match pool::sign_split(&self.keys, input, denomination, want, fee.fee_rate()?) {
      Ok((signed, n)) => {
        self.mark_spent(&id, signed.txid)?;
        let change =
          source_amount.saturating_sub(denomination.saturating_mul(n as u64)).saturating_sub(signed.fee);
        Ok((signed, n, change))
      }
      Err(e) => {
        self.release(&token)?;
        Err(e)
      }
    }
  }
}

#[async_trait]
impl<T: HttpTransport + Send + Sync + 'static> ChainBackend for Wallet<T> {
  fn network(&self) -> Network {
    self.keys.network()
  }

  async fn sync(&self) -> Result<(), ChainError> {
    self.scan().await.map(|_| ())
  }

  async fn tip(&self) -> Result<u64, ChainError> {
    self.daemon.tip().await
  }

  async fn fee_rates(&self) -> Result<FeeRates, ChainError> {
    self.daemon.fee_rates().await
  }

  async fn pool_stats(&self) -> Result<PoolStats, ChainError> {
    self.daemon.pool_stats().await
  }

  async fn available_inputs(&self) -> Result<usize, ChainError> {
    let tip = self.daemon.tip().await?;
    if self.pool_params().floor == 0 {
      self.refresh_pool_params().await?;
    }
    Ok(self.balance(tip).pool_available)
  }

  async fn reserve_inputs(&self, n: usize, token: &str) -> Result<Vec<ReservedInput>, ChainError> {
    let tip = self.daemon.tip().await?;
    self.refresh_pool_params().await?;
    self.reserve(n, token, tip)
  }

  async fn release_inputs(&self, token: &str) -> Result<(), ChainError> {
    self.release(token)
  }

  async fn build_chunk_tx(
    &self,
    token: &str,
    inputs: &[ReservedInput],
    data: &[u8],
    fee: FeeSpec,
  ) -> Result<SignedTx, ChainError> {
    let ids = inputs.iter().map(|i| i.id.clone()).collect::<Vec<_>>();
    Wallet::build_chunk_tx(self, token, &ids, data, fee).await
  }

  async fn broadcast(&self, tx_bytes: &[u8]) -> Result<(), ChainError> {
    self.daemon.publish_raw(tx_bytes).await
  }

  async fn tx_status(&self, txid: [u8; 32]) -> Result<TxStatus, ChainError> {
    Ok(self.daemon.transaction_info(txid).await?.map(|(_, s)| s).unwrap_or(TxStatus::NotFound))
  }

  async fn raw_transaction(&self, txid: [u8; 32]) -> Result<Option<Vec<u8>>, ChainError> {
    Ok(self.daemon.transaction_info(txid).await?.map(|(b, _)| b))
  }

  async fn balance(&self) -> Result<Balance, ChainError> {
    let tip = self.daemon.tip().await?;
    if self.pool_params().floor == 0 {
      self.refresh_pool_params().await?;
    }
    Ok(Wallet::balance(self, tip))
  }

  async fn reservation_tokens(&self) -> Result<Vec<String>, ChainError> {
    Ok(Wallet::reservation_tokens(self))
  }

  async fn replenish_pool(&self, target: usize) -> Result<usize, ChainError> {
    let tip = self.daemon.tip().await?;
    if self.pool_params().floor == 0 {
      self.refresh_pool_params().await?;
    }
    let b = self.balance(tip);
    let pending: usize = {
      let st = self.state.lock().expect("poisoned");
      let mut p = self.pending_splits.lock().expect("poisoned");
      p.retain(|(txid, _)| {
        let hex_id = hex::encode(txid);
        !st.outputs.iter().any(|o| o.txid_hex == hex_id)
      });
      p.iter().map(|(_, n)| *n).sum()
    };
    let have = b.pool_available + b.pool_locked + b.pool_reserved + pending;
    if have >= target {
      return Ok(0);
    }
    // the source output is pool-sized and gets consumed, so ask for one more
    let want = (target - have + 1).min(pool::MAX_SPLIT_OUTPUTS);
    let rates = self.daemon.fee_rates().await?;
    let fee = FeeSpec { per_byte: rates.tier(FeeTier::Low), quantization_mask: rates.quantization_mask };
    let (signed, n, change) = match self.build_split_tx(want, fee).await {
      Ok(x) => x,
      Err(ChainError::InsufficientInputs { .. }) => return Ok(0),
      Err(e) => return Err(e),
    };
    self.daemon.publish_raw(&signed.bytes).await?;
    let created = n + usize::from(change >= self.pool_params().floor);
    self.pending_splits.lock().expect("poisoned").push((signed.txid, created.saturating_sub(1)));
    tracing::info!(txid = %hex::encode(signed.txid), outputs = n, have, target, "pool replenished (unlocks in 10 blocks)");
    Ok(n)
  }
}

/// Also forgets the output keys, or the burning-bug guard would drop the outputs when their block is re-scanned.
pub(crate) fn rewind_outputs(st: &mut WalletState, keep_height: u64) {
  let dropped: Vec<String> = st
    .outputs
    .iter()
    .filter(|o| o.height > keep_height)
    .filter_map(|o| {
      hex::decode(&o.wallet_output_hex)
        .ok()
        .and_then(|b| WalletOutput::read(&mut b.as_slice()).ok())
        .map(|w| hex::encode(w.key().compress().to_bytes()))
    })
    .collect();
  for k in dropped {
    st.seen_output_keys.remove(&k);
  }
  st.outputs.retain(|o| o.height <= keep_height);
}

#[cfg(test)]
mod rewind_tests {
  use super::*;

  #[test]
  fn rewind_drops_outputs_above_the_height() {
    let mut st = WalletState::new("stagenet", 0);
    let o = OwnedOutput {
      id: "aa:0".into(),
      txid_hex: "aa".into(),
      index_in_tx: 0,
      wallet_output_hex: String::new(),
      height: 105,
      unlock_height: 115,
      amount: 1,
      coinbase: false,
      subaddress: None,
      key_image_hex: String::new(),
      spent_by: None,
      reserved_by: None,
    };
    st.outputs.push(o.clone());
    st.outputs.push(OwnedOutput { id: "bb:0".into(), height: 90, ..o });
    rewind_outputs(&mut st, 100);
    assert_eq!(st.outputs.len(), 1);
    assert_eq!(st.outputs[0].id, "bb:0");
  }
}

#[cfg(test)]
mod pool_param_tests {
  use super::*;

  #[test]
  fn floor_covers_a_whole_chunk_at_tier_2() {
    let cfg = WalletConfig::default();
    let r = FeeRates { per_byte: [20_000, 80_000, 320_000, 4_000_000], quantization_mask: 10_000 };
    let p = derive_pool_params(&r, 3_216, 1, &cfg);
    assert_eq!(p.chunk_fee, 257_280_000);
    assert_eq!(p.floor, 257_280_001);
    assert_eq!(p.denomination, 257_280_001 * 4);
    assert!(2 * p.floor > p.chunk_fee);
    let r = FeeRates { per_byte: [1_200_000, 4_700_000, 19_000_000, 240_000_000], quantization_mask: 10_000 };
    let p = derive_pool_params(&r, 3_217, 1, &cfg);
    assert_eq!(p.chunk_fee, 15_119_900_000);
    assert_eq!(p.floor, 15_119_900_001);
  }

  #[test]
  fn overrides_win_but_denomination_never_drops_below_floor() {
    let r = FeeRates { per_byte: [20_000, 80_000, 320_000, 4_000_000], quantization_mask: 10_000 };
    let cfg = WalletConfig { min_pool_amount: Some(5), split_denomination: Some(3), ..Default::default() };
    let p = derive_pool_params(&r, 3_216, 1, &cfg);
    assert_eq!(p.floor, 5);
    assert_eq!(p.denomination, 5);
  }
}
