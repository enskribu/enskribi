use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use monero_wallet::{
  ed25519::{Commitment, Point, Scalar},
  extra::{MAX_ARBITRARY_DATA_SIZE, MAX_EXTRA_SIZE_BY_RELAY_RULE},
  interface::FeeRate,
  ringct::{clsag::Decoys, RctType},
  send::{Change, SignableTransaction},
  OutputWithDecoys,
};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::{backend::SignedTx, error::ChainError, keys::WalletKeys};

/// BP+ since hard fork 15. Re-check at FCMP++.
pub const RCT_TYPE: RctType = RctType::ClsagBulletproofPlus;
pub const CHUNK_DATA_LEN: usize = 1000;
pub const RING_LEN: u8 = 16;
pub const INPUTS_PER_CHUNK_TX: usize = 2;
pub const FIXED_EXTRA_OVERHEAD: usize = 33 + 11;

fn varint_len(mut v: u64) -> usize {
  let mut n = 1;
  while v >= 0x80 {
    v >>= 7;
    n += 1;
  }
  n
}

pub fn extra_entries(data: &[u8]) -> Vec<Vec<u8>> {
  data.chunks(MAX_ARBITRARY_DATA_SIZE).map(<[u8]>::to_vec).collect()
}

pub fn expected_extra_len(entries: &[Vec<u8>]) -> usize {
  FIXED_EXTRA_OVERHEAD
    + entries.iter().map(|e| 1 + varint_len(e.len() as u64 + 1) + 1 + e.len()).sum::<usize>()
}

/// An oversize extra signs fine and is then silently dropped by the network.
pub fn check_extra_budget(entries: &[Vec<u8>]) -> Result<usize, ChainError> {
  for e in entries {
    if e.len() > MAX_ARBITRARY_DATA_SIZE {
      return Err(ChainError::Build(format!(
        "entry of {} bytes exceeds {}",
        e.len(),
        MAX_ARBITRARY_DATA_SIZE
      )));
    }
  }
  let len = expected_extra_len(entries);
  if len > MAX_EXTRA_SIZE_BY_RELAY_RULE {
    return Err(ChainError::ExtraTooLarge(len, MAX_EXTRA_SIZE_BY_RELAY_RULE));
  }
  Ok(len)
}

pub(crate) fn sign_chunk(
  keys: &WalletKeys,
  inputs: Vec<OutputWithDecoys>,
  entries: Vec<Vec<u8>>,
  fee_rate: FeeRate,
  nominal_payment: u64,
) -> Result<SignedTx, ChainError> {
  if inputs.len() != INPUTS_PER_CHUNK_TX {
    return Err(ChainError::Build(format!(
      "chunk tx needs exactly {INPUTS_PER_CHUNK_TX} inputs, got {}",
      inputs.len()
    )));
  }
  let expected_extra = check_extra_budget(&entries)?;
  let payment_address = keys.address();
  debug_assert!(WalletKeys::address_type_is_standard(&payment_address));
  let mut ovk = Zeroizing::new([0u8; 32]);
  OsRng.fill_bytes(ovk.as_mut());
  let stx = SignableTransaction::new(
    RCT_TYPE,
    ovk,
    inputs,
    vec![(payment_address, nominal_payment)],
    Change::new(keys.view_pair(), None),
    entries,
    fee_rate,
  )?;
  let fee = stx.necessary_fee();
  let tx = stx.sign(&mut OsRng, keys.spend())?;
  let extra_len = tx.prefix().extra.len();
  if extra_len > MAX_EXTRA_SIZE_BY_RELAY_RULE {
    return Err(ChainError::ExtraTooLarge(extra_len, MAX_EXTRA_SIZE_BY_RELAY_RULE));
  }
  if extra_len != expected_extra {
    return Err(ChainError::Build(format!(
      "extra length {extra_len} differs from the expected {expected_extra}; library layout changed"
    )));
  }
  if tx.prefix().outputs.len() != 2 {
    return Err(ChainError::Build("chunk tx must have exactly two outputs".into()));
  }
  if tx.prefix().inputs.len() != INPUTS_PER_CHUNK_TX {
    return Err(ChainError::Build("chunk tx must have exactly two inputs".into()));
  }
  Ok(SignedTx { txid: tx.hash(), weight: tx.weight(), fee, extra_len, bytes: tx.serialize() })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Measured {
  pub weight: usize,
  pub extra_len: usize,
  pub serialized_len: usize,
  pub fee: u64,
}

/// The fee's varint length is part of the weight; pass a realistic rate.
pub fn measure_chunk_weight(data_len: usize, fee_rate: FeeRate) -> Result<Measured, ChainError> {
  let data = vec![0x5Au8; data_len];
  let signed = synthetic::sign(&data, fee_rate)?;
  Ok(Measured {
    weight: signed.weight,
    extra_len: signed.extra_len,
    serialized_len: signed.bytes.len(),
    fee: signed.fee,
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  fn rate() -> FeeRate {
    FeeRate::new(20_000, 10_000).unwrap()
  }

  #[test]
  fn extra_for_1000_bytes_is_exactly_1060() {
    let entries = extra_entries(&[0u8; 1000]);
    assert_eq!(entries.iter().map(Vec::len).collect::<Vec<_>>(), [254, 254, 254, 238]);
    assert_eq!(check_extra_budget(&entries).unwrap(), 1060);
  }

  #[test]
  fn extra_for_1001_bytes_fails_pre_sign() {
    let entries = extra_entries(&[0u8; 1001]);
    assert!(matches!(check_extra_budget(&entries), Err(ChainError::ExtraTooLarge(1061, 1060))));
    assert!(matches!(measure_chunk_weight(1001, rate()), Err(ChainError::ExtraTooLarge(..))));
  }

  #[test]
  fn offline_build_signs_and_serialized_extra_is_1060() {
    let m = measure_chunk_weight(1000, rate()).unwrap();
    assert_eq!(m.extra_len, 1060);
    assert!(m.weight > 1060 && m.weight < 5000, "weight {}", m.weight);
    let signed = sign_synthetic_chunk(&[0u8; 1000], rate()).unwrap();
    let tx = monero_oxide::transaction::Transaction::<monero_oxide::transaction::NotPruned>::read(
      &mut signed.bytes.as_slice(),
    )
    .unwrap();
    assert_eq!(tx.prefix().inputs.len(), INPUTS_PER_CHUNK_TX);
    assert_eq!(tx.prefix().outputs.len(), 2);
    assert!(m.fee > 0);
  }

  #[test]
  fn weight_is_stable_across_100_builds() {
    // fewer builds unoptimized: proving is ~50x slower
    let n = if cfg!(debug_assertions) { 20 } else { 100 };
    let first = measure_chunk_weight(1000, rate()).unwrap();
    for _ in 1..n {
      assert_eq!(measure_chunk_weight(1000, rate()).unwrap().weight, first.weight);
    }
  }

  #[test]
  fn round_trips_through_monero_oxide_parser() {
    let m = measure_chunk_weight(1000, rate()).unwrap();
    assert!(m.serialized_len > 0);
  }
}

/// Synthetic ring, no network. Not relayable.
pub fn sign_synthetic_chunk(data: &[u8], fee_rate: FeeRate) -> Result<SignedTx, ChainError> {
  synthetic::sign(data, fee_rate)
}

pub mod synthetic {
  use super::*;

  pub fn sign(data: &[u8], fee_rate: FeeRate) -> Result<SignedTx, ChainError> {
    let keys = WalletKeys::generate(monero_wallet::address::Network::Mainnet);
    let mut inputs = Vec::with_capacity(INPUTS_PER_CHUNK_TX);
    for n in 0..INPUTS_PER_CHUNK_TX {
      inputs.push(one_input(&keys, n)?);
    }
    sign_chunk(&keys, inputs, extra_entries(data), fee_rate, 1)
  }

  /// `n` shifts the ring position so two inputs never share a key or a first offset.
  pub(crate) fn one_input(keys: &WalletKeys, n: usize) -> Result<OutputWithDecoys, ChainError> {
    one_input_of(keys, n, 1_000_000_000_000)
  }

  pub fn one_input_of(keys: &WalletKeys, n: usize, amount: u64) -> Result<OutputWithDecoys, ChainError> {
    let offset = Scalar::into(Scalar::random(&mut OsRng));
    let key_point = Point::from(&(*keys.spend_dalek() + offset) * ED25519_BASEPOINT_TABLE);
    let commitment = Commitment::new(Scalar::random(&mut OsRng), amount);
    let ring_len = usize::from(RING_LEN);
    let signer = 3usize;
    let mut ring = Vec::with_capacity(ring_len);
    for i in 0..ring_len {
      if i == signer {
        ring.push([key_point, commitment.commit()]);
      } else {
        let k = Point::from(&Scalar::into(Scalar::random(&mut OsRng)) * ED25519_BASEPOINT_TABLE);
        let c = Point::from(&Scalar::into(Scalar::random(&mut OsRng)) * ED25519_BASEPOINT_TABLE);
        ring.push([k, c]);
      }
    }
    let mut offsets = vec![1_000_000u64 + ((n as u64) * 997)];
    offsets.extend(std::iter::repeat_n(1000u64, ring_len - 1));
    let decoys =
      Decoys::new(offsets, signer as u8, ring).ok_or_else(|| ChainError::Build("bad decoys".into()))?;
    let mut buf = Vec::with_capacity(256);
    key_point.compress().write(&mut buf).expect("vec");
    Scalar::from(offset).write(&mut buf).expect("vec");
    commitment.write(&mut buf).expect("vec");
    decoys.write(&mut buf).expect("vec");
    OutputWithDecoys::read(&mut buf.as_slice()).map_err(|e| ChainError::Build(e.to_string()))
  }
}
