// At most 15 outputs plus change per split: 16 outputs is the Bulletproof+ cap.

use monero_wallet::{
  interface::FeeRate,
  send::{Change, SendError, SignableTransaction},
  OutputWithDecoys,
};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::{backend::SignedTx, chunk::RCT_TYPE, error::ChainError, keys::WalletKeys};

pub const MAX_SPLIT_OUTPUTS: usize = 15;

/// Reduces `count` until `input` can fund it; returns the count used.
pub(crate) fn sign_split(
  keys: &WalletKeys,
  input: OutputWithDecoys,
  denomination: u64,
  count: usize,
  fee_rate: FeeRate,
) -> Result<(SignedTx, usize), ChainError> {
  let count = count.clamp(1, MAX_SPLIT_OUTPUTS);
  let addr = keys.address();
  let mut n = count;
  loop {
    let mut ovk = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(ovk.as_mut());
    let payments = vec![(addr, denomination); n];
    match SignableTransaction::new(
      RCT_TYPE,
      ovk,
      vec![input.clone()],
      payments,
      Change::new(keys.view_pair(), None),
      vec![],
      fee_rate,
    ) {
      Ok(stx) => {
        let fee = stx.necessary_fee();
        let tx = stx.sign(&mut OsRng, keys.spend())?;
        return Ok((
          SignedTx {
            txid: tx.hash(),
            weight: tx.weight(),
            fee,
            extra_len: tx.prefix().extra.len(),
            bytes: tx.serialize(),
          },
          n,
        ));
      }
      Err(SendError::NotEnoughFunds { .. }) if n > 1 => n -= 1,
      Err(e) => return Err(e.into()),
    }
  }
}
