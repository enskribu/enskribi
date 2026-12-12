use aes_gcm::{
  aead::{Aead, KeyInit},
  Aes256Gcm, Nonce,
};

use crate::{codec::Key, header::PtrKey};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GcmError {
  #[error("authentication failed (wrong key or corrupted data)")]
  Tag,
  #[error("data shorter than a GCM tag")]
  TooShort,
}

/// `0x00 × 8 || u32_be(index)`. Unique per key only because keys are never reused.
pub fn nonce(index: u32) -> [u8; 12] {
  let mut n = [0u8; 12];
  n[8..].copy_from_slice(&index.to_be_bytes());
  n
}

pub fn seal(key: &Key, index: u32, plaintext: &[u8]) -> Vec<u8> {
  let cipher = Aes256Gcm::new((&key.0).into());
  cipher
    .encrypt(&Nonce::from(nonce(index)), plaintext)
    .expect("AES-GCM encryption of bounded input cannot fail")
}

pub fn open(key: &Key, index: u32, data: &[u8]) -> Result<Vec<u8>, GcmError> {
  if data.len() < 16 {
    return Err(GcmError::TooShort);
  }
  let cipher = Aes256Gcm::new((&key.0).into());
  cipher.decrypt(&Nonce::from(nonce(index)), data).map_err(|_| GcmError::Tag)
}

/// GCM keystream under the pointer key: ciphertext of 32 zero bytes, tag dropped.
pub fn pad(ptr_key: &PtrKey, index: u32) -> [u8; 32] {
  let cipher = Aes256Gcm::new((&ptr_key.0).into());
  let ct = cipher
    .encrypt(&Nonce::from(nonce(index)), &[0u8; 32][..])
    .expect("AES-GCM encryption of 32 bytes cannot fail");
  ct[..32].try_into().expect("keystream prefix")
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn nonce_layout() {
    assert_eq!(nonce(0), [0u8; 12]);
    assert_eq!(nonce(1), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(nonce(u32::MAX), [0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
  }

  #[test]
  fn round_trip_and_wrong_key() {
    let k = Key::generate();
    for i in [0u32, 2, u32::MAX] {
      let pt = vec![i as u8; 952];
      let data = seal(&k, i, &pt);
      assert_eq!(data.len(), 968);
      assert_eq!(open(&k, i, &data).unwrap(), pt);
      assert_eq!(open(&k, i.wrapping_add(1), &data), Err(GcmError::Tag));
      assert_eq!(open(&Key::generate(), i, &data), Err(GcmError::Tag));
    }
  }

  #[test]
  fn pads_are_distinct_and_deterministic() {
    let pk = PtrKey::generate();
    assert_eq!(pad(&pk, 0), pad(&pk, 0));
    assert_ne!(pad(&pk, 0), pad(&pk, 1));
    assert_ne!(pad(&pk, 0), pad(&PtrKey::generate(), 0));
    let cipher = Aes256Gcm::new((&pk.0).into());
    let ct = cipher.encrypt(&Nonce::from(nonce(7)), &[0u8; 32][..]).unwrap();
    assert_eq!(ct.len(), 48);
    assert_eq!(&ct[..32], &pad(&pk, 7));
  }
}
