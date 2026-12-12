// base58(type(1) || body(32) || checksum(4)), checksum = SHA-256(SHA-256(type || body))[..4]

use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const TYPE_HANDLE: u8 = 0x01;
pub const TYPE_KEY: u8 = 0x02;

const BODY_LEN: usize = 32;
const CHECKSUM_LEN: usize = 4;
const ENCODED_LEN: usize = 1 + BODY_LEN + CHECKSUM_LEN;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
  #[error("not valid base58")]
  InvalidBase58,
  #[error("wrong length: expected {expected} bytes, got {got}")]
  WrongLength { expected: usize, got: usize },
  #[error("wrong type byte: expected {expected:#04x} ({expected_name}), got {got:#04x}")]
  WrongType { expected: u8, expected_name: &'static str, got: u8 },
  #[error("checksum mismatch (typo?)")]
  Checksum,
}

fn type_name(t: u8) -> &'static str {
  match t {
    TYPE_HANDLE => "handle",
    TYPE_KEY => "key",
    _ => "unknown",
  }
}

pub fn checksum(type_byte: u8, body: &[u8]) -> [u8; CHECKSUM_LEN] {
  let mut first = Sha256::new();
  first.update([type_byte]);
  first.update(body);
  let first = first.finalize();
  let second = Sha256::digest(first);
  let mut out = [0u8; CHECKSUM_LEN];
  out.copy_from_slice(&second[..CHECKSUM_LEN]);
  out
}

pub fn encode(type_byte: u8, body: &[u8; BODY_LEN]) -> String {
  let mut buf = Vec::with_capacity(ENCODED_LEN);
  buf.push(type_byte);
  buf.extend_from_slice(body);
  buf.extend_from_slice(&checksum(type_byte, body));
  bs58::encode(buf).into_string()
}

/// Also accepts 64 hex chars as the raw body, which has no type byte or checksum.
pub fn decode(expected_type: u8, s: &str) -> Result<[u8; BODY_LEN], CodecError> {
  let s = s.trim();
  if s.len() == 2 * BODY_LEN && s.bytes().all(|b| b.is_ascii_hexdigit()) {
    let mut body = [0u8; BODY_LEN];
    hex::decode_to_slice(s, &mut body).map_err(|_| CodecError::InvalidBase58)?;
    return Ok(body);
  }
  let bytes = bs58::decode(s).into_vec().map_err(|_| CodecError::InvalidBase58)?;
  let Some(&got_type) = bytes.first() else {
    return Err(CodecError::WrongLength { expected: ENCODED_LEN, got: 0 });
  };
  if got_type != expected_type {
    return Err(CodecError::WrongType {
      expected: expected_type,
      expected_name: type_name(expected_type),
      got: got_type,
    });
  }
  if bytes.len() != ENCODED_LEN {
    return Err(CodecError::WrongLength { expected: ENCODED_LEN, got: bytes.len() });
  }
  let body: [u8; BODY_LEN] = bytes[1..1 + BODY_LEN].try_into().expect("length checked");
  let expected = checksum(expected_type, &body);
  if bytes[1 + BODY_LEN..] != expected {
    return Err(CodecError::Checksum);
  }
  Ok(body)
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key(pub [u8; 32]);

impl core::fmt::Debug for Key {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str("Key(<redacted>)")
  }
}

impl Key {
  pub fn generate() -> Key {
    use rand_core::{OsRng, RngCore};
    let mut k = [0u8; 32];
    OsRng.fill_bytes(&mut k);
    Key(k)
  }

  pub fn encode(&self) -> String {
    encode(TYPE_KEY, &self.0)
  }

  pub fn decode(s: &str) -> Result<Key, CodecError> {
    decode(TYPE_KEY, s).map(Key)
  }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Handle(pub [u8; 32]);

impl core::fmt::Debug for Handle {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    write!(f, "Handle({})", hex::encode(self.0))
  }
}

impl Handle {
  pub fn encode(&self) -> String {
    encode(TYPE_HANDLE, &self.0)
  }

  pub fn decode(s: &str) -> Result<Handle, CodecError> {
    decode(TYPE_HANDLE, s).map(Handle)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn round_trip() {
    let k = Key::generate();
    let s = k.encode();
    assert!(s.len() >= 49 && s.len() <= 52, "unexpected length {}", s.len());
    assert_eq!(Key::decode(&s).unwrap().0, k.0);
    let h = Handle([7u8; 32]);
    assert_eq!(Handle::decode(&h.encode()).unwrap(), h);
  }

  #[test]
  fn typo_fails_checksum() {
    let k = Key::generate();
    let mut s: Vec<char> = k.encode().chars().collect();
    let i = s.len() / 2;
    s[i] = if s[i] == '3' { '4' } else { '3' };
    let s: String = s.into_iter().collect();
    let err = Key::decode(&s).unwrap_err();
    assert!(matches!(err, CodecError::Checksum | CodecError::WrongLength { .. }), "{err:?}");
  }

  #[test]
  fn raw_hex_is_accepted() {
    let k = Key::generate();
    let h = hex::encode(k.0);
    assert_eq!(Key::decode(&h).unwrap().0, k.0);
    assert_eq!(Handle::decode(&h.to_uppercase()).unwrap().0, k.0);
    assert!(Key::decode(&h[..63]).is_err());
  }

  #[test]
  fn swapped_type_fails_on_type_byte() {
    let k = Key::generate();
    let h = Handle([9u8; 32]);
    assert!(matches!(Handle::decode(&k.encode()), Err(CodecError::WrongType { got: TYPE_KEY, .. })));
    assert!(matches!(Key::decode(&h.encode()), Err(CodecError::WrongType { got: TYPE_HANDLE, .. })));
  }
}
