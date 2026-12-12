// version(1) || total_length(u64 BE) || compression_id(1) || ptr_key(32)

use zeroize::{Zeroize, ZeroizeOnDrop};

pub const HEADER_LEN: usize = 42;
pub const VERSION: u8 = 1;
pub const PTR_KEY_LEN: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Compression {
  None = 0,
  DeflateRaw = 1,
}

impl Compression {
  pub fn from_id(id: u8) -> Option<Compression> {
    match id {
      0 => Some(Compression::None),
      1 => Some(Compression::DeflateRaw),
      _ => None,
    }
  }

  pub fn id(self) -> u8 {
    self as u8
  }
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PtrKey(pub [u8; PTR_KEY_LEN]);

impl std::fmt::Debug for PtrKey {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str("PtrKey(..)")
  }
}

impl PtrKey {
  pub fn generate() -> PtrKey {
    use rand_core::{OsRng, RngCore};
    let mut b = [0u8; PTR_KEY_LEN];
    OsRng.fill_bytes(&mut b);
    PtrKey(b)
  }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HeaderError {
  #[error("header truncated: need {HEADER_LEN} bytes, got {0}")]
  Truncated(usize),
  #[error("unknown object header version {0}")]
  UnknownVersion(u8),
  #[error("unknown compression id {0}")]
  UnknownCompression(u8),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ObjectHeader {
  pub version: u8,
  /// Length of the stream after the header, after compression.
  pub total_length: u64,
  pub compression: Compression,
  pub ptr_key: PtrKey,
}

impl ObjectHeader {
  pub fn new(total_length: u64, compression: Compression, ptr_key: PtrKey) -> ObjectHeader {
    ObjectHeader { version: VERSION, total_length, compression, ptr_key }
  }

  pub fn encode(&self) -> [u8; HEADER_LEN] {
    let mut out = [0u8; HEADER_LEN];
    out[0] = self.version;
    out[1..9].copy_from_slice(&self.total_length.to_be_bytes());
    out[9] = self.compression.id();
    out[10..].copy_from_slice(&self.ptr_key.0);
    out
  }

  pub fn decode(bytes: &[u8]) -> Result<ObjectHeader, HeaderError> {
    if bytes.len() < HEADER_LEN {
      return Err(HeaderError::Truncated(bytes.len()));
    }
    let version = bytes[0];
    if version != VERSION {
      return Err(HeaderError::UnknownVersion(version));
    }
    let total_length = u64::from_be_bytes(bytes[1..9].try_into().expect("8 bytes"));
    let compression = Compression::from_id(bytes[9]).ok_or(HeaderError::UnknownCompression(bytes[9]))?;
    let ptr_key = PtrKey(bytes[10..HEADER_LEN].try_into().expect("32 bytes"));
    Ok(ObjectHeader { version, total_length, compression, ptr_key })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn round_trip_and_rejects() {
    let h = ObjectHeader::new(0x0102_0304_0506_0708, Compression::DeflateRaw, PtrKey([0xAB; 32]));
    let b = h.encode();
    assert_eq!(b.len(), 42);
    assert_eq!(&b[..10], &[1, 1, 2, 3, 4, 5, 6, 7, 8, 1]);
    assert!(b[10..].iter().all(|x| *x == 0xAB));
    assert_eq!(ObjectHeader::decode(&b).unwrap(), h);
    let mut bad = b;
    bad[0] = 2;
    assert_eq!(ObjectHeader::decode(&bad), Err(HeaderError::UnknownVersion(2)));
    let mut bad = b;
    bad[9] = 9;
    assert_eq!(ObjectHeader::decode(&bad), Err(HeaderError::UnknownCompression(9)));
    assert_eq!(ObjectHeader::decode(&b[..41]), Err(HeaderError::Truncated(41)));
  }
}
