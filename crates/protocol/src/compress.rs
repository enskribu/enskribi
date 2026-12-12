use std::io::{Read, Write};

use flate2::{read::DeflateDecoder, write::DeflateEncoder, Compression as Level};

#[derive(Debug, thiserror::Error)]
#[error("deflate stream is invalid: {0}")]
pub struct DecompressError(String);

pub fn deflate_raw(input: &[u8]) -> Vec<u8> {
  let mut enc = DeflateEncoder::new(Vec::with_capacity(input.len() / 2 + 16), Level::best());
  enc.write_all(input).expect("writing to a Vec cannot fail");
  enc.finish().expect("finishing a Vec-backed encoder cannot fail")
}

pub fn inflate_raw(input: &[u8], limit: usize) -> Result<Vec<u8>, DecompressError> {
  let mut dec = DeflateDecoder::new(input).take(limit as u64 + 1);
  let mut out = Vec::new();
  dec.read_to_end(&mut out).map_err(|e| DecompressError(e.to_string()))?;
  if out.len() > limit {
    return Err(DecompressError(format!("output exceeds limit of {limit} bytes")));
  }
  Ok(out)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn round_trip() {
    let text = b"hello hello hello hello hello hello hello".repeat(20);
    let c = deflate_raw(&text);
    assert!(c.len() < text.len());
    // no zlib header (0x78), no gzip magic (0x1f 0x8b)
    assert_ne!(c[0], 0x78);
    assert_ne!(&c[..2], &[0x1f, 0x8b]);
    assert_eq!(inflate_raw(&c, 1 << 20).unwrap(), text);
    assert!(inflate_raw(&c, 10).is_err());
    assert_eq!(inflate_raw(&deflate_raw(b""), 16).unwrap(), b"");
  }
}
