use crate::header::HEADER_LEN;

pub const DATA_LEN: usize = 1000;
pub const PTR_LEN: usize = 32;
pub const TAG_LEN: usize = 16;
pub const PAYLOAD_LEN: usize = DATA_LEN - PTR_LEN - TAG_LEN; // 952
pub const CIPHERTEXT_LEN: usize = PAYLOAD_LEN + TAG_LEN; // 968
pub const RECORD_LEN: usize = PTR_LEN + CIPHERTEXT_LEN; // 1000
pub const FIRST_CHUNK_DATA_LEN: usize = PAYLOAD_LEN - HEADER_LEN; // 910
pub const MAX_CHUNKS: u64 = 1 << 32;

pub fn chunk_count(stream_len: usize) -> usize {
  stream_len.div_ceil(PAYLOAD_LEN).max(1)
}

pub fn split_stream(stream: &[u8]) -> Vec<[u8; PAYLOAD_LEN]> {
  let n = chunk_count(stream.len());
  let mut out = Vec::with_capacity(n);
  for i in 0..n {
    let start = i * PAYLOAD_LEN;
    let end = (start + PAYLOAD_LEN).min(stream.len());
    let mut p = [0u8; PAYLOAD_LEN];
    if start < stream.len() {
      p[..end - start].copy_from_slice(&stream[start..end]);
    }
    out.push(p);
  }
  out
}

pub fn build_record(pad: &[u8; PTR_LEN], ciphertext: &[u8; CIPHERTEXT_LEN]) -> [u8; RECORD_LEN] {
  let mut r = [0u8; RECORD_LEN];
  r[..PTR_LEN].copy_from_slice(pad);
  r[PTR_LEN..].copy_from_slice(ciphertext);
  r
}

/// `(next_txid XOR pad) || ciphertext`
pub fn assemble_chunk(record: &[u8; RECORD_LEN], next_txid: &[u8; PTR_LEN]) -> [u8; DATA_LEN] {
  let mut data = *record;
  for (d, t) in data[..PTR_LEN].iter_mut().zip(next_txid) {
    *d ^= t;
  }
  data
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn geometry() {
    assert_eq!(PAYLOAD_LEN, 952);
    assert_eq!(CIPHERTEXT_LEN, 968);
    assert_eq!(RECORD_LEN, DATA_LEN);
    assert_eq!(FIRST_CHUNK_DATA_LEN, 910);
  }

  #[test]
  fn counts() {
    assert_eq!(chunk_count(0), 1);
    assert_eq!(chunk_count(10), 1);
    assert_eq!(chunk_count(952), 1);
    assert_eq!(chunk_count(953), 2);
    assert_eq!(chunk_count(952 * 2), 2);
    assert_eq!(chunk_count(952 * 2 + 1), 3);
  }

  #[test]
  fn split_pads() {
    let s = vec![0xAB; 953];
    let parts = split_stream(&s);
    assert_eq!(parts.len(), 2);
    assert!(parts[0].iter().all(|b| *b == 0xAB));
    assert_eq!(parts[1][0], 0xAB);
    assert!(parts[1][1..].iter().all(|b| *b == 0));
    assert_eq!(split_stream(&[]).len(), 1);
  }

  #[test]
  fn assemble_xors_only_the_pointer() {
    let record = build_record(&[0x0F; 32], &[0x33; CIPHERTEXT_LEN]);
    let data = assemble_chunk(&record, &[0xF0; 32]);
    assert!(data[..32].iter().all(|b| *b == 0xFF));
    assert_eq!(&data[32..], &record[32..]);
    assert_eq!(assemble_chunk(&record, &[0; 32]), record);
  }
}
