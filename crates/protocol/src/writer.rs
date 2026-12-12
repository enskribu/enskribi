use crate::{
  codec::Key,
  compress,
  frame::{
    assemble_chunk, build_record, chunk_count, split_stream, CIPHERTEXT_LEN, DATA_LEN, MAX_CHUNKS,
    PAYLOAD_LEN, PTR_LEN, RECORD_LEN,
  },
  gcm,
  header::{Compression, ObjectHeader, PtrKey, HEADER_LEN},
};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WriteError {
  #[error("message needs {0} chunks, above the 2^32 ceiling")]
  TooManyChunks(u64),
}

pub struct Prepared {
  pub header: ObjectHeader,
  pub stream: Vec<u8>,
  pub payloads: Vec<[u8; PAYLOAD_LEN]>,
}

impl Prepared {
  pub fn chunk_count(&self) -> usize {
    self.payloads.len()
  }
}

pub fn prepare(plaintext: &[u8], compression: Compression) -> Result<Prepared, WriteError> {
  prepare_with(plaintext, compression, PtrKey::generate())
}

/// Caller-supplied pointer key, for deterministic test vectors only.
pub fn prepare_with(
  plaintext: &[u8],
  compression: Compression,
  ptr_key: PtrKey,
) -> Result<Prepared, WriteError> {
  let body = match compression {
    Compression::None => plaintext.to_vec(),
    Compression::DeflateRaw => compress::deflate_raw(plaintext),
  };
  let header = ObjectHeader::new(body.len() as u64, compression, ptr_key);
  let mut stream = Vec::with_capacity(body.len() + HEADER_LEN);
  stream.extend_from_slice(&header.encode());
  stream.extend_from_slice(&body);
  let n = chunk_count(stream.len()) as u64;
  if n > MAX_CHUNKS {
    return Err(WriteError::TooManyChunks(n));
  }
  let payloads = split_stream(&stream);
  Ok(Prepared { header, stream, payloads })
}

pub fn chunk_count_for_body(compressed_len: usize) -> usize {
  chunk_count(compressed_len + HEADER_LEN)
}

pub fn encrypt_payload(key: &Key, index: u32, payload: &[u8; PAYLOAD_LEN]) -> [u8; CIPHERTEXT_LEN] {
  gcm::seal(key, index, payload).try_into().expect("seal of a 952-byte payload yields 968 bytes")
}

pub fn record(key: &Key, ptr_key: &PtrKey, index: u32, payload: &[u8; PAYLOAD_LEN]) -> [u8; RECORD_LEN] {
  build_record(&gcm::pad(ptr_key, index), &encrypt_payload(key, index, payload))
}

pub fn blob(key: &Key, prepared: &Prepared) -> Vec<u8> {
  let mut out = Vec::with_capacity(prepared.payloads.len() * RECORD_LEN);
  for (i, p) in prepared.payloads.iter().enumerate() {
    out.extend_from_slice(&record(key, &prepared.header.ptr_key, i as u32, p));
  }
  out
}

pub fn encrypt_chunk(
  key: &Key,
  ptr_key: &PtrKey,
  index: u32,
  next_txid: &[u8; PTR_LEN],
  payload: &[u8; PAYLOAD_LEN],
) -> [u8; DATA_LEN] {
  assemble_chunk(&record(key, ptr_key, index, payload), next_txid)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{
    codec::Handle,
    walker::{Step, WalkError, Walker},
  };
  use sha2::{Digest, Sha256};

  /// Fake chain: txid = SHA-256 of data.
  fn sign_blob(blob: &[u8]) -> (std::collections::HashMap<[u8; 32], [u8; DATA_LEN]>, [u8; 32]) {
    assert_eq!(blob.len() % RECORD_LEN, 0);
    let n = blob.len() / RECORD_LEN;
    let mut chain = std::collections::HashMap::new();
    let mut next = [0u8; 32];
    for i in (0..n).rev() {
      let record: [u8; RECORD_LEN] = blob[i * RECORD_LEN..(i + 1) * RECORD_LEN].try_into().unwrap();
      let data = assemble_chunk(&record, &next);
      let txid: [u8; 32] = Sha256::digest(data).into();
      chain.insert(txid, data);
      next = txid;
    }
    (chain, next)
  }

  fn walk(
    key: Key,
    head: [u8; 32],
    chain: &std::collections::HashMap<[u8; 32], [u8; DATA_LEN]>,
  ) -> (usize, Vec<u8>) {
    let mut w = Walker::new(key, &Handle(head), 1 << 24);
    let mut steps = 0;
    loop {
      let data = chain[&w.next_txid()];
      steps += 1;
      match w.feed_data(&data).unwrap() {
        Step::Continue { .. } => continue,
        Step::Done(out) => return (steps, out),
      }
    }
  }

  fn round_trip(plain: &[u8], compression: Compression) -> (usize, Vec<u8>) {
    let key = Key::generate();
    let prepared = prepare(plain, compression).unwrap();
    let n = prepared.chunk_count();
    let b = blob(&key, &prepared);
    assert_eq!(b.len(), n * RECORD_LEN);
    let (chain, head) = sign_blob(&b);
    let (steps, out) = walk(key, head, &chain);
    assert_eq!(steps, n);
    (n, out)
  }

  #[test]
  fn chunk_counts_and_reassembly() {
    for (len, expect_n) in [(0usize, 1usize), (1, 1), (910, 1), (911, 2), (910 + 952, 2), (3 * 952 + 1, 4)] {
      let plain: Vec<u8> = (0..len).map(|i| (i * 7 % 251) as u8).collect();
      let (n, out) = round_trip(&plain, Compression::None);
      assert_eq!(n, expect_n, "len {len}");
      assert_eq!(out, plain);
      let (_, out) = round_trip(&plain, Compression::DeflateRaw);
      assert_eq!(out, plain);
    }
  }

  #[test]
  fn encrypt_chunk_equals_record_plus_assemble() {
    let key = Key::generate();
    let prepared = prepare(b"x", Compression::None).unwrap();
    let next = [9u8; 32];
    let a = encrypt_chunk(&key, &prepared.header.ptr_key, 0, &next, &prepared.payloads[0]);
    let r = record(&key, &prepared.header.ptr_key, 0, &prepared.payloads[0]);
    assert_eq!(a, assemble_chunk(&r, &next));
    assert_eq!(&a[32..], &r[32..]);
  }

  #[test]
  fn wrong_key_halts_before_following_pointer() {
    let key = Key::generate();
    let prepared = prepare(b"two chunks please".as_slice(), Compression::None).unwrap();
    let data = encrypt_chunk(&key, &prepared.header.ptr_key, 0, &[1u8; 32], &prepared.payloads[0]);
    let mut w = Walker::new(Key::generate(), &Handle([0u8; 32]), 1 << 20);
    assert_eq!(w.feed_data(&data), Err(WalkError::WrongKey(0)));
    assert_eq!(w.next_txid(), [0u8; 32]);
  }

  #[test]
  fn misassembled_chains_are_detected() {
    let key = Key::generate();
    let plain: Vec<u8> = (0..(910 + 2 * 952)).map(|i| (i % 253) as u8).collect();
    let prepared = prepare(&plain, Compression::None).unwrap();
    assert_eq!(prepared.chunk_count(), 3);
    let b = blob(&key, &prepared);
    let rec = |i: usize| -> [u8; RECORD_LEN] { b[i * RECORD_LEN..(i + 1) * RECORD_LEN].try_into().unwrap() };
    let id = |d: &[u8; DATA_LEN]| -> [u8; 32] { Sha256::digest(d).into() };

    // reordered: head points at chunk 2's data where chunk 1 should be
    let d2 = assemble_chunk(&rec(2), &[0; 32]);
    let d1_swapped = assemble_chunk(&rec(2), &id(&d2));
    let d0 = assemble_chunk(&rec(0), &id(&d1_swapped));
    let mut w = Walker::new(key.clone(), &Handle(id(&d0)), 1 << 20);
    assert!(matches!(w.feed_data(&d0).unwrap(), Step::Continue { .. }));
    assert_eq!(w.feed_data(&d1_swapped), Err(WalkError::WrongKey(1)));

    // truncated: head's pointer zeroed
    let d0_end = assemble_chunk(&rec(0), &[0; 32]);
    let mut w = Walker::new(key.clone(), &Handle(id(&d0_end)), 1 << 20);
    assert!(matches!(w.feed_data(&d0_end), Err(WalkError::LengthOverrun { .. })));

    // loop: chunk 1 points back at the head
    let d1_loop = assemble_chunk(&rec(1), &id(&d0));
    let mut w = Walker::new(key, &Handle(id(&d0)), 1 << 20);
    w.feed_data(&d0).unwrap();
    w.feed_data(&d1_loop).unwrap();
    assert_eq!(w.feed_data(&d0), Err(WalkError::WrongKey(2)));
  }
}
