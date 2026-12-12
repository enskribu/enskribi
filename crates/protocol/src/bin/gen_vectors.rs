// Usage: cargo run -p protocol --bin gen-vectors -- <output dir>

use monero_oxide::{
  ed25519::CompressedPoint,
  transaction::{Input, Output, Timelock, Transaction, TransactionPrefix},
};
use protocol::{
  codec::{self, Handle, Key, TYPE_HANDLE, TYPE_KEY},
  extra::encode_arbitrary_data_fields,
  frame::{assemble_chunk, DATA_LEN, RECORD_LEN},
  gcm,
  header::{Compression, PtrKey, HEADER_LEN},
  vectors::*,
  writer::{blob, prepare_with},
};

/// Deterministic, not cryptographic.
fn prng(seed: u64, len: usize) -> Vec<u8> {
  let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
  (0..len)
    .map(|_| {
      x ^= x << 13;
      x ^= x >> 7;
      x ^= x << 17;
      (x >> 24) as u8
    })
    .collect()
}

pub fn synthetic_tx(data: &[u8; DATA_LEN]) -> Transaction {
  let mut extra = vec![0x01];
  extra.extend(CompressedPoint::G.to_bytes());
  extra.extend([0x02, 0x09, 0x01]);
  extra.extend([0u8; 8]);
  let parts: Vec<&[u8]> = vec![&data[..254], &data[254..508], &data[508..762], &data[762..]];
  encode_arbitrary_data_fields(&parts, &mut extra);
  assert_eq!(extra.len(), 1060);
  Transaction::V2 {
    prefix: TransactionPrefix {
      additional_timelock: Timelock::None,
      inputs: vec![Input::ToKey { amount: None, key_offsets: vec![1; 16], key_image: CompressedPoint::G }],
      outputs: vec![
        Output { amount: None, key: CompressedPoint::G, view_tag: Some(0) },
        Output { amount: None, key: CompressedPoint::G, view_tag: Some(1) },
      ],
      extra,
    },
    proofs: None,
  }
}

fn message_vector(name: &str, seed: u64, plaintext: Vec<u8>, compression: Compression) -> MessageVector {
  let key = Key(prng(seed, 32).try_into().unwrap());
  let ptr_key = PtrKey(prng(seed + 1000, 32).try_into().unwrap());
  let prepared = prepare_with(&plaintext, compression, ptr_key.clone()).unwrap();
  let n = prepared.chunk_count();
  let body = &prepared.stream[HEADER_LEN..];
  let upload = blob(&key, &prepared);
  assert_eq!(upload.len(), n * RECORD_LEN);

  let mut chunks: Vec<ChunkVector> = Vec::with_capacity(n);
  let mut next = [0u8; 32];
  for i in (0..n).rev() {
    let record: [u8; RECORD_LEN] = upload[i * RECORD_LEN..(i + 1) * RECORD_LEN].try_into().unwrap();
    let data = assemble_chunk(&record, &next);
    let tx = synthetic_tx(&data);
    let tx_bytes = tx.serialize();
    let parsed = protocol::tx::parse(&tx_bytes).unwrap();
    assert_eq!(parsed.txid, tx.hash());
    assert_eq!(protocol::extra::arbitrary_data(&parsed.extra), data);
    let txid = tx.hash();
    chunks.push(ChunkVector {
      index: i as u32,
      nonce_hex: hex::encode(gcm::nonce(i as u32)),
      txid_hex: hex::encode(txid),
      next_txid_hex: hex::encode(next),
      payload_hex: hex::encode(prepared.payloads[i]),
      pad_hex: hex::encode(&record[..32]),
      ciphertext_hex: hex::encode(&record[32..]),
      record_hex: hex::encode(record),
      data_hex: hex::encode(data),
      tx_hex: hex::encode(&tx_bytes),
      extra_hex: hex::encode(&tx.prefix().extra),
    });
    next = txid;
  }
  chunks.reverse();
  let head = next;
  MessageVector {
    name: name.to_string(),
    key_hex: hex::encode(key.0),
    key: key.encode(),
    ptr_key_hex: hex::encode(ptr_key.0),
    handle: Handle(head).encode(),
    head_txid_hex: hex::encode(head),
    plaintext_hex: hex::encode(&plaintext),
    compression_id: compression.id(),
    body_hex: hex::encode(body),
    header_hex: hex::encode(prepared.header.encode()),
    stream_hex: hex::encode(&prepared.stream),
    chunk_count: n,
    blob_hex: hex::encode(&upload),
    chunks,
  }
}

fn main() {
  let out_dir = std::env::args().nth(1).unwrap_or_else(|| "../../test-vectors".to_string());
  std::fs::create_dir_all(&out_dir).unwrap();

  let lorem = b"The quick brown fox jumps over the lazy dog. ".repeat(80);
  let vectors = vec![
    message_vector("empty-none", 1, vec![], Compression::None),
    message_vector("one-byte-none", 2, vec![0x42], Compression::None),
    message_vector("hello-none", 3, b"hello, world".to_vec(), Compression::None),
    message_vector("910-none-one-chunk", 4, prng(104, 910), Compression::None),
    message_vector("911-none-two-chunks", 5, prng(105, 911), Compression::None),
    message_vector("1862-none-two-chunks", 6, prng(106, 910 + 952), Compression::None),
    message_vector("2857-none-four-chunks", 7, prng(107, 3 * 952 + 1), Compression::None),
    message_vector("empty-deflate", 8, vec![], Compression::DeflateRaw),
    message_vector("hello-deflate", 9, b"hello, world".to_vec(), Compression::DeflateRaw),
    message_vector("lorem-deflate", 10, lorem, Compression::DeflateRaw),
    message_vector("random-5000-deflate", 11, prng(111, 5000), Compression::DeflateRaw),
  ];

  let file =
    VectorFile { version: VECTORS_VERSION, generated_by: "crates/protocol gen-vectors".to_string(), vectors };
  std::fs::write(format!("{out_dir}/messages.json"), serde_json::to_string_pretty(&file).unwrap()).unwrap();

  let key_body: [u8; 32] = prng(201, 32).try_into().unwrap();
  let handle_body: [u8; 32] = prng(202, 32).try_into().unwrap();
  let key_str = codec::encode(TYPE_KEY, &key_body);
  let handle_str = codec::encode(TYPE_HANDLE, &handle_body);
  let typo = {
    let mut c: Vec<char> = key_str.chars().collect();
    let i = c.len() / 2;
    c[i] = if c[i] == '3' { '4' } else { '3' };
    c.into_iter().collect::<String>()
  };
  let codec_file = CodecVectorFile {
    version: VECTORS_VERSION,
    valid: vec![
      CodecVector { kind: "key".into(), body_hex: hex::encode(key_body), encoded: key_str.clone() },
      CodecVector { kind: "handle".into(), body_hex: hex::encode(handle_body), encoded: handle_str.clone() },
      CodecVector {
        kind: "key".into(),
        body_hex: hex::encode([0u8; 32]),
        encoded: codec::encode(TYPE_KEY, &[0u8; 32]),
      },
      CodecVector {
        kind: "handle".into(),
        body_hex: hex::encode([0xffu8; 32]),
        encoded: codec::encode(TYPE_HANDLE, &[0xffu8; 32]),
      },
    ],
    invalid: vec![
      InvalidCodecVector { kind: "key".into(), encoded: typo, error: "checksum".into() },
      InvalidCodecVector { kind: "key".into(), encoded: handle_str.clone(), error: "type".into() },
      InvalidCodecVector { kind: "handle".into(), encoded: key_str.clone(), error: "type".into() },
      InvalidCodecVector {
        kind: "key".into(),
        encoded: key_str[..key_str.len() - 1].to_string(),
        error: "checksum-or-length".into(),
      },
      InvalidCodecVector { kind: "key".into(), encoded: "0OIl".into(), error: "base58".into() },
    ],
  };
  std::fs::write(format!("{out_dir}/codec.json"), serde_json::to_string_pretty(&codec_file).unwrap())
    .unwrap();
  eprintln!("wrote {out_dir}/messages.json and {out_dir}/codec.json");
}
