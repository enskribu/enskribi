use protocol::{
  codec::{self, Handle, Key, TYPE_HANDLE, TYPE_KEY},
  frame::{assemble_chunk, RECORD_LEN},
  header::{Compression, ObjectHeader, PtrKey},
  vectors::*,
  walker::{Step, Walker},
  writer::{blob, encrypt_chunk, prepare_with, record},
};

fn load<T: serde::de::DeserializeOwned>(name: &str) -> T {
  let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-vectors/");
  let s = std::fs::read_to_string(format!("{path}{name}")).expect("run gen-vectors first");
  serde_json::from_str(&s).unwrap()
}

#[test]
fn messages_write_side_is_byte_identical() {
  let file: VectorFile = load("messages.json");
  assert_eq!(file.version, VECTORS_VERSION);
  for v in &file.vectors {
    let key = Key(hex::decode(&v.key_hex).unwrap().try_into().unwrap());
    assert_eq!(key.encode(), v.key, "{}", v.name);
    let ptr_key = PtrKey(hex::decode(&v.ptr_key_hex).unwrap().try_into().unwrap());
    let plain = hex::decode(&v.plaintext_hex).unwrap();
    let compression = Compression::from_id(v.compression_id).unwrap();
    let body = hex::decode(&v.body_hex).unwrap();
    let header = ObjectHeader::new(body.len() as u64, compression, ptr_key.clone());
    assert_eq!(hex::encode(header.encode()), v.header_hex);
    let mut stream = header.encode().to_vec();
    stream.extend_from_slice(&body);
    assert_eq!(hex::encode(&stream), v.stream_hex);
    let payloads = protocol::frame::split_stream(&stream);
    assert_eq!(payloads.len(), v.chunk_count);
    let ours = prepare_with(&plain, compression, ptr_key.clone()).unwrap();
    assert_eq!(ours.chunk_count(), v.chunk_count);
    if compression == Compression::None {
      assert_eq!(ours.stream, stream);
      assert_eq!(hex::encode(blob(&key, &ours)), v.blob_hex, "{} blob", v.name);
    } else {
      assert_eq!(protocol::compress::inflate_raw(&body, 1 << 24).unwrap(), plain);
    }
    let upload = hex::decode(&v.blob_hex).unwrap();
    assert_eq!(upload.len(), v.chunk_count * RECORD_LEN);
    for c in &v.chunks {
      let i = c.index as usize;
      let rec = record(&key, &ptr_key, c.index, &payloads[i]);
      assert_eq!(hex::encode(rec), c.record_hex, "{} record {}", v.name, c.index);
      assert_eq!(&upload[i * RECORD_LEN..(i + 1) * RECORD_LEN], &rec[..]);
      assert_eq!(hex::encode(&rec[..32]), c.pad_hex);
      assert_eq!(hex::encode(protocol::gcm::pad(&ptr_key, c.index)), c.pad_hex);
      assert_eq!(hex::encode(&rec[32..]), c.ciphertext_hex);
      let next: [u8; 32] = hex::decode(&c.next_txid_hex).unwrap().try_into().unwrap();
      assert_eq!(hex::encode(assemble_chunk(&rec, &next)), c.data_hex, "{} chunk {}", v.name, c.index);
      assert_eq!(hex::encode(protocol::gcm::nonce(c.index)), c.nonce_hex);
      let tx = hex::decode(&c.tx_hex).unwrap();
      let parsed = protocol::tx::parse(&tx).unwrap();
      assert_eq!(hex::encode(parsed.txid), c.txid_hex);
      assert_eq!(hex::encode(&parsed.extra), c.extra_hex);
    }
  }
}

#[test]
fn messages_read_side_walks_and_matches() {
  let file: VectorFile = load("messages.json");
  for v in &file.vectors {
    let key = Key::decode(&v.key).unwrap();
    let handle = Handle::decode(&v.handle).unwrap();
    assert_eq!(hex::encode(handle.0), v.head_txid_hex);
    let by_txid: std::collections::HashMap<String, &ChunkVector> =
      v.chunks.iter().map(|c| (c.txid_hex.clone(), c)).collect();
    let mut w = Walker::new(key, &handle, 1 << 24);
    let mut fed = 0;
    let out = loop {
      let c = by_txid[&hex::encode(w.next_txid())];
      assert_eq!(c.index, w.chunk_index());
      fed += 1;
      match w.feed_tx(&hex::decode(&c.tx_hex).unwrap()).unwrap() {
        Step::Continue { .. } => {}
        Step::Done(out) => break out,
      }
    };
    assert_eq!(fed, v.chunk_count);
    assert_eq!(hex::encode(out), v.plaintext_hex, "{}", v.name);
  }
}

#[test]
fn reader_aborts_on_txid_mismatch_and_unknown_version() {
  let file: VectorFile = load("messages.json");
  let v = file.vectors.iter().find(|v| v.chunk_count >= 2).unwrap();
  let key = Key::decode(&v.key).unwrap();
  let mut w = Walker::new(key.clone(), &Handle::decode(&v.handle).unwrap(), 1 << 24);
  let err = w.feed_tx(&hex::decode(&v.chunks[1].tx_hex).unwrap()).unwrap_err();
  assert!(matches!(err, protocol::walker::WalkError::TxidMismatch { .. }));

  let ptr_key = PtrKey(hex::decode(&v.ptr_key_hex).unwrap().try_into().unwrap());
  let mut payload: [u8; 952] = hex::decode(&v.chunks[0].payload_hex).unwrap().try_into().unwrap();
  payload[0] = 2;
  let next: [u8; 32] = hex::decode(&v.chunks[0].next_txid_hex).unwrap().try_into().unwrap();
  let data = encrypt_chunk(&key, &ptr_key, 0, &next, &payload);
  let mut w = Walker::new(key, &Handle([0u8; 32]), 1 << 24);
  let err = w.feed_data(&data).unwrap_err();
  assert!(matches!(
    err,
    protocol::walker::WalkError::Header(protocol::header::HeaderError::UnknownVersion(2))
  ));
}

#[test]
fn codec_vectors() {
  let file: CodecVectorFile = load("codec.json");
  for v in &file.valid {
    let body: [u8; 32] = hex::decode(&v.body_hex).unwrap().try_into().unwrap();
    let t = if v.kind == "key" { TYPE_KEY } else { TYPE_HANDLE };
    assert_eq!(codec::encode(t, &body), v.encoded);
    assert_eq!(codec::decode(t, &v.encoded).unwrap(), body);
  }
  for v in &file.invalid {
    let t = if v.kind == "key" { TYPE_KEY } else { TYPE_HANDLE };
    let err = codec::decode(t, &v.encoded).unwrap_err();
    match v.error.as_str() {
      "checksum" => assert!(matches!(err, codec::CodecError::Checksum), "{err:?}"),
      "type" => assert!(matches!(err, codec::CodecError::WrongType { .. }), "{err:?}"),
      "base58" => assert!(matches!(err, codec::CodecError::InvalidBase58), "{err:?}"),
      _ => {}
    }
  }
}

#[test]
fn real_signed_chunk_tx_parses() {
  let v: serde_json::Value = load("real-chunk-tx.json");
  let tx = hex::decode(v["tx_hex"].as_str().unwrap()).unwrap();
  let parsed = protocol::tx::parse(&tx).unwrap();
  assert_eq!(hex::encode(parsed.txid), v["txid_hex"].as_str().unwrap());
  assert_eq!(hex::encode(&parsed.extra), v["extra_hex"].as_str().unwrap());
  assert_eq!(parsed.extra.len(), 1060);
  let data = protocol::extra::arbitrary_data(&parsed.extra);
  assert_eq!(hex::encode(data), v["data_hex"].as_str().unwrap());
}
