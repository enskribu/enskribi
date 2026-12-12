use serde::{Deserialize, Serialize};

pub const VECTORS_VERSION: u32 = 2;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct VectorFile {
  pub version: u32,
  pub generated_by: String,
  pub vectors: Vec<MessageVector>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct MessageVector {
  pub name: String,
  pub key_hex: String,
  pub key: String,
  pub ptr_key_hex: String,
  pub handle: String,
  pub head_txid_hex: String,
  pub plaintext_hex: String,
  pub compression_id: u8,
  /// Deflate output is implementation-specific: other implementations must inflate this, not reproduce it.
  pub body_hex: String,
  pub header_hex: String,
  pub stream_hex: String,
  pub chunk_count: usize,
  pub blob_hex: String,
  pub chunks: Vec<ChunkVector>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ChunkVector {
  pub index: u32,
  pub nonce_hex: String,
  pub txid_hex: String,
  pub next_txid_hex: String,
  pub payload_hex: String,
  pub pad_hex: String,
  pub ciphertext_hex: String,
  pub record_hex: String,
  pub data_hex: String,
  /// Synthetic RctType::Null transaction carrying `data_hex`.
  pub tx_hex: String,
  pub extra_hex: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CodecVectorFile {
  pub version: u32,
  pub valid: Vec<CodecVector>,
  pub invalid: Vec<InvalidCodecVector>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CodecVector {
  pub kind: String,
  pub body_hex: String,
  pub encoded: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct InvalidCodecVector {
  pub kind: String,
  pub encoded: String,
  pub error: String,
}
