// No chunk-size constants here: take whatever arbitrary data is present.

use zeroize::Zeroize;

use crate::{
  codec::{Handle, Key},
  compress,
  extra::arbitrary_data,
  gcm,
  header::{Compression, HeaderError, ObjectHeader, PtrKey, HEADER_LEN},
  tx,
};

const PTR_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WalkError {
  #[error("txid mismatch: expected {expected}, transaction hashes to {actual}")]
  TxidMismatch { expected: String, actual: String },
  #[error(transparent)]
  Tx(#[from] tx::TxError),
  #[error("transaction carries no arbitrary data")]
  NoData,
  #[error("data shorter than a pointer")]
  DataTooShort,
  #[error("wrong key (authentication tag failed at chunk {0})")]
  WrongKey(u32),
  #[error(transparent)]
  Header(#[from] HeaderError),
  #[error("declared length {declared} exceeds received {received} bytes")]
  LengthOverrun { declared: u64, received: usize },
  #[error("decompression failed: {0}")]
  Decompress(String),
  #[error("chunk index overflowed u32")]
  TooManyChunks,
  #[error("walk already finished")]
  Finished,
  #[error("decompressed size exceeds limit of {0} bytes")]
  TooLarge(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
  Continue { next_txid: [u8; 32] },
  Done(Vec<u8>),
}

pub struct Walker {
  key: Key,
  ptr_key: Option<PtrKey>,
  next: [u8; 32],
  index: u32,
  header: Option<ObjectHeader>,
  out: Vec<u8>,
  finished: bool,
  max_output: usize,
}

impl Drop for Walker {
  fn drop(&mut self) {
    self.out.zeroize();
  }
}

impl Walker {
  pub fn new(key: Key, handle: &Handle, max_output: usize) -> Walker {
    Walker {
      key,
      ptr_key: None,
      next: handle.0,
      index: 0,
      header: None,
      out: Vec::new(),
      finished: false,
      max_output,
    }
  }

  pub fn next_txid(&self) -> [u8; 32] {
    self.next
  }

  pub fn chunk_index(&self) -> u32 {
    self.index
  }

  pub fn header(&self) -> Option<&ObjectHeader> {
    self.header.as_ref()
  }

  pub fn feed_tx(&mut self, tx_bytes: &[u8]) -> Result<Step, WalkError> {
    if self.finished {
      return Err(WalkError::Finished);
    }
    let parsed = tx::parse(tx_bytes)?;
    if parsed.txid != self.next {
      return Err(WalkError::TxidMismatch {
        expected: hex::encode(self.next),
        actual: hex::encode(parsed.txid),
      });
    }
    let data = arbitrary_data(&parsed.extra);
    if data.is_empty() {
      return Err(WalkError::NoData);
    }
    self.feed_data(&data)
  }

  /// Skips the txid check; the caller must have verified it.
  pub fn feed_data(&mut self, data: &[u8]) -> Result<Step, WalkError> {
    if self.finished {
      return Err(WalkError::Finished);
    }
    if data.len() < PTR_LEN {
      return Err(WalkError::DataTooShort);
    }
    let (ptr_ct, ciphertext) = data.split_at(PTR_LEN);
    let mut payload =
      gcm::open(&self.key, self.index, ciphertext).map_err(|_| WalkError::WrongKey(self.index))?;
    let body_start = if self.index == 0 {
      let header = ObjectHeader::decode(&payload).inspect_err(|_| payload.zeroize())?;
      self.ptr_key = Some(header.ptr_key.clone());
      self.header = Some(header);
      HEADER_LEN
    } else {
      0
    };
    self.out.extend_from_slice(&payload[body_start..]);
    payload.zeroize();

    let pad = gcm::pad(self.ptr_key.as_ref().expect("set on chunk 0"), self.index);
    let mut ptr = [0u8; PTR_LEN];
    for (p, (c, k)) in ptr.iter_mut().zip(ptr_ct.iter().zip(pad.iter())) {
      *p = c ^ k;
    }

    if ptr.iter().all(|b| *b == 0) {
      return self.finish();
    }
    self.next = ptr;
    self.index = self.index.checked_add(1).ok_or(WalkError::TooManyChunks)?;
    Ok(Step::Continue { next_txid: self.next })
  }

  fn finish(&mut self) -> Result<Step, WalkError> {
    self.finished = true;
    let header = self.header.as_ref().expect("header set on chunk 0 before finishing");
    let declared = header.total_length;
    if declared > self.out.len() as u64 {
      return Err(WalkError::LengthOverrun { declared, received: self.out.len() });
    }
    let compression = header.compression;
    let mut stream = std::mem::take(&mut self.out);
    stream.truncate(declared as usize);
    let plain = match compression {
      Compression::None => {
        if stream.len() > self.max_output {
          stream.zeroize();
          return Err(WalkError::TooLarge(self.max_output));
        }
        stream
      }
      Compression::DeflateRaw => {
        let r =
          compress::inflate_raw(&stream, self.max_output).map_err(|e| WalkError::Decompress(e.to_string()));
        stream.zeroize();
        r?
      }
    };
    Ok(Step::Done(plain))
  }
}
