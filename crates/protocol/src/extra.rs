// Same tolerance as monero-oxide's `Extra::read`: stop at the first field that does not decode, keep what came before.

pub const ARBITRARY_DATA_MARKER: u8 = 0x7F;
pub const MAX_TX_EXTRA_NONCE_SIZE: usize = 255;

pub fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
  let mut value: u64 = 0;
  for (i, b) in buf.iter().enumerate() {
    if i >= 10 {
      return None;
    }
    value |= u64::from(b & 0x7f) << (7 * i);
    if b & 0x80 == 0 {
      return Some((value, i + 1));
    }
  }
  None
}

pub fn write_varint(mut v: u64, out: &mut Vec<u8>) {
  while v >= 0x80 {
    out.push((v as u8 & 0x7f) | 0x80);
    v >>= 7;
  }
  out.push(v as u8);
}

pub fn nonce_fields(extra: &[u8]) -> Vec<&[u8]> {
  let mut out = Vec::new();
  let mut i = 0;
  while i < extra.len() {
    let tag = extra[i];
    i += 1;
    match tag {
      0x00 => {
        // only zeros may follow, up to 255 bytes total
        if extra[i..].iter().any(|b| *b != 0) || extra.len() - (i - 1) > 255 {
          break;
        }
        i = extra.len();
      }
      0x01 => {
        if extra.len() < i + 32 {
          break;
        }
        i += 32;
      }
      0x02 | 0x03 | 0xDE => {
        let Some((len, n)) = read_varint(&extra[i..]) else { break };
        i += n;
        let len = len as usize;
        if tag == 0x02 && len > MAX_TX_EXTRA_NONCE_SIZE {
          break;
        }
        if extra.len() < i + len {
          break;
        }
        if tag == 0x02 {
          out.push(&extra[i..i + len]);
        }
        i += len;
      }
      0x04 => {
        let Some((count, n)) = read_varint(&extra[i..]) else { break };
        i += n;
        let Some(bytes) = count.checked_mul(32) else { break };
        let bytes = bytes as usize;
        if extra.len() < i + bytes {
          break;
        }
        i += bytes;
      }
      _ => break,
    }
  }
  out
}

pub fn arbitrary_data(extra: &[u8]) -> Vec<u8> {
  let mut out = Vec::new();
  for field in nonce_fields(extra) {
    if field.first() == Some(&ARBITRARY_DATA_MARKER) {
      out.extend_from_slice(&field[1..]);
    }
  }
  out
}

pub fn encode_arbitrary_data_fields(parts: &[&[u8]], out: &mut Vec<u8>) {
  for part in parts {
    out.push(0x02);
    write_varint((part.len() + 1) as u64, out);
    out.push(ARBITRARY_DATA_MARKER);
    out.extend_from_slice(part);
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn varint() {
    let mut v = vec![];
    write_varint(255, &mut v);
    assert_eq!(v, [0xff, 0x01]);
    assert_eq!(read_varint(&v), Some((255, 2)));
    let mut v = vec![];
    write_varint(127, &mut v);
    assert_eq!(v, [0x7f]);
  }

  #[test]
  fn parses_layout_and_ignores_payment_id() {
    let mut extra = vec![0x01];
    extra.extend([0u8; 32]);
    extra.extend([0x02, 0x09, 0x01]);
    extra.extend([0xAA; 8]);
    let a = [1u8; 254];
    let b = [2u8; 238];
    encode_arbitrary_data_fields(&[&a, &b], &mut extra);
    assert_eq!(extra.len(), 33 + 11 + 258 + 242);
    let data = arbitrary_data(&extra);
    assert_eq!(data.len(), 254 + 238);
    assert_eq!(&data[..254], &a);
    assert_eq!(&data[254..], &b);
    extra.push(0x77);
    extra.extend([0u8; 5]);
    assert_eq!(arbitrary_data(&extra).len(), 254 + 238);
  }
}
