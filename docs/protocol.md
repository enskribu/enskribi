# Data format

Reference implementation: `crates/protocol`. Fixtures: `/test-vectors`.
All integers are big-endian.

## Key and handle

| Item   | Bytes | String form |
|--------|-------|-------------|
| key    | 32 random | `base58(0x02 ‖ key ‖ checksum4)` |
| handle | head txid (32) | `base58(0x01 ‖ txid ‖ checksum4)` |

* checksum4 = first 4 bytes of SHA-256(SHA-256(type ‖ body)).
* base58 is the Bitcoin alphabet, plain big-number conversion, leading zero
  bytes → leading `1`s. Not Monero's block-based base58.
* Decoders check the type byte, then the length, then the checksum.
* One key per message, never reused.

## On-chain layout (one chunk per transaction)

```
tx_extra (1060 B)
├─ 0x01 tx public key                          33 B
├─ 0x02 nonce(9) → 0x01 ‖ enc. payment id      11 B
├─ 0x02 nonce(255) → 0x7F ‖ data[  0..254)    258 B
├─ 0x02 nonce(255) → 0x7F ‖ data[254..508)    258 B
├─ 0x02 nonce(255) → 0x7F ‖ data[508..762)    258 B
└─ 0x02 nonce(239) → 0x7F ‖ data[762..1000)   242 B
```

Nonce fields are `0x02 ‖ varint(len) ‖ bytes`; `len` counts the 0x7F marker.

```
data (1000 B) = ptr_ct (32) ‖ ct (952) ‖ tag (16)
ptr_ct        = next_txid XOR pad_i               next_txid all-zero on the last chunk
ct ‖ tag      = AES-256-GCM(K_data, nonce_i, payload_i)
pad_i         = AES-256-GCM(K_ptr, nonce_i, 0x00×32).ciphertext   tag discarded
nonce_i       = 0x00×8 ‖ u32_be(i)                i = chunk position from the head (head = 0)
payload_i     = 952 B; zero-padded on the last chunk
payload_0     = header (42 B) ‖ body[0..910)
```

Object header, the first 42 bytes of chunk 0's payload:

```
version(1) = 0x01 ‖ total_length(u64) ‖ compression_id(1) ‖ ptr_key(32)
```

* `compression_id`: 0 = none, 1 = deflate-raw.
* `total_length`: length of the body after compression.
* `ptr_key`: K_ptr, 32 random bytes per message.

## Writer

```
body    = compression_id == 1 ? deflate-raw(plaintext) : plaintext
stream  = header ‖ body
N       = max(1, ceil(len(stream) / 952))
payload[i] = stream[952·i .. 952·(i+1)), zero-padded on the last

next = 0×32
for i = N-1 … 0:
    data_i = (next XOR pad_i) ‖ AES-256-GCM(K_data, nonce_i, payload[i])
    next   = txid(transaction carrying data_i)
handle = next
```

## Reader

```
txid = handle; i = 0
loop:
    tx     = fetch(txid)
    assert txid(tx) == txid
    data   = concat(all 0x7F arbitrary-data entries in tx_extra, in order)
    ptr_ct = data[0..32]
    payload = open(K_data, nonce_i, data[32..])   # tag failure ⇒ stop
    if i == 0: header = payload[0..42]; K_ptr = header.ptr_key; reject unknown version; payload = payload[42..]
    ptr    = ptr_ct XOR pad(K_ptr, i)
    out   ‖= payload
    if ptr == 0: break
    txid = ptr; i += 1
out = out[0 .. header.total_length]
plaintext = decompress(out, header.compression_id)
```

The reader takes however many arbitrary-data bytes a transaction carries.

### Transaction hash

Only version 2 transactions are accepted.

```
txid = keccak256( keccak256(prefix) ‖ keccak256(rct_base) ‖ keccak256(rct_prunable) )
prefix     = varint(version) ‖ varint(unlock_time) ‖ inputs ‖ outputs ‖ varint(len) ‖ extra
rct_base   = type ‖ varint(fee) ‖ [pseudo_outs if type==2] ‖ ecdh(8 B each for type ≥ 4, 64 B otherwise) × outputs ‖ outPk × outputs
prunable   = everything after rct_base
type == 0  ⇒ rct_base = 0x00, prunable hash = 0×32
```

### tx_extra parsing

Tags: `0x00` padding (zeros to end, ≤255), `0x01` pubkey (32), `0x02` nonce
(varint len ≤ 255, bytes), `0x03` merge-mining (varint len, bytes), `0x04`
additional pubkeys (varint n, 32·n), `0xDE` minergate (varint len, bytes).
Parsing stops at the first undecodable field and keeps earlier ones.
Arbitrary data is every nonce field whose first byte is `0x7F`, marker
stripped, concatenated in order.

## Test vectors

* `messages.json`: per message the keys, handle, plaintext, body, header and
  stream; per chunk the nonce, payload, pad, ciphertext, on-chain data, and a
  synthetic RctType::Null transaction with its txid and extra. `record_hex` is
  `pad ‖ ciphertext`; `blob_hex` is every record, head first. DEFLATE output
  is implementation-specific: inflate `body_hex`, do not expect to reproduce
  it.
* `codec.json`: valid and invalid key/handle strings.
* `real-chunk-tx.json`: a signed Bulletproof+/CLSAG chunk transaction with a
  synthetic ring.
