#!/usr/bin/env bash
# scripts/peek.sh TXID [KEY_HEX] [NODE_URL]
set -euo pipefail
TXID=${1:?usage: peek.sh TXID [KEY_HEX] [NODE_URL]}
KEY=${2:-}
NODE=${3:-http://node.monerodevs.org:38089}
say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

say "fetch the transaction from the node"
json=$(curl -s -X POST "$NODE/get_transactions" \
  -d "{\"txs_hashes\":[\"$TXID\"],\"decode_as_json\":true}")
echo "$json" | jq -r '.txs[0] | "in_pool: \(.in_pool)  block: \(.block_height // "-")  confirmations: \(.confirmations // 0)"'
tx=$(echo "$json" | jq -r '.txs[0].as_json')

say "what everyone can see: shape and tx_extra"
echo "$tx" | jq -r '"inputs: \(.vin|length)   outputs: \(.vout|length)   ring size: \(.vin[0].key.key_offsets|length)   extra: \(.extra|length) bytes   fee: \(.rct_signatures.txnFee) piconero"'
tohex='map((. / 16 | floor) as $h | "0123456789abcdef"[$h:$h+1] + "0123456789abcdef"[. % 16:. % 16 + 1]) | join("")'
echo "$tx" | jq -r ".extra | $tohex" | fold -w 96
echo "(a normal transaction's extra is about 44 bytes: 01 + 32-byte tx pubkey, 02 09 01 + 8-byte encrypted payment id)"

[ -n "$KEY" ] || { echo; echo "pass the key's hex as the second argument to decrypt"; exit 0; }

say "pull the arbitrary data out of the extra"
# extra: 01 <32 pubkey> 02 09 01 <8 payment id>, then 02 ff 01 7f <254> x3, 02 ef 01 7f <238>
echo "$tx" | jq -r ".extra | .[48:302] + .[306:560] + .[564:818] + .[822:1060] | $tohex" | xxd -r -p > /tmp/peek-data.bin
echo "$(wc -c < /tmp/peek-data.bin) bytes: 32-byte masked pointer + 952 bytes AES-GCM ciphertext + 16-byte tag"

say "decrypt chunk 0 (nonce = 8 zero bytes || u32 index 0) with AES-256-GCM"
node - "$KEY" <<'JS'
const crypto = require("crypto"), fs = require("fs"), zlib = require("zlib");
const key = Buffer.from(process.argv[2], "hex");
const data = fs.readFileSync("/tmp/peek-data.bin");
const nonce = Buffer.alloc(12);                          // chunk index 0
const ptrCt = data.subarray(0, 32), ct = data.subarray(32, data.length - 16), tag = data.subarray(data.length - 16);
const d = crypto.createDecipheriv("aes-256-gcm", key, nonce);
d.setAuthTag(tag);
let payload;
try { payload = Buffer.concat([d.update(ct), d.final()]); }
catch { console.log("authentication failed: wrong key"); process.exit(1); }
console.log("payload:    ", payload.length, "bytes = 42-byte header + 910-byte body on chunk 0");
const version = payload[0], length = Number(payload.readBigUInt64BE(1)), compression = payload[9], ptrKey = payload.subarray(10, 42);
console.log("header:      version", version, " total_length", length, " compression", compression === 1 ? "deflate-raw" : "none");
console.log("ptr key:    ", ptrKey.toString("hex"), " (only ever exists inside this ciphertext)");
// the pad is the GCM keystream under the pointer key at the same nonce: encrypt zeros, drop the tag
const pad = crypto.createCipheriv("aes-256-gcm", ptrKey, nonce).update(Buffer.alloc(32));
const ptr = Buffer.from(ptrCt.map((b, i) => b ^ pad[i]));
console.log("next txid:  ", ptr.toString("hex"), ptr.every((b) => b === 0) ? "  <- all zero: this is the last chunk" : "");
const body = payload.subarray(42, 42 + length);
const plain = compression === 1 ? zlib.inflateRawSync(body) : body;
console.log("plaintext:  ", JSON.stringify(plain.toString("utf8")));
JS
