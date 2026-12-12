// Regenerate: ENSKRIBI_WRITE_VECTORS=1 cargo test -p chain --test real_tx_fixture

use chain::chunk::measure_chunk_weight;
use monero_wallet::interface::FeeRate;

#[test]
fn real_chunk_tx_fixture() {
  let fee_rate = FeeRate::new(20_000, 10_000).unwrap();
  let signed = chain::chunk::sign_synthetic_chunk(&[0x5Au8; 1000], fee_rate).unwrap();
  let m = measure_chunk_weight(1000, fee_rate).unwrap();
  assert_eq!(m.extra_len, 1060);
  let mut r = signed.bytes.as_slice();
  let tx = monero_oxide::transaction::Transaction::read(&mut r).unwrap();
  assert!(r.is_empty());
  assert_eq!(tx.hash(), signed.txid);
  assert_eq!(tx.prefix().extra.len(), 1060);

  if std::env::var("ENSKRIBI_WRITE_VECTORS").is_ok() {
    let json = serde_json::json!({
      "version": 1,
      "description": "Real signed chunk transaction (BP+, CLSAG, synthetic ring). data = 1000 x 0x5A.",
      "data_hex": hex::encode([0x5Au8; 1000]),
      "txid_hex": hex::encode(signed.txid),
      "tx_hex": hex::encode(&signed.bytes),
      "extra_hex": hex::encode(&tx.prefix().extra),
      "weight": signed.weight,
      "fee": signed.fee,
    });
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-vectors/real-chunk-tx.json");
    std::fs::write(path, serde_json::to_string_pretty(&json).unwrap()).unwrap();
  }
}
