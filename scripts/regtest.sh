#!/usr/bin/env bash
#   scripts/regtest.sh up     start monerod, create a wallet, mine it some coins
#   scripts/regtest.sh e2e    publish and read back through every code path
#   scripts/regtest.sh down   stop monerod (gracefully, so the chain survives)
#   scripts/regtest.sh clean  stop and delete the chain, wallet and keys
set -euo pipefail
SELF=$(realpath "$0")
cd "$(dirname "$SELF")/.."
ROOT=$PWD
DIR=${ENSKRIBI_REGTEST_DIR:-$ROOT/.regtest}
RPC=http://127.0.0.1:${ENSKRIBI_REGTEST_PORT:-28081}
ENV_FILE=$DIR/env.sh
# monero-oxide decoy selection refuses a younger chain
BLOCKS=${ENSKRIBI_REGTEST_BLOCKS:-2200}

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
rpc() { curl -sf "$RPC/$1" -d "${2:-}" ; }
json_rpc() { curl -sf "$RPC/json_rpc" -d "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"$1\",\"params\":$2}"; }
height() { rpc get_height | grep -o '"height": [0-9]*' | grep -o '[0-9]*'; }
mine() { json_rpc generateblocks "{\"wallet_address\":\"$1\",\"amount_of_blocks\":$2}" > /dev/null; }
running() { curl -sf -m 2 "$RPC/get_height" > /dev/null 2>&1; }

require() { command -v "$1" > /dev/null || { echo "missing $1 (run inside nix-shell)"; exit 1; }; }

cli() { cargo run -q -p cli -- "$@"; }

up() {
  require monerod
  require cargo
  mkdir -p "$DIR"
  if running; then
    echo "monerod already up at $RPC (height $(height))"
  else
    say "starting monerod (regtest, offline)"
    monerod --regtest --keep-fakechain --offline --fixed-difficulty 1 \
      --data-dir "$DIR/chain" \
      --rpc-bind-ip 127.0.0.1 --rpc-bind-port "${RPC##*:}" \
      --p2p-bind-port $(( ${RPC##*:} - 1 )) --zmq-rpc-bind-port $(( ${RPC##*:} + 1 )) \
      --no-igd --non-interactive --log-level 0 > "$DIR/monerod.log" 2>&1 &
    for _ in $(seq 60); do running && break; sleep 1; done
    running || { echo "monerod did not come up; see $DIR/monerod.log"; exit 1; }
  fi

  if [ ! -f "$ENV_FILE" ]; then
    say "creating a wallet"
    # regtest uses mainnet address prefixes
    keys=$(cli --network mainnet keygen)
    echo "$keys"
    cat > "$ENV_FILE" <<EOF
export ENSKRIBI_DAEMON=$RPC
export ENSKRIBI_NETWORK=mainnet
export ENSKRIBI_WALLET_STATE=$DIR/wallet-state.json
export ENSKRIBI_SPEND_KEY=$(echo "$keys" | awk '/spend:/{print $2}')
export ENSKRIBI_REGTEST_ADDR=$(echo "$keys" | awk '/address:/{print $2}')
EOF
  fi
  # shellcheck disable=SC1090
  . "$ENV_FILE"

  # block 1 identifies the chain; wallet state from another chain is useless
  gen=$(json_rpc get_block_header_by_height '{"height":1}' | grep -o '"hash": "[0-9a-f]*"' | cut -d'"' -f4)
  if [ -n "$gen" ] && [ -f "$DIR/chain-generation" ] && [ "$gen" != "$(cat "$DIR/chain-generation")" ]; then
    say "the chain was reset; discarding wallet state derived from the old one"
    rm -f "$DIR/wallet-state.json"
  fi
  [ -n "$gen" ] && echo "$gen" > "$DIR/chain-generation"

  have=$(height)
  if [ "$have" -lt "$BLOCKS" ]; then
    say "mining $((BLOCKS - have)) blocks to $ENSKRIBI_REGTEST_ADDR (a minute or so)"
    mine "$ENSKRIBI_REGTEST_ADDR" $(( BLOCKS - have ))
  fi
  say "scanning the wallet"
  cli --birth-height 1 info
  cat <<EOF

Ready. In this shell:   . $ENV_FILE
Then, for example:      cargo run -p cli -- put --text hello
EOF
}

e2e() {
  running || { echo "chain is not up; run: scripts/regtest.sh up"; exit 1; }
  # shellcheck disable=SC1090
  . "$ENV_FILE"

  say "measured chunk transaction weight"
  cli weight

  say "one-chunk publish and read"
  out=$(cli put --text "regtest round trip" 2>&1)
  echo "$out"
  key=$(echo "$out" | awk '/^key:/{print $2}')
  handle=$(echo "$out" | awk '/^handle:/{print $2}')
  txid=$(echo "$out" | grep -oE 'built [0-9a-f]{64}' | head -1 | awk '{print $2}')
  mine "$ENSKRIBI_REGTEST_ADDR" 1
  say "what the daemon sees"
  rpc get_transactions "{\"txs_hashes\":[\"$txid\"],\"decode_as_json\":true}" | node -e '
    let s = ""; process.stdin.on("data", (d) => (s += d)).on("end", () => {
      const j = JSON.parse(JSON.parse(s).txs[0].as_json);
      console.log(`inputs ${j.vin.length}, outputs ${j.vout.length}, ring ${j.vin[0].key.key_offsets.length}, extra ${j.extra.length} bytes`);
      console.log(`plaintext amounts: vin ${j.vin.map((v) => v.key.amount).join()}, vout ${j.vout.map((v) => v.amount).join()}`);
    });'
  got=$(cli get --key "$key" --handle "$handle" 2>/dev/null)
  [ "$got" = "regtest round trip" ] || { echo "MISMATCH: $got"; exit 1; }
  echo "read back: $got"

  say "three-chunk publish and read, byte for byte"
  head -c 2500 /dev/urandom > "$DIR/blob.bin"
  out=$(cli put --file "$DIR/blob.bin" --no-compress 2>&1)
  echo "$out" | grep -E 'chunk |key:|handle:'
  key=$(echo "$out" | awk '/^key:/{print $2}')
  handle=$(echo "$out" | awk '/^handle:/{print $2}')
  mine "$ENSKRIBI_REGTEST_ADDR" 1
  cli get --key "$key" --handle "$handle" --out "$DIR/blob.out"
  cmp "$DIR/blob.bin" "$DIR/blob.out" && echo "identical"

  say "pool split"
  before=$(cli info | awk '/pool available/{print $3}')
  cli split --target $(( before + 10 )) || true
  mine "$ENSKRIBI_REGTEST_ADDR" 11
  cli info | grep -E 'pool'

  say "all end-to-end checks passed"
}




down() {
  if running; then
    say "stopping monerod"
    rpc stop_daemon > /dev/null || true
    for _ in $(seq 30); do running || break; sleep 1; done
  fi
  echo "stopped"
}

clean() { down; rm -rf "$DIR"; echo "removed $DIR"; }

case "${1:-}" in
  up) up ;;
  e2e) e2e ;;
  down) down ;;
  clean) clean ;;
  *) awk 'NR>1 && /^#/ { sub(/^# ?/, ""); print; next } NR>1 { exit }' "$SELF"; exit 1 ;;
esac
