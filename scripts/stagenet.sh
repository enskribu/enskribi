#!/usr/bin/env bash
#   scripts/stagenet.sh init    make a wallet and print the address to fund
#   scripts/stagenet.sh info    scan and show the balance and pool
#   scripts/stagenet.sh pool N  split the funds into N spendable chunk inputs (2 per chunk)
#   scripts/stagenet.sh e2e     publish a message and read it back
#   scripts/stagenet.sh put F   publish a file (or: put --text "...")
#   scripts/stagenet.sh read KEY HANDLE   read a message back
set -euo pipefail
SELF=$(realpath "$0")
cd "$(dirname "$SELF")/.."
ROOT=$PWD
DIR=${ENSKRIBI_STAGENET_DIR:-$ROOT/.stagenet}
ENV_FILE=$DIR/env.sh
DAEMON=${ENSKRIBI_STAGENET_DAEMON:-http://node.monerodevs.org:38089}
FALLBACK=http://xmr-lux.boldsuck.org:38081

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
cli() { cargo run -q -p cli -- --daemon "$DAEMON" --network stagenet "$@"; }

pick_daemon() {
  if curl -sf -m 10 "$DAEMON/get_height" > /dev/null 2>&1; then return; fi
  echo "$DAEMON is not answering; trying $FALLBACK"
  DAEMON=$FALLBACK
  curl -sf -m 10 "$DAEMON/get_height" > /dev/null || {
    echo "no public stagenet node reachable. Find one at https://monero.fail and set ENSKRIBI_STAGENET_DAEMON."
    exit 1
  }
}

load() {
  [ -f "$ENV_FILE" ] || { echo "no wallet yet; run: scripts/stagenet.sh init"; exit 1; }
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  export ENSKRIBI_SPEND_KEY ENSKRIBI_WALLET_STATE
}

init() {
  mkdir -p "$DIR"
  pick_daemon
  if [ -f "$ENV_FILE" ]; then
    echo "wallet already exists; keys are in $ENV_FILE"
  else
    say "creating a stagenet wallet"
    keys=$(cargo run -q -p cli -- --network stagenet keygen)
    tip=$(curl -sf -m 15 "$DAEMON/get_height" | grep -o '"height": *[0-9]*' | grep -o '[0-9]*')
    cat > "$ENV_FILE" <<EOF
export ENSKRIBI_SPEND_KEY=$(echo "$keys" | awk '/spend:/{print $2}')
export ENSKRIBI_WALLET_STATE=$DIR/wallet-state.json
export ENSKRIBI_STAGENET_ADDR=$(echo "$keys" | awk '/address:/{print $2}')
export ENSKRIBI_STAGENET_BIRTH=$tip
EOF
    chmod 600 "$ENV_FILE"
  fi
  load
  cat <<EOF

Fund this stagenet address (free, no signup):

  $ENSKRIBI_STAGENET_ADDR

  https://cypherfaucet.com/xmr-stagenet     0.01 sXMR per hour
  https://stagenet-faucet.xmr-tw.org/       (alternative)

Claim two or three times if you want room to experiment. A block is about
two minutes, and coins need 10 confirmations before they can be spent.

Then:  scripts/stagenet.sh info     (until the balance shows up)
       scripts/stagenet.sh pool
       scripts/stagenet.sh e2e
EOF
}

info() {
  pick_daemon; load
  cli --birth-height "$ENSKRIBI_STAGENET_BIRTH" info
}

pool() {
  pick_daemon; load
  say "splitting funds into chunk inputs (size derived from the current fee rate)"
  target=${1:-8}
  cli split --target "$target"
  cat <<EOF

Split transactions need 10 confirmations (about 20 minutes) before the new
outputs can be spent. Check with: scripts/stagenet.sh info
EOF
}

e2e() {
  pick_daemon; load
  say "chunk transaction weight and current stagenet fees"
  cli weight

  avail=$(cli info | awk '/pool available/{print $3}')
  echo "pool available: $avail"
  if [ "${avail:-0}" -lt 2 ]; then
    echo "need at least 2 spendable pool outputs (2 per chunk). Fund the wallet and run: scripts/stagenet.sh pool"
    exit 1
  fi

  say "publishing a one-chunk message"
  out=$(cli put --text "hello from stagenet" 2>&1)
  echo "$out"
  key=$(echo "$out" | awk '/^key:/{print $2}')
  handle=$(echo "$out" | awk '/^handle:/{print $2}')

  say "reading it back (works straight from the mempool)"
  got=$(read_with_retry "$key" "$handle")
  echo "$got"
  [ "$got" = "hello from stagenet" ] || { echo "MISMATCH"; exit 1; }
  say "round trip complete on the real stagenet chain"
  echo "Look it up on a block explorer: https://stagenet.xmrchain.net/tx/$(echo "$out" | grep -oE 'built [0-9a-f]{64}' | head -1 | awk '{print $2}')"
}

# a just-broadcast tx can take a moment to be served back by a public node
read_with_retry() {
  local key=$1 handle=$2 out
  for attempt in 1 2 3 4 5 6; do
    if out=$(cli get --key "$key" --handle "$handle" 2> "$DIR/get.err"); then
      printf '%s' "$out"
      return 0
    fi
    echo "read attempt $attempt failed: $(tail -1 "$DIR/get.err")" >&2
    sleep 5
  done
  return 1
}

put() {
  pick_daemon; load
  cli put "$@"
}

read_msg() {
  pick_daemon; load
  [ $# -eq 2 ] || { echo "usage: scripts/stagenet.sh read KEY HANDLE"; exit 1; }
  read_with_retry "$1" "$2"; echo
}



case "${1:-}" in
  init) init ;;
  info) info ;;
  pool) shift; pool "$@" ;;
  e2e) e2e ;;
  put) shift; put "$@" ;;
  read) shift; read_msg "$@" ;;
  *) awk 'NR>1 && /^#/ { sub(/^# ?/, ""); print; next } NR>1 { exit }' "$SELF"; exit 1 ;;
esac
