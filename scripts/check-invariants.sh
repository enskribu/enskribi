#!/usr/bin/env bash
set -euo pipefail
SELF=$(realpath "$0")
cd "$(dirname "$SELF")/.."
fail=0

echo "== reader never references a chunk-size constant"
if grep -nE "frame::|DATA_LEN|RECORD_LEN|PAYLOAD_LEN|CIPHERTEXT_LEN|\b(1000|968|952|942|910)\b" crates/protocol/src/walker.rs | grep -v '^.*//' ; then
  echo "FAIL: crates/protocol/src/walker.rs references chunk geometry"; fail=1
fi

echo "== dependency direction"
for c in protocol chain; do
  if grep -nE '^(cli|protocol|chain) *=' crates/$c/Cargo.toml | grep -v "^.*name" ; then
    echo "FAIL: crates/$c depends on another workspace crate"; fail=1
  fi
done
if grep -nE '^(axum|hyper|reqwest|tower)' crates/chain/Cargo.toml crates/protocol/Cargo.toml; then
  echo "FAIL: HTTP framework dependency in the core crates"; fail=1
fi

echo "== no web-application awareness in the toolchain"
if grep -rnE '\b(billing|quote|price|subaddress_payment)\b' crates/*/src/*.rs crates/*/src/**/*.rs 2>/dev/null | grep -viE '//|"|no notion of a price|no billing'; then
  echo "FAIL: check the above for billing/price awareness"; fail=1
fi
if grep -rnE '^(billing|server) *=' crates/*/Cargo.toml; then
  echo "FAIL: toolchain crate depends on a web-application crate"; fail=1
fi

echo "== no attribution trailers in git history (if a repo)"
if [ -d .git ]; then
  if git log --format=%B 2>/dev/null | grep -nE 'Co-Authored-By|Generated with Claude|Claude-Session'; then
    echo "FAIL: attribution trailer in history"; fail=1
  fi
fi

if [ "$fail" = "0" ]; then echo "all invariants hold"; fi
exit $fail
