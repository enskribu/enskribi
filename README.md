# enskribi

Encrypted data storage in Monero `tx_extra`.

## Layout

```
crates/protocol   data format; generates /test-vectors
crates/chain      wallet, scanning, chunk tx build/sign, daemon RPC (monero-oxide)
crates/cli        enskribi
test-vectors      fixtures every implementation must match byte for byte
scripts           check-invariants.sh, peek.sh, regtest.sh, stagenet.sh
```

## Build and test

Inside `nix-shell`:

```sh
cargo test --workspace
scripts/check-invariants.sh
cargo run -p protocol --bin gen-vectors -- test-vectors    # after a protocol change
```

Against a chain:

```sh
scripts/regtest.sh up && scripts/regtest.sh e2e     # private chain, needs monerod
scripts/stagenet.sh init                            # stagenet via a public node
scripts/peek.sh TXID [KEY_HEX]                      # show a chunk tx, decrypt the head chunk
```

## CLI

```sh
cargo install --path crates/cli
enskribi keygen
enskribi split --target 128
enskribi put --text "hello"
enskribi get --key KEY --handle HANDLE
```

A message of N chunks needs 2N unlocked pool outputs.
