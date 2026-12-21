#!/usr/bin/env bash
# Run from the isolated Wallet root with an independently supplied, exact policy file.
set -euo pipefail
umask 077
host=${1:?web or chrome}
policy=${2:?public pinned policy file}
out=${3:?fresh output directory}
: "${CARGO_TARGET_DIR:?set an external build cache}"
export RUSTUP_TOOLCHAIN=1.85.1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
case "$host" in
  web) export CASTALIA_G3_ORIGIN=${CASTALIA_G3_ORIGIN:-http://127.0.0.1:4173} ;;
  chrome) export CASTALIA_G3_ORIGIN=${CASTALIA_G3_ORIGIN:-chrome-extension://abcdefghijklmnopabcdefghijklmnop} ;;
  *) exit 2 ;;
esac
digest=$(shasum -a 256 "$policy" | awk '{print $1}')
export CASTALIA_G3_POLICY_SHA256=$digest
export RUSTFLAGS="--remap-path-prefix=$HOME=/src/home --remap-path-prefix=$PWD=/src/wallet"
mkdir "$out"
cargo build --locked --offline --release --lib -p castalia-wallet-core --target wasm32-unknown-unknown --features "g3-$host"
wasm-bindgen --target web --out-name wallet --out-dir "$out" "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/castalia_wallet_core.wasm"
printf '%s\n' "$digest" > "$out/policy.sha256"
printf '%s\n' "$CASTALIA_G3_ORIGIN" > "$out/origin"
printf '%s\n' "$host" > "$out/host"
shasum -a 256 "$out/wallet_bg.wasm"
