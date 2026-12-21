#!/usr/bin/env bash
set -euo pipefail
: "${CARGO_TARGET_DIR:?}" "${G3_LOGS:?}"
export RUSTFLAGS="--remap-path-prefix=$HOME=/src/home --remap-path-prefix=$PWD=/src/wallet"
reject() {
  local log="$G3_LOGS/reject-$1.log"
  if cargo build --locked --offline --lib --release --target wasm32-unknown-unknown \
    -p castalia-wallet-core --features "$1" > "$log" 2>&1; then
    echo "Unexpected success $1" >&2; exit 1
  fi
  grep -qx "error: G3 requires one isolated host without historical signing profiles" "$log"
  test "$(grep -c '^error' "$log")" = 2
  echo "Rejected $1"
}
reject g3-web,g3-chrome
for host in g3-web g3-chrome; do
  for old in web-direct-join-draft web-directory-trial web-directory-durable chrome-membership-v2 native-hybrid-signing; do
    reject "$host,$old"
  done
done
