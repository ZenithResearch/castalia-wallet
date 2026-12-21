# Durable Web Directory signing

Use this opt-in Wallet build only with an isolated node and verifier implementing the same durable protocol. It shares the Web custody, recovery file, member derivation, cell derivation and one-use review API with the trial. Only Cargo features select a profile. Combining `web-directory-durable` and `web-directory-trial` is a compile error.

| Wire property | Trial | Durable |
| --- | --- | --- |
| Join context and ML-DSA-65 domain | `castalia/direct-join-test/trial-2` | `castalia/direct-join/durable-1` |
| Join transcript length | 5,706 bytes | 5,703 bytes |
| Join nonce | 0–15 | 0–4,294,967,295 |
| Last valid height | 1,800 | nonce + 1,800 |
| Approval derivation | `castalia-direct-approval-test-v2` | `castalia-direct-approval-durable-v1` |
| Memo prefix | `castalia/join/t2/` | `castalia/join/m1/` |
| Directory header schema and signing domain | `castalia.directory-object.v2` | `castalia.directory-object.v3` |
| Directory nonce | 1–15 | 1–4,294,967,295 |

The context is unpadded. Nonce and height remain little-endian u64 values. The maximum durable height is 4,294,969,095. The opening Join requires an explicit null previous receipt. Every subsequent request requires a nonzero 32-byte receipt in lowercase hexadecimal. The audience remains `halifax-invited`. Join costs the sponsor 7,383 computrons and each publication operation costs 3,606. Object identity and the ordered header fields stay unchanged.

## Isolated build

From the Wallet repository root, set `PINS` to the exact isolated network pins file and `CASTALIA_DIRECT_JOIN_ORIGIN` to the trusted worker origin with no trailing slash. Use HTTPS or local HTTP on 127.0.0.1. Use the locked Rust 1.85.1 toolchain with the wasm32 target and wasm-bindgen CLI 0.2.127.

```sh
export CASTALIA_DIRECT_JOIN_ORIGIN="${CASTALIA_DIRECT_JOIN_ORIGIN:?set the trusted worker origin}"
export CASTALIA_DIRECT_JOIN_PIN_SHA256="$(shasum -a 256 "${PINS:?set the isolated pins path}" | cut -d ' ' -f 1)"
export CARGO_TARGET_DIR="$PWD/target/isolated"
export RUSTFLAGS="--remap-path-prefix=$HOME=/src/home --remap-path-prefix=$PWD=/src/wallet"
cargo +1.85.1 build --offline --locked --release --lib -p castalia-wallet-core \
  --features web-directory-durable --target wasm32-unknown-unknown
wasm-bindgen --target web --out-name wallet --out-dir "$CARGO_TARGET_DIR/durable" \
  "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/castalia_wallet_core.wasm"
```

Pin the resulting JS and WASM for that isolated environment. Changing the origin or pins requires rebuilding. Keep existing release binary pins and network profiles separate.

## Host responsibilities

Use verified live terms from the matching network. Display the immutable summary including the computed last valid height, prior receipt, sponsor, cost and network before approval. Preserve existing custody, explicit consent, expiry and backup checks. Recheck the complete tip and owner before approval and cancel on any change. The Wallet enforces the nonce range and receipt encoding. Only independent replay can establish whether the supplied nonce and receipt match the ledger. No request can provide a custom domain, transcript, height or fee.

## Offline checks

For the cross-profile test only, use the public Verification Core Model B fixture at `fixtures/model-b/pins` as `WALLET_TEST_PINS` (absolute path). The test checks its SHA-256 before creating disposable custody. Use Node 24. Build both profiles in separate output directories with the same test origin and digest.

```sh
export CASTALIA_DIRECT_JOIN_ORIGIN=http://127.0.0.1:4173
export CASTALIA_DIRECT_JOIN_PIN_SHA256=e023b3b4b83f73dcf7ad7b35c98e3bea1606e9e38fdcc9bba97c0e0c4d9d3174
export CARGO_TARGET_DIR="$PWD/target"
export WALLET_PROFILE_DIR="$CARGO_TARGET_DIR"
export WALLET_TEST_PINS="${WALLET_TEST_PINS:?set the public Model B pins path}"
for profile in trial durable
do
  cargo +1.85.1 test --locked --offline --lib -p castalia-wallet-core --features "web-directory-$profile" || exit 1
  cargo +1.85.1 build --locked --offline --release --lib -p castalia-wallet-core \
    --target wasm32-unknown-unknown --features "web-directory-$profile" || exit 1
  wasm-bindgen --target web --out-name wallet --out-dir "$WALLET_PROFILE_DIR/$profile" \
    "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/castalia_wallet_core.wasm" || exit 1
done
cargo +1.85.1 test --locked --offline -p castalia-wallet-core --test web_directory_profiles -- --ignored
```

The test checks public outputs of both WASM modules using independent transcript reconstruction. It performs no network requests or enrollment. Run the [frozen draft checks](web-direct-join-draft.md) separately with only `web-direct-join-draft`.

## Same-root recovery across saved clients

Run `crates/castalia-wallet-core/tests/web_recovery_compat.mjs` with the same synthetic pins,
origin and durable module as the offline checks above. The other two modules come from the
original ordinary and trial commits. Use a fresh output directory for the archived sources.
Install the locked Node dependencies first for the independent BLAKE3 calculation.

```sh
set -eu
inputs=$(mktemp -d "$CARGO_TARGET_DIR/recovery.XXXXXXXX")
for name in ordinary pinned-trial
do
  case "$name" in
    ordinary) rev=3949d3846e1cf399180c76fccc369b873876a5e6 ;;
    pinned-trial) rev=fccc96a4a898cc56f5ef44f3f2fe4a37e6044472 ;;
  esac
  mkdir "$inputs/$name"
  git archive "$rev" | tar -x -C "$inputs/$name"
  (
    cd "$inputs/$name"
    set --
    if [ "$name" = pinned-trial ]; then set -- --features web-directory-trial; fi
    cargo +1.85.1 build --locked --offline --release --lib -p castalia-wallet-core \
      --target wasm32-unknown-unknown "$@"
    wasm-bindgen --target web --out-name wallet --out-dir "$WALLET_PROFILE_DIR/$name" \
      "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/castalia_wallet_core.wasm"
  )
done
node --permission --allow-fs-read='*' crates/castalia-wallet-core/tests/web_recovery_compat.mjs \
  "$WALLET_PROFILE_DIR" "$WALLET_TEST_PINS"
```

For fallback acceptance append two more arguments, the trusted archived Web Wallet JS module
and its matching WASM file. Check the printed WASM hashes against the selected artifacts.
The three-build case exercises 11 reopens. Including the archived fallback exercises 15.

The test uses disposable in-memory custody. It checks both public keys, the distinct ML-only
and hybrid commitments, account and membership cell derivations, member ID, chain descriptors,
encrypted identity and file data, and both password-protected and Wallet-bound Castaway v1/v2
data. It retries old Join and publication approvals after cancellation, lock, another identity,
same-root replacement and failed unlock. The original inputs must stay unchanged.
Node denies filesystem writes and the test traps fetch and browser storage access.

These checks cover restoring an existing root and access to a synthetic encrypted record.
They establish neither key-loss succession nor a valid membership receipt, browser persistence,
observer replay or approval for a new transaction format.
