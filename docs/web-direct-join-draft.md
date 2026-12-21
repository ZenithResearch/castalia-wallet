# Private Web Direct Join draft 1

This optional operation authorizes one zero-balance CreateHybridCell under the frozen test profile. It issues no credential and changes no custody, Castaway, recovery or membership format. There is no change to default builds, the native API or the existing extension protocol.

## Integration

Enable `castalia-wallet-core/web-direct-join-draft` for a separately reviewed wasm32 build. Set both public build inputs independently of the transport and the request.

- `CASTALIA_DIRECT_JOIN_ORIGIN` is the exact trusted Web worker origin, without a path or trailing slash. Use HTTPS. Loopback HTTP on 127.0.0.1 is supported for isolated tests.
- `CASTALIA_DIRECT_JOIN_PIN_SHA256` is the lowercase SHA-256 of the exact approved network pin file. Keep the pin bytes separate from API data. Missing or mismatched configuration causes preparation to fail.

Use one unlocked `WebWalletCustody` inside the trusted worker. Keep the instance, WASM memory and token private. Expose only the typed operations needed by this flow. Existing recovery and other signing methods are outside this protocol. Do not copy the experimental Web adapter's recovery-based signing path.

1. Persist encrypted custody and confirm backup before review. Authenticate the configured API independently. Check the complete pinned history, current tip and absence of this member. The host owns freshness, inclusion, active session and origin approval. A pin digest alone cannot verify a supplied previous receipt.
2. Call `prepareDirectJoin(pins: Uint8Array, terms: string)`. Terms is a JSON object containing exactly `ownerEd` from the stored public identity, `ownerMlCommitment` from the stored ML-only commitment, `nonce` and `previous`. Use lowercase hex. The frozen profile supports nonce 0 with explicit null or nonce 1 with the verified previous 32-byte receipt hash. Later positions require separate qualification. Never take arbitrary transcript bytes, fee, context or owner keys from page messages.
3. Parse the returned JSON `{token, expires, summary}`. Render the exact immutable summary including network, payer, member, cell, cost, no recovery, nonce, preceding receipt and review digest. The member pays zero. Kalpis pays 7,383 test Computrons. The ledger cutoff is height 1,800. Review expires in at most 120 seconds, with `expires` in Unix seconds. The worker keeps the possession signature inside custody during preparation.
4. On rejection, changed state, hidden review or teardown call `cancelDirectJoin()`. Before approval recheck the same stored custody revision and live terms. A trusted Wallet UI must witness a fresh explicit owner gesture. A WASM call cannot independently establish human intent.
5. Call `approveDirectJoin(token, summary.review_sha256)` once. Every approval attempt consumes the pending review. Replacement preparation, lock, create, restore and unlock attempts also invalidate it. On success the JSON string is the Direct Join **request** with `owner, member, cell, approval, possession, memo, review_sha256`. Both signatures cover the exact 5,706 bytes. ML-DSA-65 uses context `castalia/direct-join-test/draft-1`. The possession proof has its own Dregg context. No recovery representation, secret or signing handle is returned.
6. Independently compare the request to the review before forwarding. Record pending intent by network, member and digest. Recover uncertain submissions by lookup. Never sign a retry automatically. A signed request alone cannot establish registration or present control. Verify the settled receipt and history independently.

Treat `direct_join_refused`, exceptions and traps as failure. Drop pending UI state, destroy a failed worker, and require a fresh review. The caller remains trusted for rendering, gesture handling, clocks and access to the WASM instance.

## Offline compatibility checks

Run from the Wallet repository with the locked Rust 1.85.1 toolchain, wasm32 target, wasm-bindgen CLI 0.2.127, Node 24, and cached dependencies. Set `DREGG_ROOT` to Dregg a8755c0 with its frozen synthetic fixtures and `WEB_ROOT` to Castalia Web 5968da6 with its independent test codec. These paths are only used for testing. The example uses an archived synthetic pin and simulated worker origin. No HTTP service is needed.

```sh
set -eu
out=$(mktemp -d)
export CARGO_TARGET_DIR="$out/target"
core=crates/castalia-wallet-core
cargo test --locked --offline -p castalia-wallet-core --features web-direct-join-draft --lib frozen_direct_join -- --ignored
for mode in default scoped; do
  if [ "$mode" = scoped ]; then
    export CASTALIA_DIRECT_JOIN_ORIGIN=http://127.0.0.1:48521
    export CASTALIA_DIRECT_JOIN_PIN_SHA256=719d712eb55330676cf9a599713272b1205d90f9d8067f1f3cd16aaef4dea33f
    cargo build --locked --offline -p castalia-wallet-core --lib --release --target wasm32-unknown-unknown --features web-direct-join-draft
  else
    cargo build --locked --offline -p castalia-wallet-core --lib --release --target wasm32-unknown-unknown
  fi
  wasm-bindgen --target web --out-dir "$out/$mode" --out-name wallet "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/castalia_wallet_core.wasm"
done
cargo build --locked --offline --manifest-path "$WEB_ROOT/tests/direct-join/Cargo.toml" --lib --release --target wasm32-unknown-unknown
wasm-bindgen --target web --out-dir "$out/check" --out-name check "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/direct_join_check.wasm"
node "$core/tests/web_direct_join.mjs" "$out/default" "$out/scoped" "$out/check"
```

The ignored Rust test reconstructs four transcript and memo vectors and checks both signatures against 80 mutations. Node exercises the generated modules with disposable custody and simulated worker clocks. Browser UI, worker isolation, real owner approval, networking and settlement remain separate acceptance checks.
