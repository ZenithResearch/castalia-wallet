# Castalia membership in Chrome

This opt-in client uses the existing Halifax v2 network and the existing encrypted Chrome Wallet. It is for local qualification pending independent custody review and live origin acceptance. Do not use real member keys or redeem a live invitation during testing. The regular package has no membership entry point or additional signing methods. Runtime provider trust, v3 credentials, and historical compatibility paths remain separate.

## Approval boundary

The extension opens its own top-level page from the side panel. It asks for the optional HTTPS permission for `node.castalia.zenith-research.ca`. A single worker port is restricted to that page and extension ID. Disconnecting, hiding the page or revoking permissions ends every session. A custody change immediately closes an owner session, including pending invitations and reviews. A viewer port can only read and refresh the Directory, so a startup lock leaves its request in flight. Switching to owner access requires a new port. No operation retries automatically. No membership capability is available through the provider or content script.

* A viewer code reads the Directory with no unlocked key. The worker verifies the complete history locally before showing any record.
* To use an invitation, unlock the intended Wallet and confirm its derived member ID. Redeeming an invitation binds it to that ID on the server. Keep the original invitation for reconnecting. Grants exist only in memory.
* Registration requires a backup acknowledgement, a fresh verified tip and an explicit one-use signature review. The acknowledgement is self-reported. Each saved field, project, relationship, replacement or withdrawal has its own review. Saved name and headline values come from the local identity section. Earlier versions remain in the history.
* Receipt hashes and an unresolved request ID and operation type are persisted in local extension storage. A lost response triggers reconciliation on reconnect. An unresolved submission blocks further writes. If a request never reached the server, an operator must reconcile it before retrying. There is no automatic resubmission or automatic expiry of the marker.
* The ledger supports 16 turns total. Each registration or update consumes one. Verified registration alone makes no assertion about current key possession, real-world identity or issuer credentials.

## Build inputs

Start from the Wallet root with Node 24, cached locked dependencies, wasm-pack 0.14.0 and wasm-bindgen 0.2.127. Supply the exact release extension ID as `CASTALIA_CHROME_MEMBERSHIP_ID` (32 characters a through p). Omitting it builds the normal package. Loading a package under another ID disables the entry point. No store ID is assigned by this change.

| Variable | Source | Required SHA-256 |
| --- | --- | --- |
| `CASTALIA_CHROME_PINS` | Castalia Web `apps/web/src/halifax/pins.json` | `907b54f87332977e923799e55440452c58a07e8317704af4637283b7b3e17fc4` |
| `CASTALIA_CHROME_VERIFIER_WASM` | Verification Core `89cd3761a254bbd356f05717d72d90c336476633` with web-intent | `290c22899038093eaedc7aff1445a1f226ad86653f1b0781de09963438c3d627` |

Both path variables must be absolute. The worker embeds the same import-free verifier and pins as Web. To reproduce the verifier, run in a clean archive of that Verification Core revision with Rust 1.96.0 and a fresh output directory in `OUT`.

```sh
export CARGO_TARGET_DIR="$OUT/target"
RUSTFLAGS="--remap-path-prefix=$HOME=/src/home --remap-path-prefix=$PWD=/src/build" \
  cargo build --locked --offline --lib --target wasm32-unknown-unknown --features web-intent --release
wasm-bindgen --target web --out-name verifier --out-dir "$OUT/verify" \
  "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/castalia_verification_core.wasm"
```

With the three Chrome inputs set, build from Wallet using a new package output directory.

```sh
export CASTALIA_EXTENSION_OUTPUT="$OUT/extension"
RUSTUP_TOOLCHAIN=1.85.1 npm run package:production-extension
npm run inspect:production-extension
```

The local node HTTP handler supports an exact optional `chrome_membership_id`. The default Web-only configuration blocks this client. Configure the same approved ID on both sides and check that the installed extension actually supplies its Origin header on both reads and writes. Chrome reads the Directory with `POST /v2/directory`, `Content-Type: application/json` and exactly `{}` because the service worker omits Origin on GET. Web and iOS continue using GET. Keep the Web allowlist strict. Verify viewer versus admission separation, recovery, session loss and browser consent on a disposable network before any live use. No proxy, spoofed origin or alternate enrollment endpoint is used.

## Offline qualification

Set `FIXTURE` to Verification Core's `fixtures/model-b` directory. Use only the synthetic identity below. The script simulates the worker origin and network replies and executes real Wallet and verifier WASM. It never requires a live grant.

```sh
export CASTALIA_DIRECT_JOIN_ORIGIN=chrome-extension://abcdefghijklmnopabcdefghijklmnop
export CASTALIA_DIRECT_JOIN_PIN_SHA256=e023b3b4b83f73dcf7ad7b35c98e3bea1606e9e38fdcc9bba97c0e0c4d9d3174
export CARGO_TARGET_DIR="$OUT/fixture-target"
cargo +1.85.1 build --locked --offline --lib -p castalia-wallet-core \
  --features chrome-membership-v2 --target wasm32-unknown-unknown --release
wasm-bindgen --target web --out-name wallet --out-dir "$OUT/fixture-wallet" \
  "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/castalia_wallet_core.wasm"
node --import tsx crates/castalia-wallet-core/tests/chrome_membership.mjs \
  "$OUT/fixture-wallet" "$FIXTURE" "$CASTALIA_CHROME_VERIFIER_WASM"
node_modules/.bin/tsx --test apps/chrome-extension/test/halifax.test.ts
```

Run `npm test` and `npm run typecheck` with the opt-in environment variables unset. The historical frozen draft-1 fixture uses only the `web-direct-join-draft` feature. The v2 client uses the distinct trial-2 transcript.
