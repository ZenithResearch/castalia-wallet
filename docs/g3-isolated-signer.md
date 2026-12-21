# G3 Wallet signer for isolated admission tests

This experimental signer has two mutually exclusive WASM builds. It uses the existing Wallet identity and no additional member password. Nothing installs a Chrome extension, activates a site, handles network traffic or creates admission, sponsor or validator keys. The existing release and all historical signing profiles remain separate.

## Reproduce locally

Use Node 24.18.0 with OpenSSL 3.5, Rust 1.85.1, the wasm32-unknown-unknown target, wasm-bindgen 0.2.127 and the locked Node dependencies. Run in an isolated Wallet source archive, with a fresh output path and a local offline Cargo cache. Each build script requires its own new module directory.

```bash
set -euo pipefail
umask 077
T=crates/castalia-wallet-core/tests/g3
OUT=$(mktemp -d "${TMPDIR:-/tmp}/g3-replay.XXXXXXXX")
mkdir "$OUT/tmp" "$OUT/logs"
export TMPDIR="$OUT/tmp" G3_LOGS="$OUT/logs" CARGO_TARGET_DIR="$OUT/build"
export CARGO_NET_OFFLINE=true RUSTUP_TOOLCHAIN=1.85.1 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
unset CASTALIA_G3_ORIGIN
node -e "process.stdout.write(JSON.stringify(require('./$T/new.json').policy))" > "$OUT/policy.json"
for host in web chrome; do
  bash "$T/build.sh" "$host" "$OUT/policy.json" "$OUT/$host"
  node "$T/check.mjs" "$OUT/$host" "$host" "$(cat "$OUT/$host/origin")" "$OUT/policy.json"
  cargo test --offline --locked --lib -p castalia-wallet-core --features "g3-$host"
done
bash "$T/reject-mixed.sh"
```

The checks import the signed public settlements, independently reconstruct the 706-byte consent preimage, verify Ed25519 and ML-DSA-65 and compare the admission decision and memo. They exercise fresh and funded Wallet approvals with independent cryptographic verification. The dynamic tests reuse a single synthetic network policy and simulated state. They do not assert ledger validity.

The two reference files under `tests/g3` contain only public fixture inputs and signatures. Their `expected.request_id` values must match `terms.decision` from the corresponding settlement log and the verifier's `request-id.txt`. The fixed D0 account-only proof is checked in Rust against the existing public custody test vector. No production credentials are accepted by the test driver.

## Interface for the stock test coordinator

For each new disposable network, first obtain independent authenticated policy inputs. Build the selected host with that policy file. The compiled SHA-256 pin covers the exact file bytes, including whitespace. Do not source this file from a submission or from an applicant's proof. A changed policy requires another isolated build. The stock exercise must keep the original admission authority available through the test. Its private key stays outside Wallet.

The policy is a strict JSON object with exactly these fields.

- `genesis` is the genesis SHA-256, `federation` the federation ID and `rules` the authenticated policy digest.
- `validator`, `authority` and `sponsor` are distinct public objects each with `ed` and `pq`. These are 32 and 1,952 bytes encoded as lowercase hex. No two roles, including the member, may share either half.
- `recipient` is the fee well's default-token cell ID.

Build and start a fresh test process for each case using a trusted local node executable. The scripts do not require a browser. They simulate the compiled origin. No network listener or automatic approval is provided.

```bash
# POLICY names the actual isolated policy JSON file, OUT and T are set above.
bash "$T/build.sh" web "$POLICY" "$OUT/stock-web"
node --permission --allow-fs-read='*' "$T/driver.mjs" "$OUT/stock-web" "$POLICY" new
# A separate process can exercise the funded path against this policy.
node --permission --allow-fs-read='*' "$T/driver.mjs" "$OUT/stock-web" "$POLICY" existing
```

Use the chrome build for the Chrome variant. The test origins default to `http://127.0.0.1:4173` and `chrome-extension://abcdefghijklmnopabcdefghijklmnop`. Web is loopback-only. Chrome requires an exact compiled 32-character extension origin. The existing private ID remains untouched. There is no production or Store configuration here.

### JSON Lines exchange

Each input is a compact single line, as produced by JSON.stringify or Python json.dumps with separators (",", ":") and ASCII field values. Do not supply duplicate keys, floats or alternate encodings. A malformed line invalidates the current review. Number fields are safe nonnegative integers through 2⁵³−1. All IDs and digests are nonzero 32-byte lowercase hex unless explicitly nullable.

1. Read the initial output `{identity, setup_account_proof}`. The public identity contains `keys:{ed,pq}`, `pair`, `member`, `account`, `cell`, `token`. Fresh mode creates an ephemeral test Wallet in memory and returns a null setup proof. Existing mode unlocks the fixed **publicly known D0 test identity** and supplies its static, account-only fixture proof for the earlier setup turn. Only on a disposable history, create its zero-balance ordinary account, fund it and independently verify the unchanged account leaf before requesting membership. This static fixture has no authority outside testing. Neither mode accepts private inputs.
2. Obtain a verified current state and exact quote. To size the action before consent, use placeholder bytes of the correct lengths, including the 68-byte memo and each 3,309-byte possession signature. Independently check the full price again after approval and before dispatch. Do not submit placeholders.
3. Send `{"op":"prepare","state":STATE,"intent":INTENT}`. Read `{review_id,summary,expires_ms}`. The summary includes `consent`, the 32-byte member digest. Review the member, network, ordered effects, verified sponsor and fee, expiry, recovery choice, prior state and replay ID. No possession signature or approval is released at this point. `expires_ms` is the local two-minute limit. The signed `expires` is a ledger height.
4. Send `{"op":"cancel"}` to invalidate. On explicit approval only, independently recheck the verified state and send `{"op":"approve","review_id":"…","consent":"…","state":STATE}` with the original review ID and member digest. Supply the rechecked state in exactly the same encoding and field order. On a change, obtain a new review. Failure returns `{"error":"g3_refused"}`. The adapter exits after one success.
5. Read `{request_id,approval}`. Independently reconstruct the application review and verify the signature pair. The request ID is the BLAKE3 admission digest of the member digest, member Ed25519 signature and member ML-DSA signature in order. It must equal the launch review's admission decision. It is distinct from the replay ID, the member digest and the eventual turn hash. Save the exact approval and request ID before any outbound operation. A lost reply permits lookup only. Never re-sign to reconstruct an ID.
6. The admission authority alone signs the verified decision. Add its `admission_signature` to the returned `approval`, compute the exact memo and use the returned possession bytes without regeneration. For new registration, create account then membership, using the default token and the membership token respectively. For reuse, `account_proof` is null and only membership is created. The sponsor performs durable reservation, checks the exact action and signs the native transaction. The independent application reader must validate the final proof and match the original decision.

STATE is the trusted host's verified snapshot, with exactly the following fields. See the two public examples for shape. These fields cannot be authenticated by Wallet in isolation.

- `height`, `root`, `receipt` describe the current global tip. `nonce`, `previous` describe the payer separately. A zero counter requires null. A positive counter requires its receipt digest. Equal counters require equal receipts.
- `member_pair` must match the unlocked Wallet. `account` must be null for new or exactly `{address,pair,leaf}` for reuse. The host must independently prove the address, pair and full leaf including balance and nonce. Never treat unknown state or an unclaimed stub as absence.
- `fee` must be the verified positive quote. `registration` must be "absent" and `pending` must be null. If already registered, restore proof access. If pending, reconcile by request ID.
- INTENT accepts only `mode` ("new" or "existing"), `expires` (subject to the rule below), `replay_id` and `recovery`. Require an explicit choice of "same-keys" or a nonzero member-selected policy digest. A policy commitment does not implement succession.

### G3 deadline policy

Let H be the latest verified ledger height before submission. Castalia accepts only safe integer heights and a final height `H < expires <= H + 1800`. A deadline of H + 1 allows the next height only. The global height and payer nonce can diverge, including a replacement payer with nonce zero. Never derive H from payer state, a local clock, or elapsed time.

For a fresh account on the Web profile only, omitting `expires` selects H + 1800. The explicit form remains supported for both modes on both hosts, including shorter windows. Null, fractional and unsafe values are refused. If the default would exceed 2⁵³ − 1 the signer refuses it. An explicit shorter deadline within range still works. The host should show and independently check `summary.expires`. Retain the original intent bytes through approval, including any omission. A changed state or intent consumes the pending review. Recheck both the quoted and signed deadline at dispatch.

This cap is Castalia policy for opt-in G3. At Dregg `83908efd5970337cf33cb9bbc33970d1c408fad0`, the builder defaults to 1,800 heights. The admitting executor enforces a separate inclusive window of 2²⁰ past its own nonzero execution height for a supplied deadline. See `turn/src/turn.rs:386–481`, `node/src/executor_setup.rs:118–146,438–443` and `metatheory/Dregg2/Exec/Admission.lean:69–98`. The timestamp wording in `docs/reference/turns.md:202` is stale. This rule does not alter historical signing formats, the two-minute local review timer or the lifetime of a submitted request.

### Worker boundary

The isolated adapter `crates/castalia-wallet-core/g3/review.mjs` wraps the selected host, WebWalletCustody on Web or WasmWallet on Chrome. Keep the instance and its token private to the trusted worker. Use one writer under the existing Wallet lock. Supply the pinned policy string, an asynchronous verified-state reader returning the exact JSON string and a synchronous current-owner check. Only a trusted owner action may call approve. Never attach a generic signing handler to a page or provider. Caller-controlled HTTP responses do not establish ledger facts. The test driver accepts simulated state only to exercise the offline interface.

Invalidate immediately on cancellation, permission loss, disconnect, account displacement or a changed snapshot. Wire the existing trusted sender, origin, permission, unlock, backup and review checks before installed use. The local released-ID set protects a single instance. Cross-process and cross-device replay protection belongs to the durable reservation and lookup system. The worker has no persistent journal. The host must store the approval before dispatch.

The feature does not add key custody, sign admission decisions or sponsor turns, implement the reader, enroll anyone, or change deployed profiles. Installed UI, physical-device verification, independently authenticated discovery, fee quotation and new stock settlement remain separate checks.
