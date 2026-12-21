# Private Chrome membership candidate

Use a disposable test profile and synthetic Wallets only. This is a separate MV3 entry point. The default extension, provider, normal storage, Wallet Core, signing policy and release build remain unchanged. There is no publication or production authorization.

## Run the standalone transport in the private harness

Use transport.mjs from the review packet, or bundle this directory's transport.mjs with esbuild 0.28.1 using `esbuild transport.mjs --bundle --platform=browser --format=esm --outfile=/absolute/fresh/transport.mjs`. Copy the module beside the harness entry point. Use the public manifest key in the launch checkout's ops/network/chrome-private-test.json and the exact ID midohncidpchmiceaahadbdcfnbnalkc. An optional host permission of `https://membership.castalia.test/*` is necessary because Chrome match patterns cover all ports. Restrict connect-src to `https://membership.castalia.test:44174` as in package.mjs. The transport has no caller-configurable URL, Origin header or redirects.

In a visible, top-level extension page, request the permission from a real user click. Use static module imports in the extension worker.

```js
import {permission} from './transport.mjs'
document.querySelector('#allow').addEventListener('click',async()=>{
  if(!await chrome.permissions.request(permission))return
  // Only now ask the trusted worker for a read.
})
```

```js
import {connect} from './transport.mjs'
const api=connect()
async function readHistory(viewer){
  const tip=await api.history('tip')
  const directoryTip=await api.directory(viewer,'tip')
  return {tip,directoryTip}
}
```

The tip and pages are Uint8Arrays. Pass a verified numeric cursor instead of 'tip' for a page. Both history routes POST exactly {}. Only Directory receives a 43-character viewer Bearer. Membership status, registration and receipt use api.status(identity), api.register(identity,{request_id,approval}) and api.receipt(identity,request_id). The module supplies transport only. Keep approval inside the worker and verify all evidence with the reader. Do not expose these calls as a provider or a page bridge.

## Boundaries

- The file reader uses a separate pinned trust package per network. A historical file never updates the live checkpoint. JSON exports allow 3,000,000 bytes. NDJSON uses a 1,024-byte header and 400,000-byte lines. The receipt recovery path collects verified history prefixes in memory. Larger and memory-constrained profiles still need testing.
- The worker checks the exact extension ID, origin, page and top frame. The viewer can only read Directory. Owner operations go through the existing custody queue and a separate encrypted QA storage slot. Restore refuses to replace an existing Wallet. Saving copies the encrypted test record under its existing password. The backup checkbox is a user assertion. The browser cannot attest that a download reached disk.
- Review requires backup and same-key recovery. The shared reader reconstructs state and the G3 signer rechecks terms before release. A changed state, cancellation, lost connection, permission removal or lock invalidates the review. There is a single dispatch after durable storage of the pending reference. Lost replies require lookup by the original request ID. Missing or displaced requests stay on hold. This favours safety over automatic retry, including a crash between local persistence and delivery.
- The mixed package has a minimum checkpoint at height six. Funding and new-account signing tests use an earlier authenticated fixture at height three in memory. The packaged client rejects rollback to that fixture. For a different private run, supply independently reviewed trust, policy, descriptor and checkpoint pins plus a signer built for that policy and adequate sponsor capacity. Never bootstrap trust from a proof or a request.
- Local tests use stock captures and fake browser and HTTP interfaces. They do not exercise installed Chrome, native Origin emission, worker suspension, actual download or restore on two devices, temporary HTTPS routing, a new settlement or production release.

## Source review

Read upstream documentation and manuals before any Dregg design, implementation or review. Carry this requirement into authorized follow-up briefs. Stock Dregg 83908efd5970337cf33cb9bbc33970d1c408fad0 is unchanged. See docs/ONBOARDING.md lines 51–74, docs/guide/BUILD-WITH-DREGG.md lines 23, 55–60 and 97–109, docs/reference/turns.md lines 18–25, 41–46 and 202–210, docs/MANUAL/USER.md lines 154–159, docs/MANUAL/DEVELOPER.md lines 207–222 and docs/OPERATOR-ONBOARDING.md lines 139–155. The expanded Workshop manual mirror has 186 pages and SHA-256 3dde93d297d25a194e4c386775b4a36c747d93b8690a0b9105aebc7f49755fe8. See PDF pages 94 and 105–106. Direct comparison with Zenodo was unavailable.

The timestamp description in the turns reference disagrees with the height checks in turn/src/turn.rs lines 394–416, 437–483 and 635–650 and turn/src/executor/execute.rs lines 486, 529, 594 and 1860. Use verified prior height plus 1,800 as Castalia policy within the native maximum offset of 1,048,576. The account nonce is separate. See sdk/src/receipt.rs lines 6, 77 and 245–260, turn/src/tests.rs lines 1446–1588 and metatheory/Dregg2/Exec/Admission.lean lines 69–98 and 191–198.

Shared reader 1c26aa01422f34e7915423ddef23d114f475be1d provides src/paired/admission/sequence.rs lines 438–670, sequence/pages.rs lines 15–76 and sequence/pending.rs lines 18–146. Launch ops/account/open_api.cjs, open_writer.cjs, member_preflight.cjs and history_service.cjs define the private transport and service policy. The 14,266 and 7,383 sponsor fees are observed fixture terms. The client checks the current quote and zero member cost.

## Build and run locally

Use Node 24.18.0, wasm-bindgen 0.2.127 and the offline locked toolchains. Start in the reproduced Wallet source root. Set P to the approved membership packet directory, D to the launch checkout, O to an absolute scratch directory and V to a clean archive of the shared reader revision. Put the reviewed G3-paged-proofs web sequence.js and sequence_bg.wasm in $O/pinned. package.mjs verifies both hashes. Keep all output on the external volume.

```bash
set -euo pipefail
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$O/build"
export CASTALIA_G3_ORIGIN=chrome-extension://midohncidpchmiceaahadbdcfnbnalkc
bash crates/castalia-wallet-core/tests/g3/build.sh chrome "$P/G3-mixed-service/inputs/policy.json" "$O/signer"
(cd "$V" && cargo +1.96.0 build --locked --offline --lib --target wasm32-unknown-unknown --release --features admission-history,admission-preflight --target-dir "$O/reader-target")
wasm-bindgen --target web --out-name reader --out-dir "$O/module" "$O/reader-target/wasm32-unknown-unknown/release/castalia_verification_core.wasm"
cd apps/chrome-extension/g5
node transport.test.mjs
node ports.test.mjs
node reader.test.mjs "$P" "$O"
node recovery.test.mjs "$P" "$O"
node client.test.mjs "$P" "$O" signer "$D"
node package.mjs "$P" "$D/ops/network/chrome-private-test.json" "$O/pinned" "$O/signer" mixed "$O/qa"
node package.test.mjs "$P" "$O/qa"
```
