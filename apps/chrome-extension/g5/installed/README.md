# Chrome installed review

**Disabled by default.** This directory is a local input check and an opt-in adapter for the integration owner. It is outside the normal extension build and G5 private package. There is no assigned Store identity in this repository. A passing identity check cannot activate the extension or authorize enrollment.

## Owner handoff

1. In the intended publisher account, first check whether Castalia already has a Chrome Web Store item. Keep the same item if it exists. A replacement item changes the extension identity.
2. If an item still needs to be created, the owner's manual ID-only draft is `~/Castalia-Membership-Plan-2026-12-15/Chrome-ID-review-2026-12-16/Castalia-ID-draft.zip`. Before any upload, verify its SHA-256 is `3e15cf79dcce97c6d3f1395d80575fccfa6e83e43d04a584e591ff0879a17ff2`. The archive has 46 files, 2,792,467 bytes and manifest version 3, package version 0.0.13. It omits the manifest key and membership. An upload shares the package with Google. This draft includes an all-URLs content script and a broad optional HTTPS permission. Review those before release.
3. Follow [Google's developer dashboard instructions](https://developer.chrome.com/docs/extensions/reference/manifest/key). For a new item use **Add new item**, then **Browse files** and choose the verified ZIP. Leave it unsubmitted and unpublished. On the item's **Package** tab choose **View public key**. Keep the full PUBLIC KEY block including its delimiters. Return only that public PEM and the 32-letter item ID from the same dashboard item. Never send account access, private keys, a Wallet backup, recovery material or passwords.
4. The integration owner checks both public values locally. Use Node 24.18.0 from the Wallet root. The first command verifies the identity only. The second independently cross-checks against Launch. The reported ID and SHA-256 of the public key in DER format must agree. An ID and matching key alone cannot prove publisher ownership.

```bash
node apps/chrome-extension/g5/installed/review.mjs "$ITEM_ID" "$PUBLIC_PEM_PATH"
node "$LAUNCH/ops/network/check_store_id.cjs" "$ITEM_ID" "$PUBLIC_PEM_PATH"
```

**Stop there.** Keep the same item for any later replacement. Submission, installation and activation need their own review. Use a version higher than the draft and any later item version. Store submission omits the manifest key. A separately reviewed unpacked mirror must use the dashboard public key. Inspect its actual runtime ID before acceptance.

## Integration boundary

Main owns the site policy, shared reader, private bindings, packaging and API. The production history routes allow anonymous reads. Before any connected owner operation, Main must separately admit the authenticated `chrome-extension://<item-id>` at the site gateway. Never enable the private Chrome exception for the site. The Web origin is `https://castalia.zenith-research.ca`. The only membership receiver is `https://node.castalia.zenith-research.ca`. No origin comes from the page, storage, proof or HTTP response.

After authenticating the owner handoff, Main can call `prepareInstalled({id,pem,site,siteSHA256,signer,signerSHA256,bindingsSHA256})` from review.mjs. No output is written. Supply the PEM as text, absolute input directories and independent lowercase SHA-256 pins. The site directory follows Launch SITE-REVIEW.md section 3, including the approved Web bindings. Use the same independently reviewed site.json digest as Web. The signer directory must contain the separately approved opt-in G3 Chrome wallet.js, wallet_bg.wasm, origin, host and policy.sha256 for this extension and the exact common policy. The last two function arguments pin Chrome WASM and JS respectively. Deriving the expected hashes from the files being checked defeats the review.

Use only the checked inputs returned in memory. Bundle transportSource, wireSource, readerSource and registrationReviewSource as transport.mjs, wire.mjs, reader.mjs and consent.mjs respectively. Include runtime.mjs from this directory. Main supplies profiles.mjs exporting the initialized shared reader as wasm, pins and the descriptor Uint8Array. Keep the Chrome signer in the owner path. Initialization checks the shared Rust site opening before use. The reviewed manifest requires the single optional host pattern `https://node.castalia.zenith-research.ca/*`, no standing host permissions and the exact API connect-src. Chrome host patterns alone do not constrain the port. Never substitute a wildcard or a QA key.

### Anonymous access

Use `openPublic(storage,signal)` from transport.mjs in the trusted worker. Anyone can read and verify without a Wallet, login, invitation or viewer code. For network access Chrome still requires the optional host grant. Both `directory(cursor)` and `history(cursor)` use GET on `/v3/{directory,membership}/history/{tip|offset}` with credentials omitted, no body, no custom headers and no redirects. Do not synthesize Origin. Only the isolated private package retains the trial POST and viewer code.

Run `await view.read()` on the existing single-writer queue with the same JSON-preserving checkpoint storage adapter. The shared reader verifies the history against the pinned floor and saved checkpoint before the worker saves any progress. Call `result.search(query,offset)` locally on that result. Omit both arguments to list the first 128 entries. The offset counts matches. Only verified public registration fields are searchable. No query leaves the worker. Names and profiles remain private unless separately published. There is no profile service. Use `await view.verify(file,paged)` for offline compact or paged proofs. This needs neither storage nor host permission and cannot advance the checkpoint.

### Owner operations

Keep `connect(signal)` inside the trusted worker. Only expose the read and verify actions to the public interface. Keep the existing JSON POST envelopes for status, registration and receipt. Use the same Wallet, account, Member ID, custody queue, verified sender, cancellation and pending lookup. Reject mismatched or absent owner identity. Never copy the private QA storage slot, create a replacement Wallet, expose signing through a page bridge or retry registration to resolve a missing identity. Preserve Web origin checks for owner operations.

Remaining acceptance includes actual ID and key provenance, a reviewed higher-version package, policy and reader, real extension Origin and gateway, trusted sender and custody continuity, permission grant and revocation, worker suspension and lost-response recovery by original ID, installed downloads, two-device verification and release approval. These checks are not established by the offline adapter. No approval follows from an unpacked ID alone.

## Local evidence and trace

Run `node --test apps/chrome-extension/g5/installed/review.test.mjs apps/chrome-extension/g5/installed/public.test.mjs` and `node apps/chrome-extension/g5/transport.test.mjs`. Runtime tests use a pre-existing string from the public access-request vector solely to exercise browser guards. They cannot substitute for a dashboard key. There is no positive Store identity test until the owner supplies it. The existing G5 client settlement and receipt evidence remains private.

Read applicable upstream Dregg documentation and manuals before any Dregg design, implementation or review and include this instruction in authorized follow-up briefs. Reviewed stock 83908efd5970337cf33cb9bbc33970d1c408fad0, docs/ONBOARDING.md 51–74, guide/BUILD-WITH-DREGG.md 55–62 and 97–109, guide/DEOS-FROM-THE-WEB.md 5–21 and 46, reference/auth.md 3–18, reference/turns.md 18–25, 41–46 and 202–210, MANUAL/USER.md 154–159, MANUAL/DEVELOPER.md 207–222 and OPERATOR-ONBOARDING.md 139–155 under docs. [Zenodo record 25190103](https://zenodo.org/records/25190103) was inaccessible directly. Read the local 186-page expanded Winter Workshop edition of the Dragon's Egg Manual, section 2.1, SHA-256 3dde93d297d25a194e4c386775b4a36c747d93b8690a0b9105aebc7f49755fe8. Launch CASTALIA-MEMBERSHIP.md line 44 identifies it as the 14 December edition. No independent archive comparison here.

Origin restrictions are application policy. An extension identity establishes neither Wallet control nor ledger admission. The reference timestamp wording differs from the block height used by turn/src/turn.rs 394–416 and 437–464, turn/src/executor/execute.rs 486, 529, 594 and 1860, turn/src/tests.rs 1446 onward and metatheory/Dregg2/Exec/Admission.lean 191–197. See sdk/src/receipt.rs 6 and 77 for receipt linkage. The public Record fields and bounded pages follow shared reader 9e2df655d11a6927d11dc17079d7a34ef2ad795a src/paired/admission/sequence.rs 126–137, 409–435 and 679–690. No protocol, deadline or signing change here. Alignment references are Launch ops/account/site_service.cjs 31–85 and open_api.cjs 48–147, Web e9f7d8c apps/web/site-build.ts, and shared reader 9e2df65 src/paired/admission/sequence.rs 34–85 and src/paired/opening.rs 196–240.

## Public registration disclosure

Include registrationReviewSource as consent.mjs beside the Store-bound transport.mjs. In the trusted Wallet review surface, call `mountOwnerReview(panel, result, ownerPort, cancel)` from consent.mjs with the active G5 owner session, its unmodified preparation result and its cancel-and-lock handler. Dispose the returned view on replacement, lock, permission loss or navigation. Do not expose a separate approval button. The existing owner session must still enforce backup, recovery, sender, permission and session checks. Keep the private test page, setup and custody slot out of the installed build.

Both modes display the verified founding account and Member ID, the permanent public linkage without a Directory viewer code and the separate choice to share a name or profile. The notice is visible outside the signing details immediately before the one-use button. The worker receives the original review ID and consent digest. No profile data or disclosure text is added to signed bytes.

Run `node --test apps/chrome-extension/g5/consent.test.mjs`. At installed acceptance, repeat with the actual Store-bound UI, confirm that hiding or changing the notice prevents approval and verify cancellation on disconnect. The offline component check alone does not qualify a packaged installation.

The owner disclosure decision is recorded in Launch IMPLEMENTATION-PLAN.md line 7. The signed fields and review summary are in Wallet Core src/web_compat/g3.rs lines 286–341. Launch ops/account/ADMISSION.md lines 9–13 covers both account paths. The pinned Dregg reading above also applies here. The expanded manual, PDF page 94, describes a different broker receipt. Chrome's disclosure follows Castalia's public history policy. Existing isolated G5 settlement and receipt checks supply the ledger evidence.
