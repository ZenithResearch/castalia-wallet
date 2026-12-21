# Safari membership handoff

Current public Directory copy update (18 December 2026): anyone may browse, search and verify without login, Wallet, invitation or viewer code. Membership requires explicit informed consent in My Castalia to public permanent linkage; page navigation is not consent. Profile publication is deferred. Fixed destinations, same-Wallet stop guidance and the no-custody boundary are preserved. See [PUBLIC-DIRECTORY-REVIEW.md](PUBLIC-DIRECTORY-REVIEW.md).

The remaining sections preserve historical implementation and validation records. Private viewer/broker assumptions describe the former trial and are superseded for production by the current decision above. Historical hashes and installed evidence do not qualify this copy update.

Latest local E3 review: [same-Wallet and neutral-navigation gaps](E3-READINESS.md), locally retained test evidence. Installed acceptance remains open; no extra Wallet, custody or signing bridge is introduced. Earlier immutable-runtime statements below describe their recorded baseline, not this small copy-only successor.

Current offline-only G5 extension: [Node acceptance and evidence](G5-OFFLINE.md) · [Installed review gates (OPEN)](INSTALLED-ACCEPTANCE.md). Runtime assets remain identical to 7142f88; no installed/profile changes are part of that pass.

This is a **standalone Safari Web Extension handoff with a minimal SwiftUI host**, based on canonical Wallet `fccc96a4a898cc56f5ef44f3f2fe4a37e6044472`. It delegates membership to the existing Web wallet and implements no signing custody. Simulator host installation is verified; production qualification remains outstanding. No Apple app/extension target existed in the selected canonical Wallet baseline; `apps/chrome-extension` is its only existing browser app. The previous Safari prototype lives in a guarded legacy checkout and was not imported, built or modified.

The popup opens exactly:

- **My Castalia:** `https://castalia.zenith-research.ca/my-castalia` for the existing Web wallet membership workflow, registration and separately approved publication/withdrawal.
- **Directory:** `https://castalia.zenith-research.ca/directory` for the existing invited-viewer read workflow.

The handoff sends no current-tab URL, query parameters, fragment, referrer, member ID, identity, proof, invitation, viewer/admission token, storage contents or recovery material. The current popup uses bundled local review scripts only, with no background, page injection, native messaging, network client, storage permission or host permission. A separate trusted Continue opens the selected fixed destination without an opener or referrer. No identity continuity between an extension identity and the Web wallet is asserted. The UI asks the user to review the intended Web wallet member ID before registration.

## Production contract boundary

Read-only inputs are recorded by hash in `REVIEW.json`. The inspected Castalia Web `halifax/membership.ts` uses the compiled direct node HTTPS `/v2/` broker and pinned replay verification, with `credentials: omit`, redirects rejected and a bounded response. `pins.json` is unchanged. The local verification-core revision is `89cd3761a254bbd356f05717d72d90c336476633`. The Safari handoff does not embed or reinterpret these pins, implement a broker client, or call an old `/v3/memberships` issuer.

The inspected broker permits `directory` for viewer/owner access; viewer access cannot redeem an admission invitation, register or publish. Admission invitation redemption, owner-bound membership status, explicit admission terms, registration and per-object publication/withdrawal are separate Web ceremonies. Registration carries hybrid public identity and creates a registration receipt; it does not publish profile claims. Web independently verifies the existing pinned network history/checkpoint before showing verified membership. This extension has no membership status at all. It cannot substitute link opening, possession of a viewer code, a pending receipt, or an HTTP success for verified membership.

No new genesis, issuer trust, credential format, registration service, synthetic Active/Pending status, native custody, key generation, recovery import or secret transfer is added. The old membership/custody wire formats and all shared inputs remain untouched.

## Build and checks

No dependencies or TypeScript are needed for these static resources:

```sh
node --test apps/safari-extension/test/handoff.test.mjs
node apps/safari-extension/tools/package.mjs
```

The output is `build/safari-membership-handoff-webassets/` in this checkout. Its `SHA256SUMS.json` records the three reviewed resource hashes. Eight offline tests cover no-authority manifest/CSP, exact clean links and opener/referrer isolation, no secret/state collection surface, local-only CSS, and byte/hash/allowlist checks on the packaged output, and a no-custody Apple host/handler boundary check. Packaging is not an Apple signing or runtime qualification result.

Root `npm test` and `npm run typecheck` were previously attempted in the isolated checkout. They are blocked by absent repository dependencies (`tsx`, `tsc` and imported build dependencies), not recorded as passes. The Safari checks require only Node's standard library. Current standalone host build/install/launch coverage is recorded below; physical-device and interactive Safari coverage remain outstanding. No claim is carried forward from the legacy prototype's earlier simulator QA.

## Standalone Apple host and build evidence

The follow-up request authorized a new host in this checkout. `apple/project.yml` generates **CastaliaMembership**, a minimal SwiftUI containing app, and **CastaliaMembershipExtension**, an iOS Safari Web Extension. Both support iPhone/iPad with deployment target iOS 17. The extension embeds exactly the static manifest and resources. Its required native entry point returns `native_bridge_unavailable` and does not inspect input or open custody. The existing Castalia iOS project and Chrome sources remain untouched.

Bundle IDs are `ca.zenith.castalia.membership.safari` and `.extension`; no development team, entitlement, provision, Face ID access or Keychain API is configured. The app gives enablement instructions and the same two explicit HTTPS links. Project/plist output is generated and ignored. XcodeGen is required; no dependency installation or platform download was performed.

Generate the standalone project before the validated build below:

```sh
xcodegen generate --spec apps/safari-extension/apple/project.yml
```

### Prior validated 58ba67f Simulator installation

The packaging failure was caused by a top-level folder named `resources`. On this case-insensitive filesystem it aliases Apple’s special `Resources` directory, causing Foundation to ignore the flat bundle's root Info.plist. The old bundle exposed zero Info keys and failed signing/embedded validation. Renaming that folder to **WebAssets** fixes the flat package without changing signing rules. The manifest popup is now **`WebAssets/popup.html`**; its relative CSS remains `popup.css` in the same folder.

The fresh direct SDK target build passes with normal local ad-hoc signing and all Apple validation steps enabled:

```sh
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer xcodebuild \
  -project apps/safari-extension/apple/CastaliaMembership.xcodeproj \
  -target CastaliaMembership -configuration Debug -sdk iphonesimulator \
  ARCHS=arm64 ONLY_ACTIVE_ARCH=NO CODE_SIGN_IDENTITY=- \
  SYMROOT=/tmp/castalia-safari-webassets-derived/Products \
  OBJROOT=/tmp/castalia-safari-webassets-derived/Intermediates build
python3 apps/safari-extension/tools/verify-apple.py --app \
  /tmp/castalia-safari-webassets-derived/Products/Debug-iphonesimulator/CastaliaMembership.app
```

Verified on the built **and installed** bundles:

- Host and extension pass `codesign --verify --deep --strict` with ad-hoc signatures and no development team.
- Apple's `embeddedBinaryValidationUtility` passes. Foundation reads **23** extension Info keys.
- The extension lives in the host's `PlugIns/CastaliaMembershipExtension.appex`. Its Safari extension point and app/extension identifiers match the generated target.
- Manifest, `WebAssets/popup.html` and `WebAssets/popup.css` match source bytes and recorded hashes. The popup path and relative stylesheet resolve in the installed extension. There is no top-level `Resources`/`resources` folder.
- Installation and launch passed on dedicated **Castalia Halifax QA**, iOS 26.4, UUID `SIMULATOR_ID`. Only this new standalone host was installed/launched; other apps were not changed and the simulator was left running.
- A screenshot of the running host was inspected. Its instructions, identity boundary and two explicit links render. No link was tapped; no membership, publication or credential action occurred.

Build logs and installed-device evidence are retained locally.

Xcode's **scheme destination discovery remains independently blocked**: despite the booted runtime being available to `simctl`, the proper scheme build excludes the dedicated simulator and reports platform unavailable. The successful direct SDK build, embedded validation, install and launch above do not depend on disabling validation or modifying signing rules. The requested fresh scheme attempt is retained in `/tmp/castalia-safari-webassets-scheme.log`.

The Safari popup was **not enabled/opened interactively** in this pass. Its path/assets were verified in the installed extension; this is not a claim of Safari popup UI acceptance or end-to-end Web handoff. Native UI controls are unavailable through this task's computer-use tools. No preferences database or private API was used to enable the extension. Physical-device provisioning/signing and runtime qualification remain separate. No personal signing credential, App Store or production action was performed.

Required qualification before release:

1. Enable and open the Safari extension on the QA simulator, then separately build/sign/install and qualify supported physical iPhone/iPad versions.
2. Confirm CSP/manifest acceptance, readable touch layout and accessibility; both links open the exact intended HTTPS pages with no opener/referrer/data.
3. Test navigation cancellation and Web wallet ownership/identity selection without importing extension secrets. The extension does not bridge identities.
4. Let the Web owner qualify direct-node HTTPS, current pin/verifier bindings, viewer versus admission, replay/history continuity and explicit signing ceremonies independently. This handoff does not replace those checks.
5. Any future Safari signing integration needs a separately reviewed versioned custody/provider bridge and native consent design. Do not silently port the guarded legacy custody prototype or advertise Chrome/provider capabilities from this handoff.

No live enrollment, publication, network permission grant, push or deployment was performed. Only the standalone host was installed on the dedicated QA simulator. This unmerged worktree is retained for review and can be retired only after merge, a clean working tree, and confirmation no active process needs its output.

Follow-up scheme invocation (currently blocked as recorded above):

```sh
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer xcodebuild \
  -project apps/safari-extension/apple/CastaliaMembership.xcodeproj \
  -scheme CastaliaMembership -configuration Debug -sdk iphonesimulator \
  -destination 'platform=iOS Simulator,id=SIMULATOR_ID' \
  -derivedDataPath /tmp/castalia-safari-webassets-derived \
  CODE_SIGN_IDENTITY=- build
```

## Protocol-independent handoff review · local candidate after 58ba67f

The changed popup is a local candidate, not an update to installed Safari. Earlier `APPLE-VALIDATION.json` installation/host-launch results apply to the preceding `58ba67f` baseline. Current source/package hashes, browser checks and uninstalled Apple build verification are in `HANDOFF-VALIDATION.json`. This pass left installed apps, Safari settings and live access untouched.

The popup now offers **Review My Castalia handoff** and **Review Directory handoff**. A genuine user activation selects one fixed HTTPS destination and a separate Continue opens it using `noopener,noreferrer`. Destination URLs never consume current-tab data, profile data, member IDs, query strings, fragments or input from a relying site. Opening a tab does not establish successful navigation, authentication, membership, admission or publication. Browsers may suppress the new tab without a detectable return handle when opener isolation is used; select/review again rather than automatically retrying.

Cancel, Escape, hiding the popup and closing/navigating away discard its in-memory selection. Continue consumes it before attempting navigation, including on an exception. Reopening starts a fresh review. These are handoff cancellations only: no Wallet request, registration or pending protocol operation is created or canceled by this extension. Once a user leaves for Web, downstream identity selection, consent, cancellation and submission reconciliation belong to Web/Wallet and require their own acceptance evidence.

Buttons are disabled in source HTML and become usable only when the local module initializes with all checks passing: top-level extension popup, exact `/WebAssets/popup.html` path, no query/fragment, and the static `castalia-handoff` build flag set to `enabled`. Missing/blocked scripting, a disabled flag, a foreign page or an embedded frame leaves the handoff inert. An extension disabled in Safari cannot run this popup; no attempt is made to enable it or request page access. To prepare an owner-reviewed disabled build, change the meta flag to `disabled`; this does not write a preference or affect installed Safari.

The CSP now allows **bundled scripts only** (`script-src 'self'`). Inline/eval/remote scripts remain blocked; `connect-src 'none'`, the no-referrer policy, empty permissions/host permissions and absence of content scripts/background/native messaging remain intact. The only popup scripts are `popup.mjs` and `handoff.mjs`, included in the packager and Apple asset verifier. No custody, signing, persistent state or versioned membership bytes are involved. G2 and G3 are not advanced by these checks.

```sh
node --test apps/safari-extension/test/handoff.test.mjs apps/safari-extension/test/controller.test.mjs
node apps/safari-extension/tools/package.mjs
# Requires an explicitly supplied local Playwright installation and Chrome executable:
SAFARI_PLAYWRIGHT_MODULE=/absolute/path/to/playwright-core \
CHROMIUM_EXECUTABLE=/absolute/path/to/Chrome \
node apps/safari-extension/test/browser-smoke.mjs
```

Fourteen offline checks pass, including rejection of unexpected extension URL ports. The browser smoke uses disposable profiles and Chrome's extension-testing API; every HTTPS destination is intercepted locally. It verifies trusted review/continue, Cancel/Escape, synthetic-click rejection, no opener, empty document referrer and missing Referer header, closing pending review, modified-popup URL rejection, and a disabled build. Chrome initially blocked command-line extension loading; the successful test used public `Extensions.loadUnpacked`. This is Chromium extension evidence, not installed Safari popup evidence. Test profiles contain no real user data and are retained as private scratch for review; no other checkout is modified.

The current standalone Apple package builds with ordinary local ad-hoc signing and passes strict signature, embedded-binary, metadata and asset checks. It was **not installed or launched** in this pass. The earlier scheme destination-discovery limitation, interactive Safari behavior, physical-device qualification and downstream Wallet/Web cancellation remain open. Before any later device exercise, preserve the previous package/settings and use the assigned owner-approved QA environment. Rollback is to the separately retained 58ba67f package; no Wallet format or data migration is required. No production activation, protocol adoption or deployment is authorized by this candidate.

Current root entry-point attempts remain dependency-blocked: `npm test` reports 45 passed / two failed script results because `@castalia/filesystem/registration` cannot be imported, so it does not reach the workspace suite; `npm run typecheck` exits 127 because `tsc` is absent. No dependencies were installed or shared packages changed. These are not represented as passing checks. Exact logs are in `HANDOFF-VALIDATION.json`.
