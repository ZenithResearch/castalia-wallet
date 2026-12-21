# Safari handoff changelog

## [Unreleased]

- Add same-Wallet mismatch stop guidance to popup and host and neutral requested-only handoff status — avoids suggesting replacement identity, duplicate enrollment or confirmed navigation from a null handle. Protocol, permission and cancellation behavior remain unchanged.

- Add a Node-only G5 popup event-wiring harness and installed-acceptance checklist — strengthens cancellation, disabled-state, fixed-origin and no-data-transfer coverage without browser/profile access or runtime/protocol changes.

- Add a permission-free, protocol-independent handoff review — requires trusted selection and Continue, fixes destinations, clears pending state on cancel/hide/close, and fails closed when disabled or loaded outside the local popup. No custody or signing bridge.
- Qualify the review controller in offline tests and isolated Chromium with destination traffic intercepted — separates opener/referrer and cancellation evidence from outstanding installed Safari acceptance.

- Rename the flat extension bundle’s `resources` directory to `WebAssets` throughout the manifest, XcodeGen project, packager and tests — avoids the case-insensitive collision with Apple’s special `Resources` directory that hid the root Info.plist and broke signing/embedded validation.
- Add an installed-bundle verifier and updated Simulator evidence — verifies normal local ad-hoc signatures, Apple embedded validation, Foundation metadata and exact popup assets without changing Wallet Core, custody, shared libraries, signing rules or Dregg.

## Public Directory wording · 18 December 2026

- Replace production invited-viewer/access-code wording in popup and SwiftUI host with anonymous public browsing/search/verification.
- Explain downstream informed consent to permanent public linkage and deferred profile publication; preserve same-Wallet guidance, fixed URLs and all authority boundaries.
- Add focused copy regression coverage. No navigation logic, custody, shared protocol, installed state or historical evidence changed.
