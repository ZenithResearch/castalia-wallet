# Public Directory copy review · 18 December 2026

Base: `c8d8fcf1cb00fe50cce31a8630a320ecd248f04d`, existing `codex/safari-production-membership` worktree. Owner assignment references Launch `141149c` and its active implementation graph. Wallet owner exclusively integrates this local change. No installed acceptance or release is implied.

## Scope and authority

The popup and SwiftUI host describe public anonymous Directory browsing, search and verification without a login, Wallet, invitation or viewer code. Membership still requires downstream explicit informed consent to public permanent linkage of public keys, founding account and Member ID. Profile publication is deferred; names/profiles remain private unless separately published under an approved policy. The existing same-Wallet mismatch stop guidance remains.

This is Castalia presentation policy, not a new Dregg permission rule. Exact fixed HTTPS destinations, no query/fragment/identity transfer, empty manifest permissions and no custody remain unchanged. `WebAssets/handoff.mjs` owns only selection, trusted activation, fixed targets and cancellation; `popup.mjs` wires the two-stage navigation. Neither imports a Dregg SDK, parser, signer or kernel. The native handler remains unavailable. No proof format, standalone v1, hybrid-only v2 opening, pin, fee/resource limit or shared input is changed. The extra navigation confirmation remains; removing it is outside this wording assignment. Signing and membership consent remain Web/Wallet-owned.

## Documentation consulted before changes

Exact upstream: `83908efd5970337cf33cb9bbc33970d1c408fad0`. Pinned upstream documents read in the preceding read-only review: `docs/ONBOARDING.md` lines 12–38, `docs/guide/BUILD-WITH-DREGG.md` lines 14–62, `docs/reference/auth.md` lines 3–30, `docs/MANUAL/USER.md` lines 4–33 (Using deos), `docs/MANUAL/DEVELOPER.md` lines 5–41 (Building on dregg), and `docs/OPERATOR-ONBOARDING.md` lines 10–43. Line numbers are 1-based. The supplied source extract guide/auth were reread before this patch.

Published manual consulted: https://zenodo.org/records/25190103, supplied local `manual.pdf`, SHA-256 independently matched `3dde93d297d25a194e4c386775b4a36c747d93b8690a0b9105aebc7f49755fe8`. Read PDF pages 1–3 (title/abstract/contents): *DreggOS: A Post-Quantum Distributed Capability Operating System and Semantic zkVM*, December 2026. This is not a claim to have read all 186 pages or independently downloaded this copy. The public URL was inaccessible through the web tool in the preceding review.

The source guide distinguishes whole-history continuity from authorization/finality (lines 50–62), while the developer manual's broader light-client wording (lines 51–56) must not be substituted for that limitation. Public access is not proof of membership or authority. No Dregg behavior is introduced or relied on by this copy patch, so no new stock-node/kernel experiment is applicable; existing upstream evidence is preserved rather than rerunning a campaign. Canonical types, SDK, kernel implementation and exact production pin compatibility are outside this presentation-only change and remain with their owners.

## Focused verification

TDD: the new public-copy test failed against the original popup, then passed after the copy change. Six targeted Node checks passed (authority-free manifest, inert popup, no data collection, native host boundary, same-Wallet guidance and public-copy semantics):

```sh
node --test --test-name-pattern='public Directory copy|same-Wallet guidance|UI cannot|standalone Apple host|popup has no implicit|Safari handoff has no authority' apps/safari-extension/test/handoff.test.mjs
```

No packaging/build/install/signing test, live network behavior, Web route, actual browser headers or device interaction was exercised. Root suites were not rerun for this wording-only patch. Historical JSON evidence was preserved byte-for-byte. Current text is not qualified by old package or host-install hashes.

## Remaining dependencies

Wallet owner integrates and reviews this commit. Web owns actual anonymous reads, search/proof verification, same-Wallet selection and the informed membership ceremony. Main owns exact production pins and release reconciliation. Installed acceptance remains OPEN in `INSTALLED-ACCEPTANCE.md`, including readable layout, actual opener/referrer/header isolation, blocked-tab behavior and downstream cancellation. No publication, enrollment or device action is authorized by this result.
