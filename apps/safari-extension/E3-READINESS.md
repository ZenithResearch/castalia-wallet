# E3 local Safari readiness review

Base: c4610eababd2ad8afc0b2fb38c3a96cfa48446c0 on the existing Safari owner branch. This pass closes two concrete presentation gaps; it does not change the handoff protocol, create another Wallet/account/membership, implement identity continuity, or qualify installed Safari.

## Local changes

1. Popup and minimal host now instruct the member to continue with the existing Wallet. If My Castalia does not recognize the intended Member ID, stop: do not create a replacement Wallet or register again from this handoff. Resolve the existing Wallet/membership through its supported recovery and lookup flow. The popup cannot verify that identity. The same warning appears before Continue.
2. Post-Continue status is now neutral: the handoff was requested, not necessarily opened. A null opener-isolated handle can mean success or browser suppression. No navigation, identity, membership or enrollment is claimed; another attempt requires selecting/reviewing again. The one-attempt controller behavior is unchanged.

No key, identity, proof, invitation, network configuration or recovery data is transferred. The destination module and permission-free manifest remain byte-identical to c4610ea. The fixed My Castalia URL is still `https://castalia.zenith-research.ca/my-castalia`. No approval, cancellation or native handler implementation is changed. Core, signer defaults, crypto and Dregg are untouched.

## Documentation-first record

Repository `AGENTS.md` and launch `AGENTS.md` were read first. The following pinned upstream source was then consulted directly, **before** adding the two tests or making source changes. Ranges below use one-based source lines at **83908efd5970337cf33cb9bbc33970d1c408fad0**:

| Read | Edition/source lines | Relevance and boundary |
| --- | --- | --- |
| [ONBOARDING](https://raw.githubusercontent.com/emberian/dregg/83908efd5970337cf33cb9bbc33970d1c408fad0/docs/ONBOARDING.md) | Repository document at pin, lines 12–38 and 44–57 | Treat declared guarantees, references and open seams separately; a Safari navigation is no ledger proof. |
| [Build guide](https://raw.githubusercontent.com/emberian/dregg/83908efd5970337cf33cb9bbc33970d1c408fad0/docs/guide/BUILD-WITH-DREGG.md) | Repository guide at pin, lines 14–61 | Distinct cell, authority, turn and receipt concepts. No SDK/turn construction is added here. |
| [Authorization reference](https://raw.githubusercontent.com/emberian/dregg/83908efd5970337cf33cb9bbc33970d1c408fad0/docs/reference/auth.md) | Repository reference at pin, lines 3–29 | Navigating to an origin confers no native authority; token integrity is separate from access-policy evaluation. Safari carries no token. |
| [User manual](https://raw.githubusercontent.com/emberian/dregg/83908efd5970337cf33cb9bbc33970d1c408fad0/docs/MANUAL/USER.md) | **Using deos — the user manual**, repository edition at pin, lines 4–32 | Its deos login/session ceremony is not adopted as Castalia membership or a new Safari identity. |
| [Developer manual](https://raw.githubusercontent.com/emberian/dregg/83908efd5970337cf33cb9bbc33970d1c408fad0/docs/MANUAL/DEVELOPER.md) | **Building on dregg — the developer manual**, repository edition at pin, lines 5–41 | Authority/receipt concepts; no inference of custody or signing privileges from the handoff UI. |
| [Operator guidance](https://raw.githubusercontent.com/emberian/dregg/83908efd5970337cf33cb9bbc33970d1c408fad0/docs/OPERATOR-ONBOARDING.md) | Repository document at pin, lines 10–43 | Committee identity/finality is operator-owned, not established by navigation. No operator command was run. |

The requested [Zenodo manual record](https://zenodo.org/records/25190103) was consulted, but the browsing tool returned inaccessible. No published edition, PDF bytes or checksum was verified or claimed. The editions actually read are the pinned repository manuals above. No public manual was downloaded, no credentials were supplied, and no external message was sent. No broad source campaign or new network was created. The earlier local upstream-object limitation is historical; this review used the pinned public raw source rather than substituting a newer checkout.

The pinned operator document has 147 lines; older audit ranges such as 157–166 do not resolve in that edition. This record uses actual pinned ranges instead. Guide/manual summaries and deos session behavior do not define Castalia application admission. No Dregg executor, cost, byte format, follower or settlement behavior is implemented or newly qualified by these copy changes. Existing independently verified upstream evidence stays with its owners.

## Tests and evidence

Run `node apps/safari-extension/tools/g5-offline.mjs`. The Node-only run passes **22** checks, including new same-Wallet guidance checks against both popup and host source and a null-handle status test against the real popup wiring. Existing fixed-origin, cancellation, denied context, disabled, no-data-transfer and isolation-argument checks remain. Bounded output is under this external-volume checkout's `build/safari-g5-offline`; reviewed results/hashes are in `E3-REVIEW.json`.

The DOM adapter uses controlled event values; it does not prove genuine WebKit activation or actual opener/referrer headers. No browser/profile, install, signing, host/service, live data, enrollment, proof import or recovery transfer was used. No Apple compilation was performed in this pass; the host's Swift change is text only and needs later build/installed qualification. Earlier tests and signed packages are retained separately. Root-wide dependency failures remain recorded in HANDOFF-VALIDATION.json; unrelated broad suites were not rerun for this scoped Node/copy pass.

## Installed acceptance remains OPEN

All rows of [INSTALLED-ACCEPTANCE.md](INSTALLED-ACCEPTANCE.md) remain open. Add these two observations to the later authorized device review:

- The same-Wallet stop instruction is visible in both host and popup before navigation. On the approved Web QA route, a mismatched or unrecognized identity stops progression; no replacement Wallet or duplicate registration is created. Web/Wallet owners must prove the same intended founding identity and current control. Safari cannot prove or enforce this from its permission-free handoff.
- With a blocked/suppressed new tab, status remains neutral and a fresh selection/review is required. No identity or settlement success is implied.

Main/Wallet owners integrate the shared tree and own signing interoperability, network trust, policy, packaging and release review. Production activation, physical-device tests and publication remain gated. No new Wallet is introduced. Rollback is the preserved c4610ea candidate with no data or wire migration; any future installed rollback requires its own authorization and preserved settings/package. Retain this unmerged owner worktree.
