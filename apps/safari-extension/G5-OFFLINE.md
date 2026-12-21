# Safari G5 offline handoff acceptance

Historical c4610ea baseline below. The local copy-only successor and 22-test result are recorded in [E3-READINESS.md](E3-READINESS.md); prior evidence is preserved.

The sole writer remains the Safari owner in `codex/safari-production-membership`. Runtime source is unchanged from **7142f880ec2d05a2e21e5cfe8a2a63de118f5273**. This change adds tests, a bounded evidence runner and review documentation only. No custody, signing, handoff protocol, shared reader or Dregg source is changed.

Run on the assigned external-volume checkout:

```sh
node apps/safari-extension/tools/g5-offline.mjs
```

The runner uses Node's standard library only. It writes `build/safari-g5-offline/results.json` and `tests.log` under this checkout, with a 60-second process bound and a 1 MiB transcript bound. It starts no browser and reads no profile. Existing static/controller tests package only the small local handoff assets. No compiler, signing, installation, service, live network or personal data is used. Full repository tests/typecheck were not rerun; the prior dependency limitations remain in `HANDOFF-VALIDATION.json`.

## Passed in this pass

Twenty tests: the previous fourteen controller/static/packaging checks plus six popup event-wiring tests. The new adapter runs the actual `popup.mjs` body with its exact reviewed import bound to the actual `createHandoff` implementation. It provides controlled DOM elements/events and records open arguments. It forbids network, timers, permission, browser/runtime, cookie, storage and profile APIs. Injected payload getters throw if inspected.

The tests establish:

- Bootstrap opens nothing. A fixed My Castalia or Directory selection and separate Continue are required.
- Only the exact clean HTTPS URL, `_blank` and `noopener,noreferrer` are emitted. Proof/pin/member/invitation payloads are not read or forwarded.
- Cancel, Escape, visibility change and pagehide discard the pending selection. Pagehide disables the disposed instance; a fresh instance retains no choice.
- Foreign/page/file origins, frames, changed query/fragment/port, disabled/missing flags and no-script initialization stay inert.
- Synthetic/modified activation and an arbitrary DOM destination cannot open a page.
- A thrown open attempt consumes the review and never silently retries. A null handle is not treated as proof of membership or successful navigation.

These events are controlled Node adapter values, **not browser-generated trusted events**. The adapter is a focused wiring test, not a complete DOM/WebKit implementation. It does not prove actual Safari opener/referrer headers, activation policy, popup enablement or device behavior. Earlier isolated Chromium coverage remains separately recorded; it was not rerun because this pass forbids profile access.

## Upstream context and compatibility

Read the current coordinated implementation plan, launch `AGENTS.md`, `ops/account/PAGED-PROOFS.md`, `UPSTREAM-AUDIT.md` and admission guidance. Confirmed the shared reader at `1c26aa01422f34e7915423ddef23d114f475be1d` by read-only inspection. Review-package provenance is recorded in `G5-OFFLINE-REVIEW.json`; no proof contents or network authorities are copied into the extension.

The coordinator reports fresh/funded stock G3 exercise and controlled G4 recovery passed. This Safari-only suite neither reruns nor promotes those results. Stock `83908efd5970337cf33cb9bbc33970d1c408fad0`, standalone v1, the deferred follower and the production gate stay unchanged. The reviewed historical export is over 3 MB. Its size was inspected without loading it into Safari; there is no new import or size cap. My Castalia and the independent app reader own proof transport and verification, using separately authenticated trust inputs.

No Dregg feature is designed, implemented or qualified here. The locally browsable upstream checkout is a different revision; its manuals are not substituted for pinned protocol qualification. Pinned upstream/manual traces in launch audit were consulted as provenance only; this pass did not fetch/revalidate the public manual or inspect production credentials. Any future Dregg feature work still requires reading the applicable pinned upstream docs/manuals first.

## Open installed gates and rollback

[Installed acceptance](INSTALLED-ACCEPTANCE.md) is entirely OPEN. It separates permission prompts, real cancellation, exact destination and opener/referrer behavior from downstream identity/Wallet/settlement tests. It requires later owner authorization and main's approved destination arrangement; no live navigation is authorized by the checklist.

The old source/package/evidence remains retained. Runtime assets are byte-identical to 7142f88, so this test-only change requires no installed update or data migration. Reverting the new tests/docs/runner does not change a Wallet or any installed state. Physical signing, device/profile access, production activation and cross-device acceptance remain outside this pass.
