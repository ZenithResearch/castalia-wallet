# Approved rules review · 18 December 2026

Reviewed Wallet candidate 06d1937 and Chrome ccfaa55 against Launch 7bbafb0 and its recorded Web 41ce6cf. This is a focused source and historical compatibility review. Production policy and opening pins remain outstanding.

The exact UTF-8 Launch ops/account/membership-rules-v1.txt, including final LF, hashes to 7d10873de6292925a8020c1188774bb89fa302f35745892e3ed9f2910d9acabd. This is Castalia policy in the existing rules field. Historical trial pins retain their original meaning.

The opt-in build at crates/castalia-wallet-core/tests/g3/build.sh hashes the entire supplied policy and embeds CASTALIA_G3_POLICY_SHA256. src/web_compat/g3/host.rs 63–80 passes that compile-time pin into preparation. src/web_compat/g3.rs 225–249 checks the exact policy bytes and rules encoding, 256–265 selects new or existing account, 286–305 includes policy.rules in consent, 328–341 includes it in the review, and 425–442 requires unchanged policy, state and intent before approval. No signing change is needed for a new authenticated rules value.

Chrome installed/review.mjs 51–85 verifies the independently pinned site manifest, all file digests, exact policy correspondence with trusted rules, authority and opening, and the shared reader. prepareInstalled checks that the separate Chrome signer contains the hash of that same policy and its exact extension origin. The existing tests/g3/check.mjs 172–193 and 228 onward cover both account paths, but were not rerun here because they create synthetic keys. They do not demonstrate acceptance with a future production policy.

Before building or enabling the opt-in signer, the integration owner must supply authenticated policy, opening and site manifest pins. Check the approved text digest against policy.rules, trusted.rules, public roster and the Wallet review on both paths. The approved text must be available before consent. Keep exact full-policy hash and signer artifact hashes independently authenticated. Reuse historical pins for old receipts. Stop on absent or conflicting pins. No production signer was rebuilt in this review.

Affected checks passed on the unchanged candidate
- 26 installed adapter, anonymous read and consent tests.
- Shared historical reader verified 4, 7 and 2 registrations at heights 6, 7 and 81.
- Original receipt references 3 and 4 recovered, altered references and mismatched proofs rejected.
- Historical prefixes at heights 81 and 4 recovered and verified, including the 3,231,788-byte paged proof.
These use archived evidence and existing WASM, with simulated Chrome guards. Installed Store identity and actual production-policy acceptance remain unverified.

Upstream reading preceded review. The isolated upstream archive revision file identifies 83908efd5970337cf33cb9bbc33970d1c408fad0. Read docs/ONBOARDING.md 55–74, guide/BUILD-WITH-DREGG.md 55–62, reference/turns.md 18–45, MANUAL/USER.md 154–159, MANUAL/DEVELOPER.md 207–222 and OPERATOR-ONBOARDING.md 139–155. Traced turn/src/turn.rs 394–415, sdk/src/receipt.rs 77–88 and metatheory/Dregg2/Exec/Admission.lean 191–199. Deadline height semantics differ from timestamp language in reference material. No protocol change or new stock-node execution was required or performed.

The published December manual at https://zenodo.org/records/25190103 was inaccessible in this review. Consulted the retained December 2026 architectural monograph, including its execution boundary overview, PDF SHA-256 3dde93d297d25a194e4c386775b4a36c747d93b8690a0b9105aebc7f49755fe8. The expanded edition differs in presentation from the pinned stock source. Stock types and behavior remain the implementation reference. Existing isolated settlement evidence was preserved.

## C2 and independent Chrome follow-up · Launch 141149c

Chrome preparation and runtime now explicitly accept sovereign opening v2 with no xmss_root property, including rejection of explicit null. Historical v1 requires its nonzero 32-byte XMSS root. Both paths still require the independently pinned shared Rust reader to validate descriptor, both validator key halves, opening and payer. This follows Verification Core 495b66d src/paired/opening.rs 129–165 and src/paired/admission/sequence/site_reader.rs 79 onward. Reader semantics remain canonical. Wallet Core and the signer are unchanged.

The isolated stock loader result is retained in Launch ops/account/SOVEREIGN-OPENING.md 46–71 at 141149c. It records stock 83908efd, v2 descriptor SHA-256 799e3541a7db6735b8c74e28ddc57bbc5a54eddda5c6888389a3395f4ab8109a, ledger root 39c7b126d0086e8aa96fcc33b73fb5fa4a6bd2e46a88dbb8e25da7b1cd571e6c and matching v1 comparison. This review reuses that isolated evidence. No new loader campaign was run. The explicit-profile guard tests use a simulated reader and do not establish acceptance of real C2 artifacts.

Preparation consumes Main's authenticated site.json digest plus its complete policy, opening, trust, descriptor, checkpoint, Web signer and shared reader file pins. Its existing policy comparison binds rules, authority, validator, sponsor and fee recipient. The Chrome signer requires independent WASM and JS hashes, matching full-policy hash, host and exact authenticated Store origin. Do not use the public historical comparison as production inputs. Actual C2 artifacts remain dependent on Main's approved opening and independent custody.

E1 remains independent of Safari and iOS. The owner supplies the Store item ID and dashboard public key from the same item, then reviews the prepared higher-version package. Before owner-managed distribution, establish installed host grant and revocation, same-account and member comparison, new and existing consent with the approved rules text, suspension and resumption by original request, and installed proof download and offline import. Do not treat this preparation adapter or an unpacked installation as completed installed acceptance. No package or release is enabled by these changes.

Read upstream documentation first before any further Dregg work. The source reading and discrepancy trace above remain applicable. Rechecked the owner-supplied published December 186-page manual copy at manual.pdf against SHA-256 3dde93d297d25a194e4c386775b4a36c747d93b8690a0b9105aebc7f49755fe8 and consulted its retained execution-boundary extract before this change.
