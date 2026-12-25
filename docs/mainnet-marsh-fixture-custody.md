# Mainnet-shaped Marsh custody fixtures

The opt-in `mainnet-marsh-custody` feature exposes an isolated test profile on native and WASM. The normal build omits these APIs. The profile uses a public test authority, a synthetic point, fictional input hashes, and a synthetic script-data language view. Use disposable wallets only. These vectors exercise consent, output accounting and witness verification without a network, chain validation or submission.

The host must bind the review to an approved origin and a trusted consent surface. An unlocked Wallet derives the payment hash and signs only a reviewed body. The host provides the exact fixture evidence and must independently compare the point, input outputs, scripts and destinations to the fixture ledger. The fixture authority is public and provides no live trust.

## Build and wire

Enable the feature and set both compile-time pins for the isolated build.

- `CASTALIA_MAINNET_MARSH_MANIFEST_SHA256` is the byte ab repeated 32 times in lowercase hex.
- `CASTALIA_MAINNET_MARSH_EVIDENCE_PUBLIC_KEY` is `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`.

The [public samples](../crates/castalia-wallet-core/src/mainnet_marsh_preflight/custody/fixtures.json) use the existing Wallet vector identity. Use the actual Wallet account for integration. Rebuild all signer, address, output, datum, body and input commitments for that account. The fixture point has block hash 93 repeated 32 times and slot 99. The fixture receipt includes the transaction at slot 100, strictly before the exclusive expiry at slot 101.

1. `mainnetPaymentAccount()` returns JSON with `address` and `paymentKeyHash`.
2. `beginMainnetMarsh(blockHash, slot)` takes lowercase hex and a bigint. It returns JSON with a fresh session byte array and generation. Starting again discards a previous review.
3. Pass `body, anchors, terms, source, sourceBody` to `mainnetMarshEvidence`. The three byte arrays are decoded from `bodyCbor`, `sourceCbor` and `sourceBodyCbor` respectively. The source is the complete unsigned transaction envelope. The additional source body is required for contributions and empty otherwise. Anchors and terms are exact JSON strings.
4. The fixture authority signs the returned bytes. They consist of the NUL-terminated domain `castalia/mainnet-marsh-fixture-evidence/v1`, the canonical JSON in the existing contribution evidence format, and 32 raw SHA-256 bytes of the additional source body. The JSON binds the network, point, manifest, challenge, exact JSON input digests and BLAKE2b-256 hashes of the body and unsigned envelope.
5. `prepareMainnetMarsh` takes the same arguments plus the 64-byte proof. It returns canonical JSON with `schema`, `operation`, `network`, `anchors`, `terms`, `point` and `reviewId`. The review ID is the lowercase SHA-256 of the statement. Display the checked amounts, roles, destinations, fee, validity and operation to the user.
6. `approveMainnetMarsh(review)` requires the exact returned string. `witnessMainnetMarsh(body, blockHash, slot)` consumes the approval and returns 32 payment public key bytes followed by the 64-byte signature over BLAKE2b-256 of the body. `cancelMainnetMarsh()`, locking, unlocking, creating and restoring invalidate the session.

## Scope

Creation permits a single marker, a 3 ADA protected state reserve and Wallet change. Contribution uses a 7.2 ADA synthetic source, 2 ADA to the Marsh, 5 ADA change and a 0.2 ADA fee. Withdrawal uses the previous state, a 2 ADA gross release with zero prior carry, 1.986 ADA to the beneficiary, 0.014 ADA to the Kettle and 2 ADA of separate Kettle support. Fees and support come from the Wallet. The protected reserve remains in the continuing state.

The scripted fixtures have one action, exact resolved payer, collateral and reference outputs, an exact state predecessor on withdrawal, and a fixed script data commitment. The witness hash uses the synthetic empty language view. The profile rejects other scripts, assets, transactions, points and values. It demonstrates one bounded zero-remainder release. Live support requires separately qualified script execution, real ledger evidence, cost models, broader carry handling and production authority.
