# Castaway Portable Vault

Status: broader general-vault design v0.1. Closed identity/membership/account v1/v2 subsets are implemented; the general multi-object/opaque-entry vault below remains a design. Feed-bearing v3 readers are being qualified separately, with production v3 export disabled.

## Canonical definition

A `.castaway` file is an application-neutral encrypted data vault that a person can move between Castalia-compatible wallet applications. It can contain supported non-authority primitives and objects expressed through the versioned Zenith Ontology, including identity data, public credentials, public account descriptors, knowledge objects, rights envelopes, relationships, receipts, and application state.

The filename extension names the portable vault contract. It does not name one wallet implementation, one key type, one network, or one account.

```text
person-controlled encrypted vault
            |
            +-- ontology-typed primitives
            +-- ontology-typed objects
            +-- relationships and provenance
            +-- rights and disclosure policy
            +-- public account descriptors
            +-- no private authority or recovery material
            |
      any compatible wallet
```

## Closed feed-reader increment

The development [feed contract and raw fixtures](../contracts/feeds/v1/README.md) add strict data-only `sections.feeds` readers targeting matching `castalia.castaway.v3` / `castalia.castaway-contents.v3`. V1/v2 keep their existing meanings; v2 already represents wallet identities. This is a narrow closed-section extension, not opaque entry support, new signing authority or a membership-credential version change.

Native candidates preserve committed, older-host and incoming feed records additively, with exact conflict refusal, cancellation and whole-artifact size checks. Production v3 export stays refused until encrypted host storage, native review and cross-client qualification are complete. The extension preserves already stored v3 through edits and older imports, but keeps default incoming-v3 admission and export refused; see [guarded storage evidence](feed-storage-development.md). Reader acceptance alone is not a host compatibility or release claim. Unknown future sections remain an explicit whole-import refusal.

## Boundary with wallet recovery

`.castaway` and `.castalia-recovery` are deliberately different artifacts:

| Artifact              | Purpose                                                                               | Portability boundary                                                                 |
| --------------------- | ------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| `.castalia-recovery`  | Restore Castalia Wallet's encrypted root signing authority                            | Castalia Wallet custody implementations that understand `castalia.wallet-custody.v1` |
| `.castaway`           | Carry a user's encrypted, ontology-typed vault between compatible wallet applications | Any implementation conforming to the future Castaway vault contract                  |
| Membership credential | Public proof that an issuer recognized one Member Key                                 | Verifiers of that exact credential version                                           |
| Web session or cookie | Temporary relying-application state                                                   | One application/session boundary; never a vault                                      |

A recovery file is not a miniature Castaway vault, and Castaway is not an extensible recovery container. The recovery root may deterministically restore several chain keys without copying those keys into Castaway. A Castaway vault may contain public account descriptors, but it must never contain an encrypted authority capsule, root seed, private key, mnemonic, recovery key, bearer secret, signing capability, or executable object. Merely opening a vault must never install a key, grant a capability, approve an origin, create a session, or claim membership.

This is a custody and artifact-semantics boundary, not an unlinkability claim. The current chain accounts share one deterministic wallet root and may be linked to the Member Key through membership-payment activity. The separation still prevents a routine data export from becoming spend authority or an additional recovery path.

## Default encryption for personal exports

Wallet-derived AES-256-GCM is the selected default for a personal `.castaway` export. The owner can open the copy in a compatible wallet after restoring and unlocking the same wallet identity on another device. Export happens separately from wallet creation and membership issuance, and the default requires no export passphrase. This records the design decision ahead of implementation and wire-format qualification.

Wallet custody generates a fresh OS-random 256-bit data key for each export. It encrypts the contents with AES-256-GCM and uses a dedicated wrapping key derived from the wallet recovery root by HKDF-SHA-256 to protect the data key. The wrapping context is distinct from local profile protection, wallet custody, signing and chain-account derivation. The envelope carries the wrapped data key, ciphertext and the authenticated format, suite and key-version metadata needed by a reader. The Member Key, profile and membership identifiers belong inside the encrypted contents. Before enabling the writer, specify the canonical encoding, domain labels, associated data and nonce uniqueness for both encryption layers. Use a distinct envelope identifier because the existing v2 and v3 identifiers already name contents profiles. [HKDF specification](https://www.rfc-editor.org/rfc/rfc5869.html) · [GCM specification](https://csrc.nist.gov/pubs/sp/800/38/d/final)

For a personal copy, the owner already holds a high-entropy secret and can bring it to a second device through wallet recovery. In an offline attack on a stolen export, generic quantum search for an ideal 256-bit key takes on the order of `2^128` reversible key checks. This figure describes generic key search. Concrete attack cost depends on the cipher, key derivation and custody. Anyone who obtains the wallet recovery root and the file can decrypt it. Keeping only the data export leaves the owner dependent on their separate wallet recovery material. [Grover search bound](https://arxiv.org/abs/quant-ph/9711070) · [AES key-search resource estimates](https://arxiv.org/abs/1512.04965)

X-Wing combines X25519 and ML-KEM-768 for a different use case. A sender can encrypt to a recipient using the recipient's public key. If a sufficiently capable quantum attacker solves the X25519 discrete logarithm, confidentiality against that attack still relies on ML-KEM-768 and the combiner. NIST assigns ML-KEM-768 to Category 3, whose reference is AES-192 key search. AES-256 key search is the Category 5 reference. These benchmarks give security targets, and the concrete ordering of attack costs remains unproven. A same-wallet export can wrap its data key with the wallet-derived secret. X-Wing remains a candidate for a future recipient-encrypted export profile. [X-Wing specification](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html#section-6) · [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [NIST category definitions](https://csrc.nist.gov/Projects/Post-Quantum-Cryptography/Post-Quantum-Cryptography-Standardization/Evaluation-Criteria/Security-%28Evaluation-Criteria%29)

Preserve reads of existing Argon2id + AES-256-GCM passphrase exports. That profile derives the file key from the export passphrase and can remain available for compatibility with older readers. Qualify the versioned wallet-derived profile with a fresh-device restore and import, legacy-file readback, and rejection of tampered headers and files opened with the wrong wallet before changing the default writer. The export profile applies to data confidentiality. The Dregg-compatible Ed25519 and ML-DSA-65 signing identity and the separate `.castalia-recovery` artifact retain their own contracts. [Dregg Hybrid Identity](dregg-hybrid-identity.md)

The initial profile covers local file export and restore. The envelope is transport-neutral. This scope supports work on Marsh, Kettle and grant funding without changing funding signatures, authorization, or recovery.

### Wallet-encrypted envelope

The new envelope schema is `castalia.castaway-wallet.v1`. It wraps existing supported v1/v2 contents and leaves the existing passphrase envelope IDs in place. It uses an exact JSON object with `schema`, `suite` (`HKDF-SHA-256+A256GCM`), `keyVersion` (integer 1), `salt`, `wrapNonce`, `aead`, `wrappedKey` and `ciphertext`. The `aead` object contains `name` (`AES-256-GCM`), `nonce` and `tagBits` (integer 128). Binary values use canonical unpadded base64url. Readers reject duplicate or additional fields, unsupported versions, and files larger than 1 MiB.

- Derive the 32-byte wrapping key using HKDF-SHA-256 with the 32-byte recovery root as input key material, a fresh 32-byte salt and the ASCII info string `castalia/castaway-wallet/wrapping/v1`. This gives each export a separately derived wrapping key.
- Wrap a fresh random 32-byte data key with AES-256-GCM and a fresh 12-byte `wrapNonce`. The associated data is RFC 8785 canonical JSON for the envelope excluding `wrappedKey` and `ciphertext`. Encode the wrapped key and its appended 16-byte authentication tag as `wrappedKey`.
- Encrypt the canonical JSON contents with AES-256-GCM and a fresh 12-byte `aead.nonce`, using the data key only for this payload. The associated data is canonical JSON for the envelope excluding `ciphertext`, including `wrappedKey`. Encode the encrypted contents and appended 16-byte tag as `ciphertext`. Validate the decrypted contents and owner binding before importing.

Roll out and qualify readers before enabling the default writer. Verify restoration on a fresh device, legacy-file imports, and unchanged signing public keys and Dregg key commitments. Use disposable identities for interoperability fixtures.

### Deferred backup and sharing designs

The following notes capture future design questions. The local export and funding slice covers no relay infrastructure, hosted locator, collection rotation interface, extra passphrase mode, recipient encryption, or messaging.

An opt-in encrypted backup can publish explicitly selected data to Nostr. A clean device needs a way to rediscover the encrypted index. Treat relay copies as persistent and relay retention as uncertain. Keep collection names and item metadata encrypted, and review what publisher keys, tags, timing and sizes reveal. For incremental backups, use a new wrapped data key per item revision, and maintain wrapping-key versions across collection rotation. Rotation protects future revisions after exposure of a previous derived key. Recovery-root exposure requires a new trust root, and existing public copies remain outside the owner's control.

A separate protection mode for sensitive collections can require both the restored wallet and an extra passphrase. Use a salted, bounded Argon2id-based construction at collection unlock and define the unlock lifetime. The file must offer only the combined opening path. Qualify this mode independently before offering it. [Argon2id specification](https://www.rfc-editor.org/rfc/rfc9106.html)

## Data model

The exact wire encoding remains to be frozen. A conforming format must nevertheless preserve these semantic layers:

1. **Vault envelope** — format identity, version, encryption profile, bounds, and the minimum metadata needed to select a compatible decryptor.
2. **Vault manifest** — the ontology release or compatible profile needed to understand the entries, plus integrity commitments to the encrypted payload.
3. **Entries** — primitives or objects with stable identity, an ontology type identifier, schema/version information, and a value or encrypted attachment reference.
4. **Relationships** — typed edges between entries. Applications must not infer relationship meaning from display names.
5. **Provenance and rights** — source, authorship, transformation history, disclosure scope, retention, revocation semantics, and redistribution constraints where applicable.
6. **Authority exclusion** — an explicit validation boundary that admits ordinary data, public credentials, and public descriptors while rejecting private signing authority, bearer secrets, recovery material, and executable content.

Unknown ontology types must be preserved as opaque authenticated entries when safe to do so. A wallet must not discard data simply because its current interface cannot render it, and it must not execute, install, or disclose an unknown entry.

## Portability invariants

1. The person controls the vault file and chooses when it is exported, copied, imported, or disclosed.
2. The same authenticated bytes retain the same semantic type across compatible applications.
3. The Zenith Ontology supplies meaning; a particular wallet's UI labels do not become the data model.
4. Wallet implementations may render different projections while preserving the underlying entries and relationships.
5. Import is fail-closed, bounded, and non-mutating until the envelope, authentication, manifest, and selected operations validate.
6. Data portability excludes authority portability. Public credentials require type-specific verification and presentation, while private keys, recovery material, bearer secrets, signing capabilities, and executable objects are invalid Castaway entries.
7. A vault does not create Castalia membership, a Web session, Matrix access, a Dregg cell, or a capability merely by containing related objects.
8. Encryption protects confidentiality at rest; it does not prove provenance, truth, safety, authorization, or network acceptance.
9. Exporting a vault creates another copy. Deleting one copy cannot revoke other copies.
10. Compatible applications must preserve unsupported authenticated entries or explicitly refuse the import; silent lossy conversion is forbidden.

## Security requirements

- The outer format must carry a distinct Castaway magic/schema identifier before v1 is declared stable.
- Encryption must authenticate the format version, manifest commitment, entry index, and all non-secret routing metadata.
- KDF and AEAD profiles must be versioned, bounded, and resistant to attacker-selected resource exhaustion.
- Parsers must reject duplicate fields, ambiguous encodings, path traversal, external fetches, and unbounded decompression before exposing plaintext.
- Private data entries remain inside wallet-owned execution. Web pages receive only individually approved projections.
- Public account descriptors may travel in Castaway; root seeds, mnemonics, recovery keys, raw private keys, encrypted key capsules, bearer secrets, and signing interfaces are rejected everywhere in the format, not merely in descriptor-only sections.
- Importers must verify public credentials before presenting them and must reject authority-bearing or executable entries before mutating wallet state.
- Applications must treat ontology identifiers and schema versions as data, never as permission to dynamically execute downloaded code.
- A failed import must leave the existing vault, keys, memberships, approvals, and application state unchanged.

## Historical `.castaway` recovery exports

Castalia Wallet commit `f7418f4` emitted files named `Castaway-<timestamp>.castaway`, but their contents were the single-purpose `castalia.wallet-custody.v1` recovery container. Commit `b38bb31` corrected new exports to `.castalia-recovery` so `.castaway` could name this broader vault.

Those historical files are recoverable authority and must not be discarded. They are also not Castaway vaults.

A compatible migration path must:

1. recognize the exact bounded `castalia.wallet-custody.v1` structure as a legacy recovery artifact;
2. authenticate it with the user's passphrase through the custody implementation;
3. restore the same identity without exposing plaintext key material;
4. offer a freshly randomized `.castalia-recovery` export; and
5. never reinterpret the legacy container as a general ontology-entry collection.

Until that migration UI ships, a user may preserve the original file, copy it, and rename only the copy from `.castaway` to `.castalia-recovery`; the encrypted container bytes are unchanged and the custody parser remains authoritative.

## Work required before wire-format v1

- publish stable Castaway and Zenith Ontology identifiers;
- freeze the canonical envelope and entry encodings;
- choose the versioned KDF, AEAD, size, streaming, and attachment profiles;
- specify content identity, relationship encoding, provenance, and rights envelopes;
- define safe opaque preservation and selective export;
- freeze authority-exclusion rules and negative fixtures proving that recovery, private-key, bearer-secret, signing-capability, and executable entries fail closed;
- publish positive, negative, downgrade, truncation, and resource-exhaustion vectors;
- prove at least two independent wallet implementations can round-trip unknown entries without loss; and
- ship the historical recovery migration before any new `.castaway` file is emitted.

No current build should claim Castaway compatibility until those gates are complete.

## Related documents

- [Castalia Member Key and Zenith-Signed Membership](castalia-member-key-and-membership-cell.md)
- [Dregg Hybrid Identity](dregg-hybrid-identity.md)
- [Security Model](security-model.md)
- [Portable Data Is the Part of Web3 We Still Owe People](articles/portable-data-and-web3.md)
