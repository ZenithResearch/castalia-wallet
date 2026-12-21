# Castalia Wallet V1 host interfaces

This describes the V1 custody and portability interfaces for trusted Wallet hosts. The existing custody, provider, and presentation contracts retain their own versions. The wallet-encrypted Castaway methods below are candidate interfaces until consumers pin a reviewed Wallet Core revision.

## Who owns each operation

| Owner | Responsibilities |
| --- | --- |
| Wallet Core | Generate and recover the Member Key, derive and retain encryption keys, authenticate and open supported envelopes, validate the decrypted data and owner, and create purpose-bound proofs. |
| Wallet host | Authenticate callers, manage unlock and consent, assemble supported data selected for export, enforce issuer trust, present restore previews, and commit approved local changes. |
| Application storage integration | Choose where ciphertext is written, how it is found again, how transfers retry, and what retention or deletion the destination supports. |

A local picker, private object store, or future Nostr adapter can all carry the same encrypted Castaway file. The transport integration receives ciphertext. To restore, pass the bytes back through the matching wallet's trusted host after unlock. Keep item selection, publication approval, locator or index management, and storage credentials at the application boundary. A file importer must authenticate the envelope and validate the owner and contents before preview or storage changes.

## Callable interfaces

| Purpose | Interface | Boundary |
| --- | --- | --- |
| Unlock, restore, and recover | Rust Wallet Core and the [native recovery session](native-recovery-session.md); browser custody methods for create, unlock, restore, lock, and encrypted recovery export | Recovery has its own passphrases and can restore signing authority. The host owns access to custody. |
| Encrypt personal Castaway data | Rust `OpenedWallet::export_wallet_castaway(contents_json)`. WASM `exportWalletCastaway(contentsJson)` on `WebWalletCustody` and `WasmWallet`. Native session `export_wallet_data` | Unlocked wallet. Validated v1/v2 data sections. Returns a complete `castalia.castaway-wallet.v1` JSON envelope. See [the format](castaway-portable-vault.md#wallet-encrypted-envelope). File encryption has no transport dependency or export passphrase. |
| Open and restore Castaway data | Rust `OpenedWallet::import_wallet_castaway(file_bytes)`. WASM `importWalletCastaway(fileBytes)`. Native `prepare_data` and `prepare_restore` | Rust and WASM return validated plaintext to the trusted host. The host verifies proof trust and stages the data for review. The native session verifies trust and returns a preview, then uses `commit_candidate` and `confirm_commit`. Data import preserves the separate activation rules for membership and access. |
| Read existing Castaway files | Existing passphrase readers and native `export_data` for the compatibility writer | Read and write support follows each supported legacy envelope and contents profile. A passphrase remains required for passphrase-encrypted files. |
| Protect Files storage | `sealFilesBackup` / `openFilesBackup` for the existing folder-backup profile, and `wrapFilesKey` / `unwrapFilesKey` for the existing bound Files key profile | Separate codecs, caller approvals and purpose-bound derivation contexts. Keep them under their existing contracts. |
| Authenticate applications and authorize requests | [Published provider types](../packages/provider-types/src/index.ts), [generic credential-bound presentations](credential-presentation-v2.md), and the host-specific [recovery session](native-recovery-session.md) | Caller and operation checks apply at the Wallet host. Dregg, membership, funding and service requests retain their own approved transcripts and verifiers. |

The browser custody APIs above are called by trusted Wallet hosts. A third-party provider integration uses its published, operation-specific consent interface. If an external app later needs backup consent, define the approved data profile, consent and export result at that boundary. The current Castaway payload admits a bounded set of data sections. Apps with a new portable object type need a separately reviewed data profile or an existing appropriate Files interface.

The native export request for `castalia_session_invoke` is shown below.

```json
{"operation":"export_wallet_data","exported_at":1760000000000}
```

Write the returned `file` as an opaque JSON string. Later, send it as the `file` string in `prepare_data` and review the result. To restore data alongside a recovery file, supply it as `data_file` in `prepare_restore`. The Wallet backup and installation passphrases still apply to their respective files. Omit `password` for `prepare_data` or `data_password` for a wallet-encrypted `data_file`. Existing passphrase-encrypted data keeps those inputs. The native C ABI remains version 1. Pin the source revision that implements the operation.

## Opt-in native application signing draft

This is a trusted local host interface. Enable Core feature `native-hybrid-signing`
or native library feature `native-hybrid-signing-draft`. Define
`CASTALIA_NATIVE_HYBRID_SIGNING_DRAFT` when importing the opt-in C declaration.
The default constructor, WASM and website provider have no such policy.
No custody file, identity response or credential changes.

The trusted host authenticates the caller and configures a fixed list before
unlock via `RecoverySession::new_with_hybrid_signing_draft` or
`castalia_hybrid_signing_draft_session_new` (UTF-8 JSON array, at most 8192
bytes). Admit 1–16 distinct contexts, each at most 255 ASCII bytes, at least
three nonempty slash-separated segments using lowercase letters, digits and
hyphens, ending in `/draft-1`. This narrower draft excludes existing versioned
Wallet approvals. Neither a page nor an incoming request can set host policy.

1. Validate the application record and construct the canonical transcript
   `context || 0x00 || body`. The body is 1–1,048,576 bytes. A 32-byte transcript
   is reserved against confusion with outer turn hashes. Call
   `prepare_hybrid_signing_draft` with `context`, standard Base64 `transcript`,
   `owner_public_key`, `owner_ml_dsa_commitment` (the ML-only value) and
   `expires_at` (Unix seconds, at most 300 seconds ahead). The session requires
   an unlocked, backup-eligible owner and no staged storage change.
2. Independently compute the lowercase SHA-256 hex of the exact transcript.
   Compare it to `reviewedSha256` and check `context`, `ownerPublicKey`,
   `ownerMlDsaCommitment` and `expiresAt`. Display the corresponding record,
   requester, action and owner in trusted UI. Keep the session and `token`
   private. Core cannot observe a human decision or validate app semantics.
3. Only after explicit owner approval, call `approve_hybrid_signing_draft`
   with the token and independently computed `reviewed_sha256`. Both keys sign
   the staged bytes. ML-DSA-65 also uses the approved context and OS randomness.
   Verify the standard Base64 `ed25519Signature`, `mlDsa65Signature` and
   `mlDsa65PublicKey` against the reviewed owner and bytes before saving.
   On refusal call `cancel_hybrid_signing_draft` with the token.

A matching token is single-use even on digest mismatch or expiry. A stale
token cannot cancel a newer review. Lock, another prepare, malformed input or
any operation except state, identity and the two decision commands clears the
review. Never route a [Dregg turn](dregg-hybrid-identity.md) through this API.

Run the scoped tests and the explicit native/WASM file exchange from the root.

```sh
cargo test --locked -p castalia-wallet-core --features native-hybrid-signing --test native_hybrid_signing
npm test
cargo test --locked -p castalia-wallet-native --features native-hybrid-signing-draft --test native_hybrid_signing -- --include-ignored --test-threads=1
```

## Consumer rollout

- **Castalia Web** pins Wallet Core in its WASM crate and lockfile and verifies that revision against `WALLET-SOURCE.json`. Update those together to a reachable reviewed revision. Rebuild WASM and exercise default export, fresh-device restore, and legacy imports.
- **Wallet Chrome, native library, and CLI** build from the Wallet workspace. Qualify their readers and rebuild any native or Chrome artifacts consumed by hosts. The Chrome Wallet identities panel currently keeps its existing passphrase writer. The new wallet-encrypted writer is callable by its trusted WASM host. Native hosts get the explicit export operation above.
- **Other repositories** update the exact dependency they consume. Identify Core and native artifacts separately from provider clients and presentation-only verifier pins. Gallery RelayBridge uses the Rust Core for custody and signing. The Devgraph browser and native helpers and the Process Runtime secS verifier pin presentation packages. Treat these pins as separate integration checks and keep the existing presentation protocols.
- **Companion packages and snapshots** keep their own API and wire compatibility tests. Refresh supported generated artifacts through their source build and preserve historical and rollback checkouts. Before calling the pin migration complete, record the exact source and tested consumer artifact for each active integration.

See [Castaway portability](castaway-portable-vault.md), [the native ABI](../crates/castalia-wallet-native/include/CastaliaWallet.h), and [the Wallet Standard](standards/README.md).
