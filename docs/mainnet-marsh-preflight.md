# Mainnet Marsh preflight

Wallet Core's `mainnet-marsh-preflight` feature adds two custody-worker methods,
`preflightMainnetMarsh(body, anchorsJson)` and
`preflightMainnetMarshContribution(body, anchorsJson, termsJson, sourceBody)`.
Both take the raw Cardano transaction body, require an opened Wallet, and return
a JSON structural report. The default WASM has neither method. The WASM ABI
provides no review state, approval token, signature, witness or submission.

The anchor object carries `operation` (`create`, `contribute`, or `withdraw`),
`bodyHash` (Cardano Blake2b-256 of the exact raw body), `manifestSha256`,
`expectedSigner` (derived payment key hash), and the exact lists of
`inputs`, `referenceInputs` and `collateralInputs` as
`{txHash, outputIndex}` objects with output indices from 0 through 65535. The body must carry explicit ledger network
field 15 set to 1. Builders must set it before computing fees or reviewing the
body. Output addresses must be mainnet Shelley base or enterprise addresses.
The checked operation and manifest digest in the structural report are
caller claims. Body network does not attest a node, chain tip or deployment.

The contribution method additionally checks the reviewed
`destinationAddress`, `lovelace`, `fee`, `changeLovelace` and `expirySlot`.
The destination must be a mainnet enterprise script address. The body contains
one plain ADA gift output and one plain ADA change output at the Wallet's
mainnet enterprise address, with the Wallet as its only explicit signer.
The one referenced plain ADA source output must match the supplied source
transaction body hash and index and exactly fund both outputs and the fee.
The preflight takes ADA contributions only. A custody integration must verify
the destination against an authenticated installation profile and Marsh state,
resolve the source on the independently identified mainnet, confirm it is
unspent and check current fee, minimum-ADA and expiry policy.

Creation and withdrawal receive structural checking only. Before creation
authorization, custody needs authenticated manifest and ledger evidence for
the Marsh script, seed and reference inputs, mint and datum, holder authority,
controller, beneficiaries and reviewed allocation. Before withdrawal
authorization, custody needs authenticated evidence for the Marsh state,
contribution inputs, settlement outputs, entitlement and carry updates,
redeemer, signer, fee and change. The existing Preprod wallet policy and
funding ledger validators supply reference behavior for these cases.
A production witness also requires a custody-owned approval lifecycle with
generation/session binding, invalidation and one-use consumption after
independent context verification.

## Native custody fixture

Run the fixture with the locked Wallet Core toolchain.

```sh
cargo +1.96.0 test --locked -p castalia-wallet-core \
  --features mainnet-marsh-preflight,funding-fixtures --lib contribution_custody
```

The fixture inputs are compiled only into native unit tests. The fixture drives
the native contribution custody implementation with a fixed synthetic
wallet, fixed synthetic deployment digest and chain point, and a pinned
public verifier. It authenticates a domain-separated statement covering the
point, deployment, Wallet-specific anchors, exact contribution terms, body and
source hashes, and a custody-generated session and generation. Once the body
passes contribution validation, the authenticated statement digest identifies
the review. The fixture's approval control consumes that review. The witness
step consumes approval before comparing the review identifier or exact body.
New challenges and cancellation clear prior state. The test verifies the
witness under the existing recovered payment public key.

Production activation requires an authenticated, independently provisioned
mainnet policy and ledger evidence source plus a custody-owned approval
control. The shipped methods remain preflight-only even with the feature
enabled.

To emit the deterministic public synthetic transaction, original body and
witness vector, filter the passing unit test's captured output.

```sh
cargo +1.96.0 test --locked -p castalia-wallet-core \
  --features mainnet-marsh-preflight,funding-fixtures --lib \
  contribution_witness_uses_recovered_payment_key_and_is_consumed_once \
  -- --nocapture | sed -n 's/^CASTALIA_SYNTHETIC_WITNESS=//p'
```

The source transaction references a fabricated predecessor. Its expiry and
amounts are fixture values. The vector is for decoding, exact-byte comparison
and signature verification in tests.


## Native contribution custody

The opt-in native `ContributionCustody` owns the opened Wallet and takes an
independently resolved chain point from its trusted native host. The Wallet
build must pin both `CASTALIA_MAINNET_MARSH_MANIFEST_SHA256` and
`CASTALIA_MAINNET_MARSH_EVIDENCE_PUBLIC_KEY` at compile time. The unprovisioned
build refuses to open custody. The native host must keep this API away from
web callers, own approval in its trusted Wallet UI, and independently resolve
the current point before witness issuance. Point changes consume the prior
approval and require a fresh review. No contribution reference input is
required. The native host must not expose this workflow through the browser. The default
WASM build omits custody. A separately pinned fixture build uses synthetic
inputs and test authority only.

The private native completion adapter uses the exact review returned after
proof verification. A cancelled review or changed response consumes the attempt.
The adapter checks the complete unsigned transaction, calls the host to verify
the deployment, source and point again, then consumes approval in one witness.
The host must reject stale or spent inputs during that check. The adapter
returns the signed CBOR bytes to the trusted host for independent verification.
No installed UI or browser transport invokes the adapter.

Production still requires operator-selected pins, authenticated fresh point
and source evidence, and an installed native host integrating the Wallet UI
and witness handoff.
