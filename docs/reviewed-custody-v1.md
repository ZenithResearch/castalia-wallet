# Reviewed custody v1

Status: opt-in. Built only with the `reviewed-custody` feature; default builds
do not include it. Nothing here connects to a chain or submits a transaction.

## Purpose

Wallet core keeps keys and signs. It does not know what a signature is for.
A host application builds its own messages and transactions, checks intent and
chain state, shows the review to the holder and then asks core to sign the
exact reviewed bytes once.

This replaces application code compiled into core. An application no longer
needs a core release to change its contracts, deployment or network.

## Interface

`reviewed_custody::ReviewedCustody` holds at most one pending review. A new
review, any approval attempt, a cancel or a wallet lock discards it.

Web bindings on `WebWalletCustody`:

| Method | Result |
| --- | --- |
| `cardanoAccount(network)` | Public account for a caller-supplied `castalia.cardano-funding-network.v1` profile |
| `reviewTaggedSignature(tag, message)` | Review text for a tagged message |
| `approveTaggedSignature(review)` | 64-byte Member Key signature over the reviewed message |
| `reviewCardanoTransaction(network, body, anchors)` | Review text for an exact transaction body |
| `witnessCardanoTransaction(review, body)` | `{publicKey, signature}` from the payment key over the body hash |
| `cancelReviewedCustody()` | Discards the pending review |

Approval takes the review text back unchanged. Text that differs in any byte,
a different wallet, or a second attempt signs nothing.

## Tagged signatures

The message must start with the tag and one zero byte, followed by at least
one more byte. It may be at most 4,096 bytes and may not be exactly 32 bytes,
because other custody paths sign raw 32-byte digests with the Member Key.

A tag has at least three `/`-separated segments of lowercase letters, digits
and inner hyphens, ends in `vN`, and is 8 to 64 bytes long.

Core refuses every tag it uses for its own signatures, identifiers and keys,
and any tag that extends one of them. Four tags of a test fixture that has
left core stay refused too, because signatures under them exist.

A test keeps its own list of core's domains, apart from the list core
enforces. It reads all of core's source text, so it finds a domain in a plain
string, a byte string, a format string such as `"…/v1\0{}"` or a comment. It
fails if the source holds a domain the test does not list, and if any listed
or retired domain is not refused as reserved.

The test cannot see a domain that is built at run time or by a macro from
pieces, written as numbers or escapes, read from a data file, or defined in a
dependency. It fails if core's source uses `include!`, `#[path]` or
`concat!`, which bring in or build text it does not read. A change that adds
a signature domain in one of those ways must extend the test.

Reserving a domain keeps the Member Key from signing under it through review.
It is not what makes a credential trustworthy: core verifies a membership
credential against the trusted issuer's public key, so a member's own
signature does not carry issuer authority.

The review is canonical JSON with `schema`
(`castalia.tagged-signature-review.v1`), `tag`, `memberKey`, `messageBytes`
and `messageSha256`.

## Cardano transactions

`anchors` is JSON with exactly `bodyHash`, `inputs`, `referenceInputs`,
`collateralInputs` and `maxFee`. Each input is `{txHash, outputIndex}`.

Core checks that:

- the body hashes to `bodyHash` and is at most 16,384 bytes;
- the body carries the network marker of the supplied profile, an expiry and a
  fee no higher than `maxFee`;
- spent, reference and collateral inputs equal the anchored sets and do not
  overlap;
- collateral inputs come with a stated total collateral;
- the wallet's payment key hash is a required signer;
- every output address is a payment address on the same network;
- the body has no certificates, withdrawals, protocol updates, votes,
  proposals or treasury fields.

The review is canonical JSON with `schema`
(`castalia.cardano-transaction-review.v1`), the network profile, the wallet
address, `bodyHash`, `fee`, `expirySlot`, the three input sets,
`requiredSigners`, every output (`address`, `lovelace`, and `plain`, which is
false when the output carries tokens, a datum or a script), `collateralReturn`,
`totalCollateral` and `mints`.

## What the host must do

Core cannot see the chain. The host must confirm that each input exists and
what it holds, that outputs go where the holder intends, that scripts and
datums mean what the application claims, and that the holder approved the
review. Core only guarantees that what it signs is the body it reviewed.

`WasmWallet.sign` already signs arbitrary bytes with the Member Key in builds
without the isolated signer. The tagged signer is narrower than that export;
it is the only Member Key signer this feature adds to `WebWalletCustody`.

## Compatibility

Core 0.4.1 carried one application's creation rules behind its own features.
Core 0.5.0 removed them. A generic build reproduces the account, holder
signature and payment witness that build produced at
`80c166c80de849d471bbe4ea5f5dacefd6e27ad0`, byte for byte, for the public test
wallet. The vectors and the replay script are kept with the application
adapter, not in this repository.

Key derivation, wallet files and recovery are unchanged.
