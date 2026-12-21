// Companion to the opt-in native ABI test. The only key input is the public vector.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { initSync, WasmWallet, WasmRecoverySession } from '../../../apps/chrome-extension/src/generated/castalia-wallet-core/bindings.js'
import { CASTALIA_WALLET_CORE_WASM } from '../../../apps/chrome-extension/src/generated/castalia-wallet-core/wasm-bytes.js'

initSync({ module: CASTALIA_WALLET_CORE_WASM })
const vector = JSON.parse(readFileSync(new URL('../../../docs/contracts/castalia-wallet-custody-v1.vector.json', import.meta.url)))
const { identity, file } = JSON.parse(readFileSync(0, 'utf8'))
// A browser must not inherit the opt-in native signing API. Check the actual
// generated module against complete command shapes, not just missing arguments.
const session = new WasmRecoverySession()
try {
  const context = 'example/application-record/draft-1'
  for (const command of [
    { operation: 'prepare_hybrid_signing_draft', context,
      transcript: Buffer.from(context + '\0body').toString('base64'),
      owner_public_key: identity.ownerPublicKey,
      owner_ml_dsa_commitment: identity.mlDsa65PublicKeyCommitment,
      expires_at: Math.floor(Date.now() / 1000) + 120 },
    { operation: 'approve_hybrid_signing_draft', token: 'example', reviewed_sha256: '0'.repeat(64) },
    { operation: 'cancel_hybrid_signing_draft', token: 'example' },
  ]) {
    assert.throws(() => session.invoke(JSON.stringify(command)), error => error === 'invalid_request')
  }
} finally {
  session.free()
}
const wallet = new WasmWallet()
try {
  wallet.unlock(Buffer.from(JSON.stringify(vector.container)), vector.inputs.passphraseUnicode)
  assert.deepEqual(identity, {
    ownerPublicKey: wallet.publicKey(),
    mlDsa65PublicKey: wallet.mlDsaPublicKey(),
    mlDsa65PublicKeyCommitment: wallet.mlDsaPublicKeyCommitment(),
  })
  // Same raw outer hash and deterministic proofs as tests/dregg_turn.rs.
  const message = Buffer.from('1ae001b17146f511069d887a18492399c2d83754a68965b7c2f054b12f2b9e67', 'hex')
  assert.equal(Buffer.from(wallet.sign(message)).toString('hex'),
    '8094408cb3bfe899321800384ab0a6db35a1a6942eaba2fb24b1cd0b83ca0bbc3c3654909c4c3c42914fc5515e2daf95f3e002c5ffe5a149fd8fa98127c4690c')
  assert.equal(createHash('sha256').update(wallet.signDreggPq(message)).digest('hex'),
    'a005fad065bde8f14e76ac1cda3f6433ef3eaa18c3b8605372f0526e6958e547')
  assert.equal(JSON.parse(file).schema, 'castalia.castaway-wallet.v1')
  const contents = JSON.parse(wallet.importWalletCastaway(Buffer.from(file)))
  assert.equal(contents.sections.identity.subject.memberKey, identity.ownerPublicKey)
  contents.sections.identity.subject.fields.displayName.value = 'WASM fixture'
  const raw = JSON.stringify(contents)
  const current = wallet.exportWalletCastaway(raw)
  const legacy = wallet.exportCastaway(raw, 'test data password', 3n)
  wallet.lock()
  assert.throws(() => wallet.sign(message))
  assert.throws(() => wallet.signDreggPq(message))
  wallet.create('other test password', 4n)
  assert.throws(() => wallet.importWalletCastaway(Buffer.from(current)))
  process.stdout.write(JSON.stringify({ current, legacy }))
} finally {
  wallet.lock()
  wallet.free()
}
