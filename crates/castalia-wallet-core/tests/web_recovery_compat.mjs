// Offline compatibility test. All custody material is ephemeral and stays in this process.
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { blake3 } from '@noble/hashes/blake3.js'

const [dir, fixture, heldJs, heldWasm] = process.argv.slice(2)
const sha = bytes => createHash('sha256').update(bytes).digest('hex')
const pins = readFileSync(fixture)
assert.equal(sha(pins), 'e023b3b4b83f73dcf7ad7b35c98e3bea1606e9e38fdcc9bba97c0e0c4d9d3174')
globalThis.location = { origin: 'http://127.0.0.1:4173' }
let externalCalls = 0
function blocked() {
  externalCalls++
  throw Error('unexpected host access')
}
globalThis.fetch = blocked
for (const name of ['localStorage', 'sessionStorage', 'indexedDB', 'caches']) {
  Object.defineProperty(globalThis, name, { get: blocked })
}

async function load(name, js = join(dir, name, 'wallet.js'), wasm = join(dir, name, 'wallet_bg.wasm')) {
  const api = await import(pathToFileURL(js))
  const module = readFileSync(wasm)
  api.initSync({ module })
  console.log(name, sha(module))
  return new api.WebWalletCustody()
}
const ordinary = await load('ordinary')
const trial = await load('pinned-trial')
const durable = await load('durable')
const readers = [ordinary, trial, durable]
if (heldJs || heldWasm) {
  assert(heldJs && heldWasm)
  readers.push(await load('held', heldJs, heldWasm))
}

const hex = bytes => Buffer.from(bytes).toString('hex')
const derive = (domain, ...parts) => blake3(Buffer.concat(parts), { context: Buffer.from(domain) })
function identity(w) {
  const ed = Buffer.from(w.publicKey(), 'hex')
  const pq = Buffer.from(w.mlDsaPublicKey(), 'base64url')
  assert.equal(ed.length, 32)
  assert.equal(pq.length, 1952)
  const length = Buffer.alloc(4)
  length.writeUInt32LE(pq.length)
  const pair = derive('dregg-hybrid-id-v1', ed, length, pq)
  const member = derive('castalia-membership-id-v1', pair)
  const token = derive('castalia-membership-token-v0', member)
  const cell = hex(derive('dregg-cell-id-v1', ed, token))
  const account = hex(derive('dregg-cell-id-v1', ed, blake3(Buffer.from('default'))))
  assert.notEqual(account, cell)
  const commitment = w.mlDsaPublicKeyCommitment()
  assert.notEqual(hex(pair), commitment)
  return { ed: hex(ed), pq: hex(pq), commitment, pair: hex(pair), member: hex(member),
    cell, account, chains: JSON.parse(w.chainAccounts()) }
}

const password = () => hex(randomBytes(32))
const original = password(), changed = password(), portable = password()
const saved = Buffer.from(ordinary.create(original, 1n))
const root = ordinary.recoveryKey()
const expected = identity(ordinary)
const fields = Object.fromEntries(['displayName', 'givenName', 'familyName', 'headline', 'biography',
  'website', 'orcid'].map(k => [k, { value: '', disclosure: 'private' }]))
const profile = { schema: 'zenith.identity-section.v1', version: 1, updatedAt: 1,
  subject: { type: 'Person', memberKey: expected.ed, fields, roles: [], affiliations: [], journals: [] } }
const sections = { identity: profile, chainAccounts: expected.chains }
const descriptors = { schema: 'castalia.wallet-identities.v1', version: 1,
  ownerMemberKey: expected.ed, authority: 'descriptor-only', accounts: [] }
const backups = [1, 2].map(version => {
  const data = { schema: 'castalia.castaway-contents.v' + version, version,
    sections: version === 1 ? sections : { ...sections, walletIdentities: descriptors } }
  const raw = JSON.stringify(data)
  return { data, portableFile: Buffer.from(ordinary.exportCastaway(raw, portable, 2n)),
    boundFile: Buffer.from(ordinary.exportWalletCastaway(raw)) }
})
// Only a synthetic private record. No membership credential is issued or inferred.
const record = JSON.stringify({ schema: 'test.receipt', member: expected.member, cell: expected.cell })
const sealed = Buffer.from(ordinary.sealIdentitySection(record))
const files = ordinary.sealFilesBackup(Buffer.from(record))
const snapshots = [saved, sealed, files, ...backups.flatMap(b => [b.portableFile, b.boundFile])]
const before = snapshots.map(sha)
ordinary.lock()

function prepare(w, kind) {
  if (kind === 'join') {
    return JSON.parse(w.prepareDirectJoin(pins, JSON.stringify({ nonce: 0, previous: null,
      ownerEd: expected.ed, ownerMlCommitment: expected.commitment })))
  }
  return JSON.parse(w.preparePublication(pins, JSON.stringify({ nonce: 1, previous: '12'.repeat(32),
    receipt: '13'.repeat(32), kind: 'project', revision: 1, predecessor: null, operation: 'publish',
    fields: { project: { title: 'Synthetic', description: 'Local fixture only' } } }), ''))
}
function refused(w, kind, { token, summary }) {
  const method = kind === 'join' ? 'approveDirectJoin' : 'approvePublication'
  assert.match(token, /.+/)
  assert.match(summary.review_sha256, /^[0-9a-f]{64}$/)
  assert.throws(() => w[method](token, summary.review_sha256), error => error === 'direct_join_refused')
}
function check(w) {
  assert.deepEqual(identity(w), expected)
  assert(w.recoveryKey() === root)
  assert.deepEqual(JSON.parse(w.openIdentitySection(sealed)), JSON.parse(record))
  assert(Buffer.from(w.openFilesBackup(files)).equals(Buffer.from(record)))
  if (w === durable || w === trial) {
    assert.equal(w.directoryMember(), expected.member)
    for (const kind of ['join', 'publication']) {
      const review = prepare(w, kind)
      const ids = review.summary.header ?? review.summary
      assert.equal(ids.member, expected.member)
      assert.equal(ids.cell, expected.cell)
      w.cancelDirectJoin()
      refused(w, kind, review)
    }
  }
}

durable.unlock(saved, original)
const exported = Buffer.from(durable.exportRandomized(changed))
durable.lock()
const recovered = Buffer.from(durable.restoreFromRecoveryKey(root, changed, 42n))
check(durable)
durable.lock()
assert(!exported.equals(recovered))
let reopens = 0
for (const w of readers) {
  for (const [data, pass] of [[saved, original], [exported, changed], [recovered, changed]]) {
    const digest = sha(data)
    w.unlock(data, pass)
    check(w)
    reopens++
    assert.equal(sha(data), digest)
    for (const { portableFile, boundFile, data } of backups) {
      assert.deepEqual(JSON.parse(w.importCastaway(portableFile, portable)), data)
      assert.deepEqual(JSON.parse(w.importWalletCastaway(boundFile)), data)
    }
    w.lock()
    assert.throws(() => w.publicKey())
    assert.throws(() => w.openIdentitySection(sealed))
  }
}

// Reopen files produced by the older clients as well, including the actual fallback when supplied.
for (const writer of readers.filter(w => w !== durable)) {
  writer.unlock(recovered, changed)
  const fromClient = Buffer.from(writer.exportRandomized(original))
  writer.lock()
  durable.unlock(fromClient, original)
  check(durable)
  reopens++
  durable.lock()
}

assert.throws(() => durable.unlock(recovered, original))
assert.throws(() => durable.unlock(saved.subarray(1), original))
assert.throws(() => durable.restoreFromRecoveryKey(root + 'X', changed, 43n))
assert.throws(() => durable.publicKey())
const other = Buffer.from(durable.create(changed, 44n))
assert.notEqual(durable.directoryMember(), expected.member)
assert.throws(() => durable.openIdentitySection(sealed))
assert.throws(() => durable.openFilesBackup(files))
for (const { portableFile, boundFile } of backups) {
  assert.throws(() => durable.importCastaway(portableFile, portable))
  assert.throws(() => durable.importWalletCastaway(boundFile))
}
for (const kind of ['join', 'publication']) {
  for (const replace of [
    () => durable.lock(),
    () => durable.unlock(other, changed),
    () => durable.restoreFromRecoveryKey(root, changed, 45n),
    () => assert.throws(() => durable.unlock(saved, changed)),
  ]) {
    durable.unlock(saved, original)
    const review = prepare(durable, kind)
    replace()
    refused(durable, kind, review)
  }
}
durable.unlock(saved, original)
check(durable)
for (const w of readers) {
  w.lock()
  w.free()
}
assert.deepEqual(snapshots.map(sha), before)
assert.equal(externalCalls, 0)
console.log('Passed', reopens, 'custody reopens, same-root restore and review cancellation')
