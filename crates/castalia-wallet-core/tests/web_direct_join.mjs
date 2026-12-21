// Exercise actual wasm-bindgen exports against disposable custody and archived
// public pins only. The independent Web checker validates both signature halves.
import assert from 'node:assert/strict'
import { randomBytes, createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

const [plain, feature, checker] = process.argv.slice(2)
async function load(dir, name) {
  const api = await import(pathToFileURL(join(dir, name + '.js')))
  api.initSync({ module: readFileSync(join(dir, name + '_bg.wasm')) })
  return api
}
const baseline = await load(plain, 'wallet')
const scoped = await load(feature, 'wallet')
const methods = ['prepareDirectJoin', 'cancelDirectJoin', 'approveDirectJoin']
const exportsOf = (api) => Object.getOwnPropertyNames(api.WebWalletCustody.prototype)
for (const name of methods) {
  assert(!exportsOf(baseline).includes(name))
  assert(exportsOf(scoped).includes(name), name)
}
assert.deepEqual(
  exportsOf(scoped)
    .filter((k) => !exportsOf(baseline).includes(k))
    .sort(),
  methods.sort(),
)
assert.deepEqual(Object.keys(scoped).sort(), Object.keys(baseline).sort())

const { check_request } = await load(checker, 'check')
const pins = readFileSync(join(process.env.DREGG_ROOT, 'ops/direct/pins-99b61e050dfc.json'))
assert.equal(
  createHash('sha256').update(pins).digest('hex'),
  '719d712eb55330676cf9a599713272b1205d90f9d8067f1f3cd16aaef4dea33f',
)
const trusted = 'http://127.0.0.1:48521'
globalThis.location = { origin: trusted }
const pwd = randomBytes(24).toString('hex')
const wallet = new scoped.WebWalletCustody()
const next = new scoped.WebWalletCustody()
const file = Buffer.from(wallet.create(pwd, 1n))
const terms = {
  nonce: 0,
  previous: null,
  ownerEd: wallet.publicKey(),
  ownerMlCommitment: wallet.mlDsaPublicKeyCommitment(),
}
const follow = {
  ...terms,
  nonce: 1,
  previous: '3a6a7b7ef1941b5f82acbe29075b8bd4ebe97c3ce5326a0693239a86dbd4fc1f',
}
const prepare = (w = wallet, t = terms) => JSON.parse(w.prepareDirectJoin(pins, JSON.stringify(t)))
const sign = (r, w = wallet) => JSON.parse(w.approveDirectJoin(r.token, r.summary.review_sha256))
const bad = (f) => assert.throws(f, (e) => e === 'direct_join_refused')
bad(() => prepare(next))
for (const change of [
  { fee: 0 },
  { context: 'other' },
  { transcript: '00' },
  { ownerEd: '00'.repeat(32) },
  { ownerMlCommitment: '00'.repeat(32) },
  { nonce: 2, previous: follow.previous },
  { nonce: 16, previous: follow.previous },
  { nonce: 1, previous: '00'.repeat(32) },
  { nonce: 0.5 },
  { nonce: 1 },
  { nonce: -1 },
  { previous: undefined },
  { previous: follow.previous },
  { nonce: 1, previous: '' },
  { nonce: 1, previous: follow.previous.toUpperCase() },
]) {
  bad(() => prepare(wallet, { ...terms, ...change }))
}
bad(() => wallet.prepareDirectJoin(pins, JSON.stringify(terms).replace('{', '{"nonce":0,')))
bad(() => wallet.prepareDirectJoin(pins, '[]'))
bad(() => wallet.prepareDirectJoin(pins, 'x'.repeat(2049)))
bad(() => wallet.prepareDirectJoin(Buffer.concat([pins, Buffer.from(' ')]), JSON.stringify(terms)))
globalThis.location.origin = 'https://other.invalid'
bad(() => prepare())
globalThis.location.origin = trusted
console.log(
  'Default API unchanged. Locked, unauthorized origin, wrong pins, owner and malformed terms refused.',
)

let r = prepare()
assert.deepEqual(Object.keys(r).sort(), ['expires', 'summary', 'token'])
assert.equal(r.summary.member_cost, 0)
assert.equal(r.summary.fee, 7383)
assert.equal(r.summary.recovery, 'none')
assert.equal(r.summary.last_valid_height, 1800)
assert.equal(r.summary.genesis, JSON.parse(pins).genesis)
assert.equal(r.summary.previous_receipt, null)
assert(r.expires * 1000 > Date.now() && r.expires * 1000 <= Date.now() + 120000)
wallet.cancelDirectJoin()
bad(() => sign(r))
r = prepare()
assert.throws(() => wallet.restoreFromRecoveryKey('invalid', pwd, 2n))
bad(() => sign(r))
r = prepare()
bad(() => wallet.approveDirectJoin(r.token, '00'.repeat(32)))
bad(() => sign(r))
r = prepare()
bad(() => prepare(wallet, { ...terms, nonce: 1 }))
bad(() => sign(r))
r = prepare()
const replacement = prepare(wallet, follow)
assert.notEqual(r.token, replacement.token)
bad(() => sign(r))
wallet.cancelDirectJoin()
r = prepare()
wallet.lock()
wallet.unlock(file, pwd)
bad(() => sign(r))
r = prepare()
assert.throws(() => wallet.unlock(file, 'wrong'))
bad(() => sign(r))
wallet.unlock(file, pwd)
r = prepare()
next.unlock(file, pwd)
bad(() => sign(r, next))
globalThis.location.origin = 'https://other.invalid'
bad(() => sign(r))
globalThis.location.origin = trusted
bad(() => sign(r))
r = prepare()
wallet.create(pwd, 2n)
bad(() => sign(r))
wallet.unlock(file, pwd)
r = prepare()
wallet.unlock(file, pwd)
bad(() => sign(r))
console.log(
  'Cancel, mismatched digest, replacement, lock, re-unlock, session and origin changes invalidate approval.',
)

const wall = Date.now
const monotonic = globalThis.performance.now.bind(globalThis.performance)
for (const delta of [-1000, 121000]) {
  r = prepare()
  Date.now = () => wall() + delta
  bad(() => sign(r))
  Date.now = wall
  bad(() => sign(r))
  r = prepare()
  Object.defineProperty(globalThis.performance, 'now', {
    value: () => monotonic() + delta,
    configurable: true,
  })
  bad(() => sign(r))
  delete globalThis.performance.now
  bad(() => sign(r))
}
// Expiry after the first check must suppress the complete signed response.
r = prepare()
let calls = 0
Date.now = () => wall() + (calls++ ? 121000 : 0)
bad(() => sign(r))
Date.now = wall
bad(() => sign(r))
console.log('Wall-clock and monotonic rollback, expiry and expiry during signing refused.')

for (const t of [terms, follow]) {
  const review = prepare(next, t)
  const signed = sign(review, next)
  bad(() => sign(review, next))
  const summary = JSON.parse(check_request(pins, t.nonce, JSON.stringify(signed)))
  assert.deepEqual(summary, review.summary)
  assert.equal(signed.owner.ed, terms.ownerEd)
  assert.equal(signed.owner.ml_commitment, terms.ownerMlCommitment)
  assert.equal(summary.nonce, t.nonce)
  assert.equal(summary.previous_receipt, t.previous)
  for (const part of ['ed', 'pq']) {
    const altered = structuredClone(signed)
    altered.approval[part] =
      (altered.approval[part][0] === '0' ? '1' : '0') + altered.approval[part].slice(1)
    assert.throws(() => check_request(pins, t.nonce, JSON.stringify(altered)))
  }
}
wallet.free()
next.free()
console.log(
  'Both nonces verified against independent Web codec including possession, both signatures, complete summary and memo. Replay refused.',
)
