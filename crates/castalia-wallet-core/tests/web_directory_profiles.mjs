// Offline only. Called by web_directory_profiles.rs with the public Model B fixture.
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

const [dir, file] = process.argv.slice(2)
const pins = readFileSync(file)
assert.equal(createHash('sha256').update(pins).digest('hex'),
  'e023b3b4b83f73dcf7ad7b35c98e3bea1606e9e38fdcc9bba97c0e0c4d9d3174')
const origin = 'http://127.0.0.1:4173'
globalThis.location = { origin }
async function load(name) {
  const base = join(dir, name, 'wallet')
  const api = await import(pathToFileURL(base + '.js'))
  api.initSync({ module: readFileSync(base + '_bg.wasm') })
  return new api.WebWalletCustody()
}
const durable = await load('durable')
const trial = await load('trial')
const methods = w => Object.getOwnPropertyNames(Object.getPrototypeOf(w)).sort()
assert.deepEqual(methods(durable), methods(trial))
const password = randomBytes(32).toString('hex')
const encrypted = Buffer.from(durable.create(password, 1n))
trial.unlock(encrypted, password)
assert.equal(durable.directoryMember(), trial.directoryMember())

const previous = '12'.repeat(32)
const terms = n => ({
  nonce: n, previous: n === 0 ? null : previous,
  ownerEd: durable.publicKey(), ownerMlCommitment: durable.mlDsaPublicKeyCommitment(),
})
const publication = n => ({
  nonce: n, previous, receipt: '13'.repeat(32), kind: 'project',
  revision: 1, predecessor: null, operation: 'publish',
  fields: {project: {title: 'Synthetic', description: 'Local fixture only'}},
})
const prepare = (w, t, p = pins) => JSON.parse(w.prepareDirectJoin(p, JSON.stringify(t)))
const disclose = (w, t, p = pins) => JSON.parse(w.preparePublication(p, JSON.stringify(t), ''))
const approve = (w, r) => JSON.parse(w.approveDirectJoin(r.token, r.summary.review_sha256))
const publish = (w, r) => JSON.parse(w.approvePublication(r.token, r.summary.review_sha256))
const refuse = fn => assert.throws(fn, e => e === 'direct_join_refused')
const max = 0xffff_ffff
for (const nonce of [-1, 0.5, '16', null, max + 1, Number.MAX_SAFE_INTEGER]) {
  refuse(() => prepare(durable, terms(nonce)))
  refuse(() => disclose(durable, publication(nonce)))
}
for (const bad of [null, undefined, '', '00'.repeat(32), 'AA'.repeat(32), 'ab'.repeat(31), 'ab'.repeat(33)]) {
  refuse(() => prepare(durable, {...terms(16), previous: bad}))
  refuse(() => disclose(durable, {...publication(16), previous: bad}))
}
refuse(() => prepare(durable, {...terms(0), previous}))
refuse(() => disclose(durable, {...publication(0), previous: null}))
refuse(() => prepare(durable, {...terms(16), last_valid_height: 9000}))
refuse(() => prepare(durable, {...terms(16), context: 'castalia/direct-join-test/trial-2'}))
refuse(() => disclose(durable, {...publication(16), schema: 'castalia.directory-object.v2'}))
refuse(() => disclose(durable, {...publication(16), audience: 'public'}))
const altered = Buffer.concat([pins, Buffer.from(' ')])
refuse(() => prepare(durable, terms(16), altered))
refuse(() => disclose(durable, publication(16), altered))
for (const nonce of [16, 17, 127, 128, max]) {
  refuse(() => prepare(trial, terms(nonce)))
  refuse(() => disclose(trial, publication(nonce)))
}

let r = prepare(durable, terms(16))
durable.cancelDirectJoin()
refuse(() => approve(durable, r))
r = prepare(durable, terms(17))
durable.lock()
durable.unlock(encrypted, password)
refuse(() => approve(durable, r))
r = prepare(durable, terms(128))
globalThis.location.origin = 'https://untrusted.invalid'
refuse(() => approve(durable, r))
globalThis.location.origin = origin
refuse(() => approve(durable, r))
r = disclose(durable, publication(16))
refuse(() => durable.approvePublication(r.token, '00'.repeat(32)))
refuse(() => publish(durable, r))

let cell, object
const vectors = []
for (const [w, nonces] of [[trial, [0, 1, 15]], [durable, [0, 1, 15, 16, 17, 127, 128, max]]]) {
  for (const nonce of nonces) {
    const review = prepare(w, terms(nonce))
    const {summary} = review
    assert.equal(summary.nonce, nonce)
    assert.equal(summary.last_valid_height, 1800 + (w === durable ? nonce : 0))
    assert.equal(summary.previous_receipt, terms(nonce).previous)
    const request = approve(w, review)
    refuse(() => approve(w, review))
    cell ??= request.cell
    assert.equal(request.cell, cell)
    assert.equal(request.member, durable.directoryMember())
    const vector = {durable: w === durable, nonce, summary, request}
    if (nonce !== 0) {
      const view = disclose(w, publication(nonce))
      const intent = publish(w, view)
      refuse(() => publish(w, view))
      assert.deepEqual(view.summary.header, intent.publication.header)
      assert.deepEqual(intent.body.fields, publication(nonce).fields)
      object ??= view.summary.header.object
      assert.equal(view.summary.header.object, object)
      vector.intent = intent
      vector.digest = view.summary.review_sha256
    }
    vectors.push(vector)
  }
  w.lock()
}
// Public test outputs only, returned directly to the local Rust test.
process.stdout.write(JSON.stringify(vectors))
