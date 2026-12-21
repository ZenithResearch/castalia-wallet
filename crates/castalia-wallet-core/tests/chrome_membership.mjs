// Synthetic custody only. No network or real extension identity required.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { randomBytes } from 'node:crypto'
import { pathToFileURL } from 'node:url'
const [dir, fixture, verifier] = process.argv.slice(2)
const { WasmWallet, initSync } = await import(pathToFileURL(dir + '/wallet.js'))
initSync({ module: readFileSync(dir + '/wallet_bg.wasm') })
const w = new WasmWallet()
assert.equal(typeof w.directoryMember, 'function')
const pins = readFileSync(fixture + '/pins')
const history = JSON.parse(readFileSync(fixture + '/mixed.json'))
const origin = 'chrome-extension://abcdefghijklmnopabcdefghijklmnop'
globalThis.location = { origin }
const password = randomBytes(24).toString('hex')
const file = Buffer.from(w.create(password, 1n))
const member = w.directoryMember()
assert.match(member, /^[a-f0-9]{64}$/)
const { createSession } = await import('../../../apps/chrome-extension/src/halifax.ts')
const { verifier: loadVerifier } = await import('../../../apps/chrome-extension/src/halifax-runtime.ts')
const replay = new WebAssembly.Module(readFileSync(verifier))
function verify(candidate = null) {
  const wasm = new WebAssembly.Instance(replay).exports
  const input = Buffer.from(JSON.stringify({ ...history, candidate }))
  const copy = (b) => {
    const p = wasm.__wbindgen_export(b.length, 1)
    new Uint8Array(wasm.memory.buffer, p, b.length).set(b)
    return p
  }
  const out = wasm.__wbindgen_add_to_stack_pointer(-16)
  wasm.mixed_json(out, copy(pins), pins.length, copy(input), input.length)
  const [start, len] = new Uint32Array(wasm.memory.buffer, out, 2)
  return JSON.parse(Buffer.from(wasm.memory.buffer, start, len).toString())
}
const state = verify()
assert.equal(state.nonce, 8)
const terms = {
  nonce: state.nonce,
  previous: state.previous,
  ownerEd: w.publicKey(),
  ownerMlCommitment: w.mlDsaPublicKeyCommitment(),
}
const prepare = () => JSON.parse(w.prepareDirectJoin(pins, JSON.stringify(terms)))
const approve = (r) => JSON.parse(w.approveDirectJoin(r.token, r.summary.review_sha256))
let r = prepare()
w.lock()
w.unlock(file, password)
assert.throws(() => approve(r))
r = prepare()
globalThis.location.origin = origin.replace('abc', 'def')
assert.throws(() => approve(r))
globalThis.location.origin = origin
assert.throws(() => approve(r))
r = prepare()
const join = approve(r)
assert.throws(() => approve(r))
assert.equal(verify({ join, body: null, publication: null }).candidate.member, member)
const t = {
  nonce: 8,
  previous: state.previous,
  receipt: '11'.repeat(32),
  kind: 'project',
  revision: 1,
  predecessor: null,
  operation: 'publish',
  fields: { project: { title: 'Fixture', description: 'Offline only' } },
}
const project = () => JSON.parse(w.preparePublication(pins, JSON.stringify(t), ''))
const publish = (q) => JSON.parse(w.approvePublication(q.token, q.summary.review_sha256))
r = project()
w.cancelDirectJoin()
assert.throws(() => publish(r))
r = project()
const intent = publish(r)
assert.deepEqual(intent.body.fields, t.fields)
assert.equal(intent.publication.header.member, member)
assert.throws(() => publish(r))
assert.equal(verify(intent).ok, false) // The synthetic owner is not on this ledger.
// Exercise the actual worker verifier and signer through the session. The
// archived fixture has no settlement for a new request, so it must stay pending.
const store = new Map()
let submissions = 0
const session = createSession(
  {
    core: w,
    pins,
    replay: loadVerifier(readFileSync(verifier)),
    serial: (f) => f(),
    check() {},
    guard: async () => ({ profile: '', fields: {}, revision: 0, snapshot: null }),
    get: async (k) => store.get(k),
    set: async (k, v) => {
      store.set(k, v)
    },
    request: async (path, grant, signal, body) => {
      if (grant === 'a'.repeat(43)) return { grant: 'b'.repeat(43) }
      if (path === 'registrations') {
        submissions++
        assert.equal(body.member, member)
        assert.equal(verify(body.intent).candidate.id, body.id)
      }
      return {
        history,
        pending: null,
        checkpoint: state.root,
        expires: Math.floor(Date.now() / 1000) + 100,
      }
    },
  },
  new AbortController().signal,
)
const view = await session({ op: 'connect', grant: 'a'.repeat(43), member })
assert.equal(view.nonce, 8)
const review = await session({ op: 'review', kind: 'join', backup: true })
assert.equal(review.summary.member, member)
const pending = await session({ op: 'approve', digest: review.summary.review_sha256 })
assert.equal(pending.pending, true)
assert.equal(submissions, 1)
await assert.rejects(session({ op: 'review', kind: 'join', backup: true }))
w.lock()
assert.throws(() => w.directoryMember())
console.log(
  'Chrome origin, session invalidation, v2 candidate, separate publication and replay checks passed',
)
