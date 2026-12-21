import { test } from 'node:test'
import assert from 'node:assert/strict'
import { channel, createSession, nodeRequest, validSender } from '../src/halifax.js'
import { installHalifaxPorts } from '../src/halifax-runtime.js'
import { createCustodyStateManager } from '../src/state/custody-state.js'

// Node 20 supports Promise construction but lacks Promise.withResolvers.
function deferred<T>() {
  let resolve!: (value: T | PromiseLike<T>) => void
  const promise = new Promise<T>((complete) => {
    resolve = complete
  })
  return { promise, resolve }
}

const id = 'ab'.repeat(32),
  receipt = 'da'.repeat(32),
  key = 'dc'.repeat(32)
const grant = 'a'.repeat(43),
  ownerGrant = 'b'.repeat(43)
const root = 'ad'.repeat(32)
const pins = new TextEncoder().encode(JSON.stringify({ genesis: key, kalpis: { id: key } }))
function fixture(db: Record<string, any> = {}) {
  let height = 0,
    epoch = 0,
    signs = 0,
    fail = false,
    bad = false,
    touched = false
  const requests: string[] = []
  let members: { member: string; objects: Record<string, unknown> }[] | undefined
  const records = () => members ?? (height ? [{ member: key, cell: key, objects: {}, height: 1, receipt }] : [])
  const receiptAt = (i: number) => i === 0 ? receipt : String(i).padStart(64, 'c')
  const previous = () => height ? receiptAt(height - 1) : null
  let preparations = 0
  const core = {
    directoryMember: () => key,
    publicKey: () => key,
    mlDsaPublicKeyCommitment: () => id,
    cancelDirectJoin() {},
    preparePublication(_: unknown, raw: string) {
      preparations++
      const { fields, ...terms } = JSON.parse(raw)
      return JSON.stringify({
        token: 'only-in-worker',
        expires: Math.floor(Date.now() / 1000) + 110,
        summary: {
          fields,
          header: { ...terms, member: key, genesis: key, payer: key, fee: 3606 },
          review_sha256: id,
        },
      })
    },
    approvePublication(token: string, digest: string) {
      assert.equal(token, 'only-in-worker')
      assert.equal(digest, id)
      signs++
      return JSON.stringify({ publication: {}, join: null, body: {} })
    },
    prepareDirectJoin() {
      preparations++
      return JSON.stringify({
        token: 'only-in-worker',
        expires: Math.floor(Date.now() / 1000) + 110,
        summary: {
          member: key,
          genesis: key,
          payer: key,
          nonce: height,
          previous_receipt: previous(),
          review_sha256: key,
          fee: 7383,
        },
      })
    },
    approveDirectJoin(t: string, d: string) {
      assert.equal(t, 'only-in-worker')
      assert.equal(d, key)
      signs++
      return JSON.stringify({ member: key, review_sha256: key })
    },
  }
  const deps: any = {
    pins,
    core,
    check: () => {
      if (epoch) throw Error()
    },
    guard: async () => {
      touched = true
      return {
        profile: '',
        revision: 1,
        snapshot: null,
        fields: { displayName: 'Saved name', headline: 'Private headline' },
      }
    },
    serial: (fn: any) => fn(),
    get: async (k: string) => db[k],
    set: async (k: string, v: any) => {
      db[k] = v
    },
    replay: (_: unknown, bytes: Uint8Array) => {
      const h = JSON.parse(new TextDecoder().decode(bytes))
      return {
        ok: !bad,
        root: previous() ?? root,
        nonce: height,
        ids: Array.from({ length: height }, (_, i) => i === 0 ? id : String(i).padStart(64, '0')),
        receipts: Array.from({ length: height }, (_, i) => receiptAt(i)),
        previous: previous(),
        records: records(),
        candidate: h.candidate ? { member: key, id } : null,
      }
    },
    request: async (path: string, g: string, _signal: any, body?: any) => {
      requests.push(path)
      if (path === 'membership/status' && g === grant) return { grant: ownerGrant }
      if (path !== 'directory') assert.equal(g, ownerGrant)
      if (path === 'registrations' || path === 'publications') {
        assert.equal(body.id, id)
        if (fail) throw Error('lost')
        height = 1
      }
      return {
        checkpoint: previous() ?? root,
        history: { opening: {}, turns: Array(height).fill({}), candidate: null },
        pending: null,
        expires: Math.floor(Date.now() / 1000) + 100,
      }
    },
  }
  const session = () => createSession(deps, new AbortController().signal)
  return {
    session,
    deps,
    requests,
    db,
    signs: () => signs,
    preparations: () => preparations,
    checkpoint(nonce: number, records: NonNullable<typeof members>) {
      height = nonce
      members = records
    },
    touched: () => touched,
    lock() {
      epoch++
    },
    lose() {
      fail = true
    },
    settle() {
      height = 1
    },
    rollback() {
      height = 0
    },
    tamper() {
      bad = true
    },
  }
}
const connect = { op: 'connect', grant, member: key },
  review = { op: 'review', kind: 'join', backup: true },
  approve = { op: 'approve', digest: key }
const activeItem = { active: true, revision: 1, head: id }
const withdrawn = { active: false, revision: 2, head: receipt }
const other = { member: id, objects: { headline: activeItem, displayName: withdrawn } }
const mine = {
  member: key,
  receipt,
  objects: { displayName: activeItem, project: withdrawn, relationship: activeItem },
}
const nameReview = { op: 'review', kind: 'displayName' }
const projectReview = { op: 'review', kind: 'project', value: { title: 'Lab', description: 'Offline' } }
const relationshipWithdrawal = { op: 'review', kind: 'relationship', withdraw: true }

test('Join needs one free turn after reserving other members’ active items', async () => {
  const f = fixture(), s = f.session()
  f.checkpoint(14, [other])
  await s(connect)
  assert.equal((await s(review)).summary.nonce, 14)
  f.checkpoint(15, [other])
  await assert.rejects(s(review))
  assert.equal(f.preparations(), 1)
  assert.equal(f.signs(), 0)
})

test('a hidden relationship and other members count, withdrawn objects do not', async () => {
  // Three active objects. Turn 11 leaves two unreserved, turn 12 leaves one.
  const f = fixture(), s = f.session()
  f.checkpoint(11, [mine, other])
  await s(connect)
  const fresh = { op: 'review', kind: 'headline' }
  assert.equal((await s(fresh)).summary.header.operation, 'publish')
  const again = (await s(projectReview)).summary.header
  assert.equal(again.operation, 'publish')
  assert.equal(again.revision, 3)
  assert.equal(again.predecessor, receipt)
  f.checkpoint(12, [mine, other])
  await assert.rejects(s(fresh))
  await assert.rejects(s(projectReview))
  assert.equal((await s(nameReview)).summary.header.operation, 'replace')
  f.checkpoint(13, [mine, other])
  await assert.rejects(s(nameReview))
  assert.equal(f.preparations(), 3)
  assert.equal(f.signs(), 0)
})

test('legacy shortages allow active withdrawals through turn 15, including a hidden relationship', async () => {
  const f = fixture(), s = f.session()
  f.checkpoint(15, [mine, other])
  await s(connect)
  const result = await s(relationshipWithdrawal)
  assert.equal(result.summary.header.operation, 'withdraw')
  assert.equal(result.summary.fields, null)
  await assert.rejects(s({ ...projectReview, withdraw: true }))
  await assert.rejects(s(nameReview))
  f.checkpoint(16, [mine, other])
  await assert.rejects(s(relationshipWithdrawal))
  const full = await s({ op: 'refresh' })
  assert.equal(full.nonce, 16)
  assert.equal(full.records[0].receipt, receipt)
  assert.equal(f.preparations(), 1)
})

test('fresh admission terms can remove capacity before the first review', async () => {
  const f = fixture(), s = f.session()
  f.checkpoint(11, [mine, other])
  assert.equal((await s(connect)).nonce, 11)
  f.checkpoint(12, [mine, other])
  await assert.rejects(s(projectReview))
  assert.equal(f.preparations(), 0)
  assert.equal(f.signs(), 0)
  assert.deepEqual(f.requests, ['membership/status', 'membership/status', 'admission/terms'])
})

test('viewer needs no custody and cannot prepare or submit', async () => {
  const f = fixture(),
    s = f.session()
  await s({ op: 'view', grant })
  await assert.rejects(s(review))
  assert.equal(f.touched(), false)
  assert.deepEqual(f.requests, ['directory'])
})
test('fresh approval only, cancel, backup, changed root and lock stop signatures', async () => {
  for (const event of ['cancel', 'lock', 'tip', 'digest', 'proof', 'backup']) {
    const f = fixture(),
      s = f.session()
    await s(connect)
    if (event === 'backup') {
      await assert.rejects(s({ ...review, backup: false }))
      continue
    }
    const r = await s(review)
    assert(!JSON.stringify(r).includes('only-in-worker'))
    if (event === 'cancel') await s({ op: 'cancel' })
    if (event === 'lock') f.lock()
    if (event === 'tip') f.settle()
    if (event === 'proof') f.tamper()
    await assert.rejects(s(event === 'digest' ? { ...approve, digest: id } : approve))
    await assert.rejects(s(approve))
    assert.equal(f.signs(), 0)
  }
})
test('lost reply persists no bearer, reconciles after restart and rejects rollback', async () => {
  const f = fixture(),
    s = f.session()
  await s(connect)
  await s(review)
  f.lose()
  await assert.rejects(s(approve))
  assert.equal(f.signs(), 1)
  assert(!JSON.stringify(f.db).includes(ownerGrant))
  const reopened = f.session()
  assert.equal((await reopened(connect)).pending, true)
  await assert.rejects(reopened(review))
  f.settle()
  const ok = await reopened({ op: 'refresh' })
  assert.equal(ok.records[0].receipt, receipt)
  assert(f.requests.includes('registrations/receipt'))
  assert.equal(f.requests.filter((p) => p === 'registrations').length, 1)
  f.rollback()
  await assert.rejects(reopened({ op: 'refresh' }))
})
const networkKey = channel + '.' + key
const pendingKey = networkKey + '.' + key
const winner = '11'.repeat(32)

async function interrupted(publication = false) {
  const f = fixture()
  // Model other transactions at every occupied turn, with a distinct candidate ID.
  const replay = f.deps.replay
  f.deps.replay = (...args: any[]) => {
    const state = replay(...args)
    if (state.nonce) state.ids[0] = winner
    return state
  }
  if (publication) f.checkpoint(2, [mine])
  const s = f.session()
  await s(connect)
  await s(publication ? nameReview : review)
  f.lose()
  await assert.rejects(s(publication ? { op: 'approve', digest: id } : approve), /lost/)
  assert.equal(f.signs(), 1)
  assert.equal(f.db[pendingKey].id, id)
  return f
}

test('a losing Join is resolved after restart only by the verified winner, with no resubmission', async () => {
  const f = await interrupted()
  const marker = f.db[pendingKey]
  assert.deepEqual(Object.keys(marker).sort(), ['id', 'nonce', 'path', 'prefixHash'])
  assert.equal(marker.nonce, 0)
  assert.match(marker.prefixHash, /^[0-9a-f]{64}$/)
  const s = f.session()
  assert.equal((await s(connect)).pending, true)
  assert.deepEqual(f.db[pendingKey], marker)
  f.checkpoint(1, [other])
  const result = await s({ op: 'refresh' })
  assert.equal(result.conflict, true)
  assert.equal(result.pending, false)
  assert.equal(f.db[pendingKey], null)
  assert.equal(f.requests.at(-1), 'registrations/receipt')
  await assert.rejects(s(approve))
  assert.equal(f.preparations(), 1)
  assert.equal((await s(review)).summary.nonce, 1)
  assert.equal(f.signs(), 1)
  assert.equal(f.requests.filter((p) => p === 'registrations').length, 1)
})

test('publication can lose several turns back, but only after the server queue clears', async () => {
  const f = await interrupted(true)
  const marker = f.db[pendingKey]
  assert.equal(marker.nonce, 2)
  f.checkpoint(5, [mine, other])
  const request = f.deps.request
  f.deps.request = async (...args: any[]) => ({ ...(await request(...args)), pending: winner })
  const s = f.session()
  assert.equal((await s(connect)).pending, true)
  assert.deepEqual(f.db[pendingKey], marker)
  f.deps.request = request
  const result = await s({ op: 'refresh' })
  assert.equal(result.conflict, true)
  assert.equal(result.pending, false)
  assert.equal(f.requests.at(-1), 'publications/receipt')
  assert.equal(f.db[pendingKey], null)
  assert.equal(f.signs(), 1)
  assert.equal(f.requests.filter((p) => p === 'publications').length, 1)
})

test('malformed, divergent and unverified histories cannot clear a pending publication', async () => {
  for (const fault of ['fork', 'invalid', 'missing ID', 'tampered marker', 'missing pending', 'wrong turn']) {
    const f = await interrupted(true)
    f.checkpoint(4, [mine, other])
    const replay = f.deps.replay
    f.deps.replay = (...args: any[]) => {
      const state = replay(...args)
      if (fault === 'fork') state.receipts[0] = root
      if (fault === 'invalid') state.ok = false
      if (fault === 'missing ID') state.ids[2] = null
      if (fault === 'wrong turn') state.ids[3] = id
      return state
    }
    if (fault === 'tampered marker') f.db[pendingKey].prefixHash = root
    if (fault === 'missing pending') {
      const request = f.deps.request
      f.deps.request = async (...args: any[]) => ({ ...(await request(...args)), pending: undefined })
    }
    const original = structuredClone(f.db[pendingKey])
    await assert.rejects(f.session()(connect), fault)
    assert.deepEqual(f.db[pendingKey], original, fault)
    assert.equal(f.signs(), 1)
  }
})

test('a publication confirmed at its signed position refreshes the Directory after restart', async () => {
  const f = await interrupted(true)
  f.checkpoint(4, [mine, other])
  const replay = f.deps.replay
  f.deps.replay = (...args: any[]) => {
    const state = replay(...args)
    state.ids[2] = id
    return state
  }
  const result = await f.session()(connect)
  assert(!result.conflict)
  assert.equal(result.pending, false)
  assert.equal(f.db[pendingKey], null)
  assert.deepEqual(f.requests.slice(-2), ['publications/receipt', 'directory'])
  assert.equal(f.signs(), 1)
})

test('a copied marker is bound to both its pinned genesis and its member', async () => {
  for (const scope of ['network', 'member']) {
    const f = await interrupted()
    const genesis = scope === 'network' ? root : key
    const member = scope === 'member' ? receipt : key
    f.deps.pins = new TextEncoder().encode(JSON.stringify({ genesis, kalpis: { id: key } }))
    f.deps.core.directoryMember = () => member
    const copied = channel + '.' + genesis + '.' + member
    f.db[copied] = structuredClone(f.db[pendingKey])
    f.checkpoint(1, [other])
    await assert.rejects(f.session()({ ...connect, member }))
    assert.deepEqual(f.db[copied], f.db[pendingKey])
  }
})

test('unsigned conflict claims cannot resolve an unchanged history, even after a viewer refresh', async () => {
  const f = await interrupted()
  const original = structuredClone(f.db[pendingKey])
  const request = f.deps.request
  f.deps.request = async (...args: any[]) => ({
    ...(await request(...args)), conflict: true, winner, nonce: 1, pending: null,
  })
  const result = await f.session()(connect)
  assert.equal(result.pending, true)
  assert(!result.conflict)
  f.checkpoint(1, [other])
  const viewer = await f.session()({ op: 'view', grant })
  assert(!viewer.conflict)
  assert.deepEqual(f.db[pendingKey], original)
  assert.equal((await f.session()(connect)).conflict, true)
})

test('legacy markers require their exact ID even after the history advances', async () => {
  const f = fixture()
  const legacy = { id, path: 'registrations' }
  f.db[pendingKey] = legacy
  f.checkpoint(1, [other])
  const replay = f.deps.replay
  f.deps.replay = (...args: any[]) => {
    const state = replay(...args)
    state.ids[0] = winner
    if (state.nonce === 2) state.ids[1] = id
    return state
  }
  const s = f.session()
  assert.equal((await s(connect)).pending, true)
  assert.deepEqual(f.db[pendingKey], legacy)
  f.checkpoint(2, [other, mine])
  const result = await s({ op: 'refresh' })
  assert.equal(result.pending, false)
  assert(!result.conflict)
  assert.equal(f.db[pendingKey], null)
  assert.equal(f.requests.at(-1), 'directory')
})

test('a delayed receipt response cannot clear a different pending request', async () => {
  const f = await interrupted()
  const s = f.session()
  await s(connect)
  f.checkpoint(1, [other])
  const request = f.deps.request
  const started = deferred<void>(), resume = deferred<void>()
  f.deps.request = async (...args: any[]) => {
    const reply = await request(...args)
    started.resolve()
    await resume.promise
    return reply
  }
  const reading = s({ op: 'refresh' })
  await started.promise
  const replacement = { id: winner, path: 'registrations' }
  f.db[pendingKey] = replacement
  resume.resolve()
  await assert.rejects(reading)
  assert.deepEqual(f.db[pendingKey], replacement)
})

test('confirmation verifies settlement and refreshes directly', async () => {
  const f = fixture(),
    s = f.session()
  await s(connect)
  await s(review)
  assert.equal((await s(approve)).records[0].member, key)
  assert.deepEqual(f.requests.slice(-3), ['membership/status', 'registrations', 'directory'])
})
test('Chrome Directory posts exactly {} with either grant and leaves Origin to the browser', async () => {
  const signal = new AbortController().signal
  const sent: Request[] = []
  const send: typeof fetch = async (url, options) => {
    sent.push(new Request(url, options))
    return Response.json({ ok: true })
  }
  for (const code of [grant, ownerGrant]) {
    assert.deepEqual(await nodeRequest('directory', code, signal, undefined, send), { ok: true })
    const request = sent.at(-1)!
    assert.equal(request.url, 'https://node.castalia.zenith-research.ca/v2/directory')
    assert.equal(request.method, 'POST')
    assert.equal(await request.text(), '{}')
    assert.equal(request.headers.get('content-type'), 'application/json')
    assert.equal(request.headers.get('authorization'), 'Bearer ' + code)
    assert.equal(request.headers.has('origin'), false)
    assert.equal(request.credentials, 'omit')
    assert.equal(request.redirect, 'error')
    assert.equal(request.cache, 'no-store')
    assert.equal(request.referrerPolicy, 'no-referrer')
  }
  await assert.rejects(nodeRequest('directory', grant, signal, { member: key }, send))
  await assert.rejects(nodeRequest('membership/status', ownerGrant, signal, undefined, send))
  assert.equal(sent.length, 2)
  await nodeRequest('membership/status', ownerGrant, signal, { member: key }, send)
  assert.equal(sent[2].method, 'POST')
  assert.equal(await sent[2].text(), JSON.stringify({ member: key }))
})

test('extension pages only and no redirects, cookies or proxy', async () => {
  const sender = { id: 'app', origin: 'chrome-extension://app', url: 'chrome-extension://app/src/halifax.html', frameId: 0 }
  assert(validSender(sender, 'app'))
  for (const change of [
    { id: 'other' },
    { url: 'https://castalia.zenith-research.ca/my-castalia' },
    { frameId: 2 },
  ])
    assert(!validSender({ ...sender, ...change }, 'app'))
  for (const body of ['{"ok":true,"ok":true}', '{ "ok":true}', 'x'.repeat(3100001)]) {
    const fake = async (url: string, o: any) => {
      assert.equal(url, 'https://node.castalia.zenith-research.ca/v2/directory')
      assert.equal(o.credentials, 'omit')
      assert.equal(o.redirect, 'error')
      assert.equal(o.cache, 'no-store')
      return new Response(body, { headers: { 'Content-Type': 'application/json' } })
    }
    await assert.rejects(
      nodeRequest('directory', grant, new AbortController().signal, undefined, fake as typeof fetch),
    )
  }
})
test('confirm exact local member before binding a one-member invitation', async () => {
  const f = fixture(),
    s = f.session()
  assert.deepEqual(await s({ op: 'identify' }), { identity: key })
  await assert.rejects(s({ ...connect, member: id }))
  assert.deepEqual(f.requests, [])
})
test('one saved field per review, separate from Join and unrelated private fields', async () => {
  const f = fixture(),
    s = f.session()
  f.settle()
  await s(connect)
  await assert.rejects(s(review))
  const r = await s({ op: 'review', kind: 'displayName', value: 'Override' })
  assert.deepEqual(r.summary.fields, { displayName: 'Saved name' })
  assert(!JSON.stringify(r).includes('Private headline'))
  assert.equal(r.summary.header.operation, 'publish')
  await assert.rejects(s(approve))
  await assert.rejects(
    s({ op: 'review', kind: 'relationship', value: { project: id, member: key, role: 'Editor' } }),
  )
  await assert.rejects(s({ op: 'review', kind: 'headline', withdraw: true }))
  assert.equal(f.signs(), 0)
})

function workerFixture(
  permission = Promise.resolve(true),
  sender: Record<string, unknown> = {},
  db: Record<string, unknown> = {},
) {
  const f = fixture(db)
  const checked: unknown[] = []
  const { core, guard, serial, replay, request } = f.deps
  let epoch = 0, cancelled = 0, closed = 0
  let change!: () => void, revoke!: () => void, disconnected!: () => void
  let connectPort!: (port: unknown) => void, send!: (message: unknown) => Promise<void>
  const received: any[] = []
  const started = deferred<AbortSignal>()
  const paused = deferred<void>()
  const local = {
    get: async (k: string) => ({ [k]: f.db[k] }),
    set: async (v: object) => { Object.assign(f.db, v) },
    remove: async () => {},
  }
  const api = {
    storage: { local },
    permissions: {
      contains(scope: unknown) {
        checked.push(structuredClone(scope))
        return permission
      },
      onRemoved: { addListener(fn: () => void) { revoke = fn } },
    },
    runtime: {
      id: 'app',
      onConnect: { addListener(fn: typeof connectPort) { connectPort = fn } },
    },
  }
  core.cancelDirectJoin = () => { cancelled++ }
  const custody = createCustodyStateManager(local, {
    ...core,
    lock() { epoch++; change() },
  })
  installHalifaxPorts(api, core, {
    guard, serial, epoch: () => epoch,
    onChange(fn) { change = fn },
  }, () => ({
    pins, replay,
    async request(path, code, signal, body) {
      const response = await request(path, code, signal, body)
      started.resolve(signal)
      await paused.promise
      return response
    },
  }))
  connectPort({
    name: channel,
    sender: {
      id: 'app', origin: 'chrome-extension://app', url: 'chrome-extension://app/src/halifax.html',
      frameId: 0, ...sender,
    },
    onMessage: { addListener(fn: typeof send) { send = fn } },
    onDisconnect: { addListener(fn: () => void) { disconnected = fn } },
    postMessage(data: unknown) { received.push(data) },
    disconnect() { closed++ },
  })
  return {
    ...f, send, received, revoke, disconnected, checked,
    deny() { permission = Promise.resolve(false) },
    reset: () => custody.clearSensitiveMemoryForReload(),
    started: started.promise, resume: paused.resolve,
    closed: () => closed, cancelled: () => cancelled,
  }
}

test('startup resets before and during a Directory read preserve one viewer request and allow refresh', async () => {
  for (const before of [false, true]) {
    const w = workerFixture()
    if (before) await w.reset()
    const reading = w.send({ op: 'view', grant })
    const signal = await w.started
    await w.reset()
    w.resume()
    await reading
    assert.equal(signal.aborted, false)
    assert.equal(w.closed(), 0)
    assert.equal(w.received[0].ok, true)
    assert.deepEqual(w.requests, ['directory'])
    await w.reset()
    await w.send({ op: 'refresh' })
    assert.equal(w.received.length, 2)
    assert.deepEqual(w.requests, ['directory', 'directory'])
    await w.send(connect)
    assert.equal(w.closed(), 1)
    assert.equal(w.touched(), false)
    assert.equal(w.cancelled(), 0)
    assert.equal(w.signs(), 0)
    assert.deepEqual(w.requests, ['directory', 'directory'])
  }
})

test('permission removal and disconnect still abort a delayed viewer read with no retry', async () => {
  for (const end of ['revoke', 'disconnected'] as const) {
    const w = workerFixture()
    const reading = w.send({ op: 'view', grant })
    const signal = await w.started
    w[end]()
    w.resume()
    await reading
    assert.equal(signal.aborted, true)
    assert.deepEqual(w.received, [])
    assert.deepEqual(w.requests, ['directory'])
    assert.equal(w.touched(), false)
  }
})

test('startup reset cancels an in-flight invitation without a retry and fences owner reviews', async () => {
  const w = workerFixture()
  await w.send({ op: 'identify' })
  const binding = w.send(connect)
  const signal = await w.started
  await w.reset()
  w.resume()
  await binding
  assert.equal(signal.aborted, true)
  assert.equal(w.closed(), 1)
  assert.deepEqual(w.requests, ['membership/status'])
  assert.equal(w.received.length, 1)
  assert.equal(w.signs(), 0)

  const owner = workerFixture()
  owner.resume()
  await owner.send(connect)
  await owner.send(review)
  const before = owner.cancelled()
  await owner.reset()
  assert.equal(owner.cancelled(), before + 1)
  assert.equal(owner.closed(), 1)
  await owner.send(approve)
  assert.equal(owner.signs(), 0)
  assert.deepEqual(owner.requests, ['membership/status', 'membership/status', 'admission/terms'])
})

test('a reset before the first owner message still rejects the stale port', async () => {
  const w = workerFixture()
  await w.reset()
  w.resume()
  await w.send(connect)
  assert.equal(w.closed(), 1)
  assert.equal(w.touched(), false)
  assert.deepEqual(w.received, [])
  assert.deepEqual(w.requests, [])
})

test('a port waiting for permission stays bound to its initial operation', async () => {
  const viewPermission = deferred<boolean>()
  const viewer = workerFixture(viewPermission.promise)
  const reading = viewer.send({ op: 'view', grant })
  await viewer.reset()
  viewPermission.resolve(true)
  viewer.resume()
  await reading
  assert.equal(viewer.received.length, 1)
  assert.deepEqual(viewer.requests, ['directory'])

  const ownerPermission = deferred<boolean>()
  const owner = workerFixture(ownerPermission.promise)
  const identifying = owner.send({ op: 'identify' })
  await owner.reset()
  ownerPermission.resolve(true)
  owner.resume()
  await identifying
  assert.equal(owner.closed(), 1)
  assert.deepEqual(owner.received, [])
  assert.deepEqual(owner.requests, [])
})

test('only the top-level extension origin can start a membership port', () => {
  for (const sender of [
    { origin: 'null' }, { origin: undefined }, { origin: 'https://example.org' },
    { origin: 'chrome-extension://other' }, { frameId: 1 }, { id: 'other' },
    { url: 'chrome-extension://app/src/halifax.html?other' },
  ]) {
    const w = workerFixture(undefined, sender)
    assert.equal(w.closed(), 1)
    assert.equal(w.send, undefined)
    assert.deepEqual(w.checked, [])
    assert.deepEqual(w.requests, [])
    assert.equal(w.touched(), false)
  }
})

test('the node permission is rechecked before each operation including approval', async () => {
  const scope = { origins: ['https://node.castalia.zenith-research.ca/*'] }
  for (const message of [connect, { op: 'view', grant }]) {
    const w = workerFixture(Promise.resolve(false))
    w.resume()
    await w.send(message)
    assert.deepEqual(w.checked, [scope])
    assert.equal(w.closed(), 1)
    assert.equal(w.touched(), false)
    assert.deepEqual(w.requests, [])
    assert.deepEqual(w.db, {})
  }
  const w = workerFixture()
  w.resume()
  await w.send(connect)
  await w.send(review)
  assert.equal(w.preparations(), 1)
  const before = w.cancelled()
  const reads = [...w.requests]
  w.deny()
  await w.send(approve)
  assert.deepEqual(w.checked, [scope, scope, scope])
  assert.equal(w.closed(), 1)
  assert.equal(w.cancelled(), before + 1)
  assert.deepEqual(w.requests, reads)
  assert.equal(w.signs(), 0)
})

test('a displaced member cannot finish a pending review, even without a lock notification', async () => {
  const w = workerFixture()
  w.resume()
  await w.send(connect)
  await w.send(review)
  assert.equal(w.preparations(), 1)
  const before = w.cancelled()
  const saved = structuredClone(w.db)
  w.deps.core.directoryMember = () => id
  await w.send(approve)
  assert.equal(w.closed(), 1)
  assert(w.cancelled() > before)
  assert.equal(w.signs(), 0)
  assert.deepEqual(w.db, saved)
  assert.deepEqual(w.requests, ['membership/status', 'membership/status', 'admission/terms', 'membership/status'])
})

test('a restarted worker retains the public witness but no grant or pending review', async () => {
  const first = workerFixture()
  first.resume()
  await first.send(connect)
  await first.send(review)
  assert.equal(first.preparations(), 1)
  const saved = structuredClone(first.db)
  assert(Object.keys(saved).length > 0)
  for (const value of [grant, ownerGrant, 'only-in-worker']) assert(!JSON.stringify(saved).includes(value))
  first.disconnected()
  for (const message of [approve, { op: 'refresh' }]) {
    const next = workerFixture(undefined, {}, structuredClone(saved))
    next.resume()
    await next.send(message)
    assert.equal(next.closed(), 1)
    assert.deepEqual(next.requests, [])
    assert.deepEqual(next.received, [])
    assert.equal(next.signs(), 0)
    assert.deepEqual(next.db, saved)
  }
  const viewer = workerFixture(undefined, {}, structuredClone(saved))
  viewer.resume()
  await viewer.send({ op: 'view', grant })
  await viewer.send({ op: 'refresh' })
  assert.equal(viewer.received.length, 2)
  assert.equal(viewer.touched(), false)
  assert.deepEqual(viewer.requests, ['directory', 'directory'])
})

test('a read-only port cannot gain owner rights after an identity change', async () => {
  for (const message of [connect, { op: 'identify' }, review, approve, { op: 'cancel' }]) {
    const w = workerFixture()
    w.resume()
    await w.send({ op: 'view', grant })
    await w.reset()
    await w.send(message)
    assert.equal(w.received.length, 1)
    assert.equal(w.closed(), 1)
    assert.equal(w.touched(), false)
    assert.equal(w.preparations(), 0)
    assert.equal(w.signs(), 0)
    assert.equal(w.cancelled(), 0)
    assert.deepEqual(w.requests, ['directory'])
  }
})
