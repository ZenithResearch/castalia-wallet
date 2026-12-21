// Dedicated extension-owned session. No page/provider RPC or configurable request target.
export const nodeOrigin = 'https://node.castalia.zenith-research.ca'
export const channel = 'castalia.halifax.v2'
const hash = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v)
const access = (v: unknown): v is string => typeof v === 'string' && /^[a-zA-Z0-9_-]{43}$/.test(v)
function ensure(ok: unknown): asserts ok {
  if (!ok) throw Error('membership_unavailable')
}
export function validSender(s: any, id: string) {
  const origin = 'chrome-extension://' + id
  return s?.id === id && s.origin === origin && s.url === origin + '/src/halifax.html' && s.frameId === 0
}
type Path =
  | 'directory'
  | 'membership/status'
  | 'admission/terms'
  | 'registrations'
  | 'publications'
  | 'registrations/receipt'
  | 'publications/receipt'
export async function nodeRequest(
  path: Path,
  grant: string,
  signal: AbortSignal,
  body?: object,
  send: typeof fetch = fetch,
) {
  ensure(access(grant) && !signal.aborted && (path === 'directory') === (body === undefined))
  // Chrome worker GET omits Origin. The node accepts only an empty JSON object for this read.
  const payload = path === 'directory' ? '{}' : JSON.stringify(body)
  ensure(payload && new TextEncoder().encode(payload).length <= 25000)
  const r = await send(nodeOrigin + '/v2/' + path, {
    method: 'POST',
    credentials: 'omit',
    cache: 'no-store',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
    headers: {
      Authorization: 'Bearer ' + grant,
      'Content-Type': 'application/json',
    },
    signal: AbortSignal.any([signal, AbortSignal.timeout(25000)]),
    body: payload,
  })
  ensure(r.ok && r.headers.get('content-type') === 'application/json' && r.body && !r.redirected)
  const reader = r.body.getReader(),
    decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
  let count = 0,
    raw = ''
  for (;;) {
    const { value, done } = await reader.read()
    if (done) break
    count += value.length
    if (count > 3100000) {
      await reader.cancel()
      throw Error('response_too_large')
    }
    raw += decoder.decode(value, { stream: true })
  }
  raw += decoder.decode()
  const result = JSON.parse(raw)
  ensure(!signal.aborted && raw === JSON.stringify(result))
  return result
}
type DirectoryItem = { active: boolean }

// Count the full replay, including relationships hidden when a project is withdrawn.
export function admissionCapacity(nonce: number, records: { objects: Record<string, DirectoryItem> }[]) {
  let available = 16 - nonce
  for (const record of records) {
    for (const item of Object.values(record.objects)) {
      if (item.active) available--
    }
  }
  return {
    canJoin: available >= 1,
    canPublish: (item?: DirectoryItem) => available >= (item?.active ? 1 : 2),
    // Older histories may already owe more withdrawals than there are turns.
    canWithdraw: (item?: DirectoryItem) => nonce < 16 && item?.active === true,
  }
}

type Profile = {
  revision: number
  snapshot: string | null
  profile: string
  fields: Record<string, string>
}
export type Signer = {
  publicKey(): string
  mlDsaPublicKeyCommitment(): string
  directoryMember(): string
  prepareDirectJoin(pins: Uint8Array, terms: string): string
  preparePublication(pins: Uint8Array, terms: string, encrypted: string): string
  approveDirectJoin(token: string, digest: string): string
  approvePublication(token: string, digest: string): string
  cancelDirectJoin(): void
}
type Dependencies = {
  core: Signer
  pins: Uint8Array
  replay: (pins: Uint8Array, bytes: Uint8Array) => any
  request: typeof nodeRequest
  check(): void
  guard(): Promise<Profile>
  serial<T>(fn: () => Promise<T>): Promise<T>
  get(k: string): Promise<any>
  set(k: string, v: unknown): Promise<void>
}
type Marker = {
  path: 'registrations' | 'publications'
  id: string
  // Older markers have neither field. Only their exact ID can resolve them.
  nonce?: number
  prefixHash?: string
}
function validHistoryList(value: unknown, length: number): value is string[] {
  return (
    Array.isArray(value) &&
    value.length === length &&
    Array.from(value).every(hash) &&
    new Set(value).size === length
  )
}

type Review = {
  token: string
  digest: string
  expires: number
  root: string
  revision: number
  snapshot: string | null
  join: boolean
}
export function createSession(d: Dependencies, signal: AbortSignal) {
  const { core, pins } = d,
    net = JSON.parse(new TextDecoder().decode(pins))
  const prefix = channel + '.' + net.genesis
  let member = '',
    grant = '',
    review: Review | undefined
  function active() {
    ensure(!signal.aborted)
    d.check()
  }
  function verify(result: any, candidate: unknown = null) {
    ensure(result.history.candidate === null && Array.isArray(result.history.turns))
    const state = d.replay(
      pins,
      new TextEncoder().encode(JSON.stringify({ ...result.history, candidate })),
    )
    ensure(
      state.ok === true &&
        hash(state.root) &&
        state.root === result.checkpoint &&
        state.nonce === result.history.turns.length &&
        state.nonce <= 16 &&
        Array.isArray(state.records) &&
        validHistoryList(state.receipts, state.nonce) &&
        validHistoryList(state.ids, state.nonce) &&
        state.previous === (state.receipts.at(-1) ?? null),
    )
    return state
  }
  const key = () => prefix + '.' + member
  // Commit to the complete receipt prefix, including the signed previous receipt.
  // The storage key binds this witness to the pinned genesis and the unlocked member.
  async function prefixHash(path: Marker['path'], id: string, receipts: string[]) {
    const bytes = new TextEncoder().encode(JSON.stringify([key(), path, id, receipts]))
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
    return Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('')
  }
  async function marker(): Promise<Marker | null> {
    const m = await d.get(key())
    if (m == null) return null
    ensure((m.path === 'registrations' || m.path === 'publications') && hash(m.id))
    if (m.nonce === undefined && m.prefixHash === undefined) return { path: m.path, id: m.id }
    ensure(Number.isSafeInteger(m.nonce) && m.nonce >= 0 && m.nonce < 16 && hash(m.prefixHash))
    return { path: m.path, id: m.id, nonce: m.nonce, prefixHash: m.prefixHash }
  }
  async function snapshot(path: Path, extra: object = {}, expected?: Marker | null) {
    active()
    const reply = await d.request(
      path,
      grant,
      signal,
      path === 'directory' ? undefined : { member, ...extra },
    )
    active()
    const state = verify(reply)
    ensure(reply.pending === null || hash(reply.pending))
    let conflict = false
    const confirmed = expected && state.ids.includes(expected.id)
    if (expected?.nonce !== undefined) {
      const { nonce, id, path: operation } = expected
      ensure(state.nonce >= nonce)
      ensure(expected.prefixHash === (await prefixHash(operation, id, state.receipts.slice(0, nonce))))
      // An ID at a different position contradicts the signed nonce.
      if (confirmed) ensure(state.ids[nonce] === id)
      else conflict = state.nonce > nonce && state.ids[nonce] !== id && reply.pending === null
    }
    const unresolved = await d.serial(async () => {
      active()
      const old = (await d.get(prefix)) ?? []
      active()
      ensure(Array.isArray(old) && Array.from(old).every((v, i) => hash(v) && v === state.receipts[i]))
      await d.set(prefix, state.receipts)
      if (!member) return false
      const current = await marker()
      active()
      if (!expected) return current !== null
      // Compare inside the shared queue after the last await. A delayed response
      // must never release a replacement request, even if its ID is now visible.
      ensure(
        current?.id === expected.id &&
          current.path === expected.path &&
          current.nonce === expected.nonce &&
          current.prefixHash === expected.prefixHash,
      )
      if (!confirmed && !conflict) return true
      await d.set(key(), null)
      return false
    })
    active()
    return { state, reply, pending: unresolved || reply.pending !== null, conflict }
  }
  async function owner() {
    ensure(member && grant)
    const p = await d.guard()
    active()
    ensure(core.directoryMember() === member)
    return p
  }
  async function refresh() {
    const m = member ? await marker() : null
    const result = await snapshot(
      !member ? 'directory' : m ? ((m.path + '/receipt') as Path) : 'membership/status',
      m ? { id: m.id } : {},
      m,
    )
    return present(result, m?.id)
  }
  async function present(result: Awaited<ReturnType<typeof snapshot>>, id?: string) {
    if (id && result.state.ids.includes(id) && !result.pending) {
      result = await snapshot('directory')
      ensure(result.state.ids.includes(id))
    }
    const { state, pending } = result
    const saved = member ? await d.serial(owner) : undefined
    // The owner page gets its two saved fields plus verified records. No signed intents or codes.
    return {
      member,
      records: state.records,
      pending,
      nonce: state.nonce,
      fields: saved?.fields,
      ...(result.conflict ? { conflict: true } : {}),
    }
  }
  async function prepare(input: any) {
    ensure(member && grant && !(await marker()))
    const join = input.kind === 'join'
    ensure(
      join
        ? input.backup === true
        : ['displayName', 'headline', 'project', 'relationship'].includes(input.kind),
    )
    const { state, reply, pending } = await snapshot('admission/terms')
    ensure(!pending && state.nonce < 16 && Number.isSafeInteger(reply.expires))
    const record = state.records.find((r: any) => r.member === member)
    ensure(join === !record)
    const kind = input.kind
    const obj = record?.objects[kind]
    const capacity = admissionCapacity(state.nonce, state.records)
    if (join) ensure(capacity.canJoin && !input.withdraw)
    else if (input.withdraw) ensure(capacity.canWithdraw(obj))
    else ensure(capacity.canPublish(obj))
    return d.serial(async () => {
      const p = await owner()
      const { nonce, previous } = state
      const fields = input.withdraw
        ? null
        : { [kind]: ['displayName', 'headline'].includes(kind) ? p.fields[kind] : input.value }
      if (!input.withdraw && kind === 'relationship') {
        ensure(
          record.objects.project?.active &&
            input.value.project === record.objects.project.object &&
            state.records.some((m: any) => m.member === input.value.member),
        )
      }
      const terms = join
        ? {
            nonce,
            previous,
            ownerEd: core.publicKey(),
            ownerMlCommitment: core.mlDsaPublicKeyCommitment(),
          }
        : {
            nonce,
            previous,
            kind,
            receipt: record.receipt,
            revision: (obj?.revision ?? 0) + 1,
            predecessor: obj?.head ?? null,
            operation: !fields ? 'withdraw' : obj?.active ? 'replace' : 'publish',
            fields,
          }
      const r = JSON.parse(
        join
          ? core.prepareDirectJoin(pins, JSON.stringify(terms))
          : core.preparePublication(pins, JSON.stringify(terms), p.profile),
      )
      const summary = r.summary,
        h = join ? summary : summary.header
      const expires = Math.min(r.expires, reply.expires) * 1000
      ensure(
        h.member === member &&
          h.genesis === net.genesis &&
          h.payer === net.kalpis.id &&
          h.nonce === nonce &&
          h.fee === (join ? 7383 : 3606) &&
          hash(summary.review_sha256) &&
          expires > Date.now(),
      )
      ensure(
        join
          ? h.previous_receipt === previous
          : h.previous === previous && h.receipt === record.receipt && h.kind === kind,
      )
      review = {
        join,
        token: r.token,
        digest: summary.review_sha256,
        expires,
        root: state.root,
        revision: p.revision,
        snapshot: p.snapshot,
      }
      return { summary, expires, prior: obj?.fields ?? null }
    })
  }
  async function approve(r: Review, digest: string) {
    ensure(digest === r.digest && Date.now() < r.expires && !(await marker()))
    const { state, pending, reply } = await snapshot('membership/status')
    ensure(!pending && state.root === r.root)
    const path = r.join ? 'registrations' : 'publications'
    const { intent, submitted } = await d.serial(async () => {
      ensure(!(await marker()))
      const latest = await d.get(prefix)
      active()
      ensure(
        validHistoryList(latest, state.nonce) &&
          latest.every((receipt, i) => receipt === state.receipts[i]),
      )
      const p = await owner()
      ensure(p.revision === r.revision && p.snapshot === r.snapshot && Date.now() < r.expires)
      const intent = r.join
        ? { join: JSON.parse(core.approveDirectJoin(r.token, digest)), publication: null, body: null }
        : JSON.parse(core.approvePublication(r.token, digest))
      const candidate = verify(reply, intent).candidate
      ensure(candidate?.member === member && hash(candidate.id) && Date.now() < r.expires)
      const submitted: Marker = {
        path,
        id: candidate.id,
        nonce: state.nonce,
        prefixHash: await prefixHash(path, candidate.id, state.receipts),
      }
      active()
      ensure(Date.now() < r.expires)
      await d.set(key(), submitted)
      return { intent, submitted }
    })
    active()
    ensure(Date.now() < r.expires)
    const result = await snapshot(path, { id: submitted.id, intent }, submitted)
    return present(result, submitted.id)
  }
  return async (input: any): Promise<any> => {
    active()
    // Directory viewers use no signing state, including on refresh or failure.
    if (!member && (grant || input.op === 'view')) {
      if (grant) ensure(input.op === 'refresh')
      else {
        ensure(access(input.grant))
        grant = input.grant
      }
      return refresh()
    }
    const prior = review
    review = undefined
    try {
      if (input.op === 'approve') {
        ensure(prior)
        return await approve(prior, input.digest)
      }
      core.cancelDirectJoin()
      if (input.op === 'identify') {
        ensure(!member && !grant)
        return d.serial(async () => {
          await d.guard()
          active()
          const identity = core.directoryMember()
          ensure(hash(identity))
          return { identity }
        })
      }
      if (input.op === 'connect') {
        ensure(!grant && access(input.grant))
        member = await d.serial(async () => {
          await d.guard()
          active()
          return core.directoryMember()
        })
        ensure(hash(member) && input.member === member)
        active()
        const response = await d.request('membership/status', input.grant, signal, { member })
        active()
        ensure(access(response.grant))
        grant = response.grant
        return await refresh()
      }
      ensure(grant)
      if (input.op === 'review') return await prepare(input)
      ensure(input.op === 'refresh' || input.op === 'cancel')
      return await refresh()
    } finally {
      if (!review && !signal.aborted) core.cancelDirectJoin()
    }
  }
}
