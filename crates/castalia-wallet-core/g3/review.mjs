// Trusted worker only. Do not expose this object to pages or provider RPC.
// The host owns the serialized Wallet lock and invalidates this session synchronously
// on account, permission, installation, or connection changes.
export function createG3Review({wallet, policy, readVerifiedState, isCurrent}) {
  let active
  function cancel() {
    const old = active
    active = undefined
    wallet.cancelG3()
    old?.abort.abort()
  }
  function guard(r) {
    if (active !== r || isCurrent() !== true) throw Error('g3_closed')
  }
  async function snapshot(r) {
    guard(r)
    const state = await readVerifiedState(r.abort.signal)
    guard(r)
    if (typeof state !== 'string') throw Error('g3_state_required')
    return state
  }
  async function prepare(intent) {
    cancel()
    const r = { intent, abort: new AbortController() }
    active = r
    try {
      if (typeof intent !== 'string') throw Error('g3_intent_required')
      const state = await snapshot(r)
      guard(r)
      const preview = JSON.parse(wallet.prepareG3(policy, state, intent))
      r.token = preview.token
      r.id = crypto.randomUUID()
      return {review_id: r.id, summary: preview.summary, expires_ms: preview.expires_ms}
    } catch (error) {
      if (active === r) cancel()
      throw error
    }
  }
  async function approve(reviewId, consent) {
    const r = active
    if (!r?.token || r.id !== reviewId || typeof consent !== 'string') {
      cancel()
      throw Error('g3_review_required')
    }
    const token = r.token
    r.token = undefined
    try {
      const state = await snapshot(r)
      guard(r)
      // No await between this final guard and release. Wallet consumes a failed attempt too.
      return JSON.parse(wallet.approveG3(token, consent, policy, state, r.intent))
    } finally {
      if (active === r) cancel()
    }
  }
  return Object.freeze({prepare, approve, cancel})
}
