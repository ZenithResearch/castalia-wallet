// Extension-owned UI only. The installed build resolves this import to the Store-bound transport.
import {requireExtension} from './transport.mjs'

export const disclosure = 'Your permanent signed registration is public. Anyone can link your Wallet public keys, founding account and Member ID without a Directory viewer code. Your name and profile stay private unless you share them separately.'

// The worker retains the one-use signing token. Send only the original review ID and digest.
export function mountRegistrationReview(panel, result, approve, cancel, unit = 'computrons') {
  requireExtension()
  const {review_id, expires_ms, summary:s} = result
  if (!review_id || !s?.consent || !['new','existing'].includes(s.mode) ||
      !s.member || !s.account || !Number.isFinite(expires_ms) || expires_ms <= Date.now())
    throw Error('Invalid or expired registration review')
  const consent = s.consent
  const item = (tag,id,value) => {
    const node = document.createElement(tag)
    node.id = id
    node.textContent = value
    return node
  }
  const action = s.mode === 'new' ? 'Create an account and membership.' :
    'Keep the funded account unchanged and create membership.'
  const effects = item('p','effects',[
    action, 'You pay 0. Sponsor pays '+s.fee+' '+unit+'.', 'Sponsor '+s.payer,
    'Founding account '+s.account, 'Member ID '+s.member, 'Network '+s.genesis,
    'Verified height '+s.height+' · Last valid height '+s.expires,
    'Recovery uses the same keys.', 'Consent '+consent
  ].join('\n'))
  const details = document.createElement('details')
  details.append(item('summary','full-details','Full signing details'),
    item('pre','terms',JSON.stringify(s,null,2)))
  const notice = item('p','disclosure',disclosure)
  const button = item('button','approve','Approve once')
  button.type = 'button'
  button.setAttribute('aria-describedby',notice.id)
  panel.replaceChildren(item('h3','review-title','Confirm registration'),effects,details,notice,button)
  panel.hidden = false
  const timer = setTimeout(() => {
    if (button.parentNode === panel) { dispose(); cancel('Review expired. Unlock to check again.') }
  }, Math.max(0,expires_ms-Date.now()))
  function dispose() {
    clearTimeout(timer)
    if (button.parentNode === panel) {
      panel.hidden = true
      panel.replaceChildren()
    }
  }
  button.addEventListener('click',event => {
    if (!event.isTrusted || button.parentNode !== panel) return
    let allowed = false
    try {
      requireExtension()
      allowed = !document.hidden && Date.now() < expires_ms && notice.parentNode === panel &&
        notice.textContent === disclosure && notice.checkVisibility({checkOpacity:true,checkVisibilityCSS:true})
    } catch { /* A missing extension context or visibility check closes this review. */ }
    dispose()
    if (!allowed) return cancel('Review closed.')
    approve({action:'approve',review_id,consent})
  })
  return dispose
}

// Installed review entry. The trusted owner session handles locking and cancellation.
// Use the existing Wallet session and its storage.
export function mountOwnerReview(panel, result, ownerPort, cancel) {
  if (ownerPort?.name !== 'g5-owner' || typeof cancel !== 'function')
    throw Error('Trusted owner session required')
  const dispose = mountRegistrationReview(panel, result, message => {
    cleanup()
    ownerPort.postMessage(message)
  }, reason => {
    cleanup()
    cancel(reason)
  })
  function cleanup() {
    dispose()
    ownerPort.onDisconnect.removeListener(cleanup)
  }
  ownerPort.onDisconnect.addListener(cleanup)
  return cleanup
}
