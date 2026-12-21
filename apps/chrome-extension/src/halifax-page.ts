import { admissionCapacity, channel, nodeOrigin } from './halifax.js'
declare const chrome: any
const main = document.querySelector('main')!
let port: any, timer: number | undefined, heartbeat: number | undefined
const visible = () => window.top === window && !document.hidden && document.hasFocus()
function add<K extends keyof HTMLElementTagNameMap>(tag: K, text: string, parent: HTMLElement = main) {
  const el = document.createElement(tag)
  el.textContent = text
  parent.append(el)
  return el
}
function button(text: string, fn: () => void, secondary = false) {
  const b = add('button', text)
  if (secondary) b.className = 'secondary'
  b.onclick = (e) => {
    if (e.isTrusted && visible()) fn()
  }
  return b
}
function field(label: string, max: number, type = 'text') {
  const i = add('input', '', add('label', label + ' '))
  i.type = type
  i.maxLength = max
  i.autocomplete = 'off'
  i.spellcheck = false
  return i
}
function close(message = '') {
  clearInterval(heartbeat)
  clearTimeout(timer)
  const old = port
  port = undefined
  old?.disconnect()
  main.replaceChildren()
  if (message) add('p', message)
  add(
    'p',
    'Viewer access opens the Directory. An invitation binds to the currently unlocked Wallet when you connect. Keep the invitation to reconnect. Neither code is saved here.',
  )
  add('p', 'The extension will request permission to contact ' + nodeOrigin + '.')
  const grant = field('Viewer code', 43, 'password')
  button('View Directory', () => openSession('view', grant))
  button('Use an invitation', () => openSession('identify', grant))
}
async function openSession(op: string, input: HTMLInputElement) {
  const grant = op === 'view' ? input.value : undefined
  if (op === 'view' && !/^[a-zA-Z0-9_-]{43}$/.test(grant ?? '')) {
    input.focus()
    return
  }
  input.value = ''
  const pending = add('p', 'Requesting access…')
  main.replaceChildren(pending)
  try {
    const allowed = await chrome.permissions.request({ origins: [nodeOrigin + '/*'] })
    if (!pending.isConnected) return
    if (!allowed || !visible()) {
      close('Access was interrupted.')
      return
    }
    const p = chrome.runtime.connect({ name: channel })
    port = p
    p.onDisconnect.addListener(() => {
      if (port === p)
        close(
          'Session closed. Check permission, Wallet unlock and code. If you approved a request, reconnect to check its receipt before trying again.',
        )
    })
    p.onMessage.addListener((reply: any) => {
      if (port !== p) return
      if (!reply?.ok || document.hidden) {
        close()
        return
      }
      main.replaceChildren()
      if (reply.data.identity) {
        add('h2', 'Confirm this Wallet')
        add(
          'p',
          'Your invitation can only be used with this member ID. Connecting will share this ID with the node. Registration requires a separate signature.',
        )
        add('pre', reply.data.identity)
        const code = field('Invitation', 43, 'password')
        button('Bind invitation and connect', () => {
          if (!/^[a-zA-Z0-9_-]{43}$/.test(code.value)) {
            code.focus()
            return
          }
          send({ op: 'connect', grant: code.value, member: reply.data.identity })
          code.value = ''
        })
      } else if (reply.data.summary) review(reply.data)
      else render(reply.data)
      button('Disconnect', () => close(), true)
    })
    send({ op, grant })
  } catch {
    close('Could not open a session.')
  }
}
function send(message: object) {
  clearInterval(heartbeat)
  clearTimeout(timer)
  main.replaceChildren()
  add('p', 'Checking the network and verifying history…')
  button('Disconnect', () => close(), true)
  try {
    port.postMessage(message)
  } catch {
    close()
  }
}
function review({ summary, prior, expires }: any) {
  // Allow time to read a review without keeping an idle unlocked worker alive indefinitely.
  heartbeat = window.setInterval(() => {
    if (!document.hidden && Date.now() < expires) port?.postMessage({ op: 'reading' })
  }, 20000)
  const join = !summary.header
  const h = summary.header ?? summary
  add('h2', join ? 'Review permanent registration' : 'Review ' + h.operation + ' · ' + h.kind)
  add('p', 'Single-validator Castalia network. You pay 0. The sponsor pays ' + h.fee + ' computrons.')
  if (join) {
    add(
      'p',
      'Your Ed25519 and ML-DSA-65 public keys, member ID and cell will be recorded permanently. No profile fields are included. Only you can recover this Wallet.',
    )
  } else {
    add('p', 'Invited viewers can inspect earlier values even after withdrawal. Only this item changes.')
    add('h3', 'Previously visible')
    add('pre', JSON.stringify(prior, null, 2) ?? 'None')
    add('h3', 'After approval')
    add('pre', summary.fields ? JSON.stringify(summary.fields, null, 2) : 'Withdrawn')
  }
  add('details', '').append(
    add('summary', 'Signed terms and review digest'),
    add('pre', JSON.stringify(summary, null, 2)),
  )
  add('p', 'Member ' + h.member + ' · Expires at ' + new Date(expires).toLocaleTimeString())
  const approve = button('Sign and submit ' + (join ? 'registration' : h.operation), () => {
    if (Date.now() < expires) send({ op: 'approve', digest: summary.review_sha256 })
    else close('Review expired.')
  })
  button('Cancel', () => send({ op: 'cancel' }), true)
  timer = window.setTimeout(
    () => {
      approve.disabled = true
      close('Review expired.')
    },
    Math.max(0, expires - Date.now()),
  )
}
function render({ member, nonce, records, fields, pending, conflict }: any) {
  add(
    'p',
    'Verified through turn ' +
      nonce +
      ' of 16. Registration proves membership at that checkpoint. Names and relationships are member claims. Current key control and real-world identity remain unverified.',
  )
  button('Check receipt and refresh', () => send({ op: 'refresh' }))
  const capacity = admissionCapacity(nonce, records)
  const mine = records.find((m: any) => m.member === member)
  if (member) {
    add('h2', mine ? 'Your membership' : 'Your Wallet')
    add('pre', member + (mine ? '\nRegistration receipt ' + mine.receipt : ''))
  }
  if (conflict)
    add(
      'p',
      'Another transaction took this turn. Your request was not recorded. Trying again requires a new review.',
    )
  if (pending) add('p', 'Settlement is unresolved. Check the receipt before making another change.')
  else if (nonce === 16) add('p', 'This network has reached its transaction limit.')
  else if (member && !mine && !capacity.canJoin)
    add('p', 'Registration is closed. Remaining turns are reserved for withdrawals.')
  else if (member && !mine) {
    const backup = field('I saved an encrypted Wallet backup and can unlock it.', 1, 'checkbox')
    button('Review registration', () => {
      if (backup.checked) send({ op: 'review', kind: 'join', backup: true })
      else backup.focus()
    })
  } else if (mine) {
    const objects = mine.objects
    function publish(kind: string, value?: object) {
      send({ op: 'review', kind, value })
    }
    function withdraw(kind: string) {
      if (capacity.canWithdraw(objects[kind]))
        button('Review withdrawal of ' + kind, () => send({ op: 'review', kind, withdraw: true }), true)
    }
    add('h2', 'Manage published items')
    if (!capacity.canJoin) add('p', 'Remaining turns are reserved for withdrawals.')
    else if (!capacity.canPublish())
      add('p', 'One unreserved turn remains. Publishing a new or withdrawn item requires two.')
    for (const kind of ['displayName', 'headline']) {
      const name = kind === 'headline' ? 'headline' : 'display name'
      if (capacity.canPublish(objects[kind])) {
        if (fields[kind]) {
          add('pre', fields[kind])
          button('Review saved ' + name, () => publish(kind))
        } else add('p', 'No ' + name + ' saved in this Wallet.')
      }
      withdraw(kind)
    }
    if (capacity.canPublish(objects.project)) {
      const title = field('Project title', 80),
        description = field('Description', 360)
      button('Review project', () =>
        publish('project', { title: title.value.trim(), description: description.value.trim() }),
      )
    }
    withdraw('project')
    if (objects.project?.active && capacity.canPublish(objects.relationship)) {
      add('p', 'Project · ' + objects.project.fields.project.title)
      const related = add('select', '', add('label', 'Related member'))
      for (const r of records) add('option', r.member, related).value = r.member
      const role = field('Role', 64)
      button('Review relationship', () =>
        publish('relationship', {
          project: objects.project.object,
          member: related.value,
          role: role.value.trim(),
        }),
      )
    }
    if (!objects.project?.active && capacity.canWithdraw(objects.relationship))
      add('p', 'The project was withdrawn. Its hidden relationship is still active.')
    withdraw('relationship')
  }
  add('h2', 'Directory')
  const query = field('Find by exact member ID', 64)
  const list = add('section', '')
  query.oninput = () => {
    list.replaceChildren()
    for (const r of records) {
      if (query.value && r.member !== query.value.trim().toLowerCase()) continue
      const card = add('article', '', list)
      add(
        'h3',
        r.objects.displayName?.active ? r.objects.displayName.fields.displayName : 'Member',
        card,
      )
      add('pre', r.member + '\nCell ' + r.cell + '\nReceipt ' + r.receipt + '\nTurn ' + r.height, card)
      for (const [kind, claim] of Object.entries<any>(r.objects)) {
        if (kind === 'relationship' && !r.objects.project?.active) continue
        if (claim.active) add('pre', JSON.stringify(claim.fields, null, 2), card)
      }
    }
    if (!list.childElementCount) add('p', 'No matching members at this checkpoint.', list)
  }
  query.dispatchEvent(new Event('input'))
}
document.addEventListener('visibilitychange', () => {
  if (document.hidden) close()
})
window.addEventListener('pagehide', () => close())
close()
