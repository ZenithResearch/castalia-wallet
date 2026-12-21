// Isolated stock-test adapter. Public JSON Lines only. No live transport or imported custody.
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { createInterface } from 'node:readline'
import { createHash, randomBytes } from 'node:crypto'
import { createG3Review } from '../../g3/review.mjs'

const [base, file, mode] = process.argv.slice(2)
if (!['new','existing'].includes(mode)) throw Error('Expected MODULE_DIR POLICY_FILE new|existing')
const meta = name => readFileSync(base + '/' + name,'utf8').trim()
const policy = readFileSync(file,'utf8')
if (createHash('sha256').update(policy).digest('hex') !== meta('policy.sha256')) throw Error('policy mismatch')
const host = meta('host')
if (!['web','chrome'].includes(host)) throw Error('invalid host')
globalThis.location = {origin:meta('origin')}
globalThis.fetch = () => {throw Error('offline')}
const api = await import(pathToFileURL(base + '/wallet.js'))
api.initSync({ module:readFileSync(base + '/wallet_bg.wasm') })
const wallet = host === 'web' ? new api.WebWalletCustody() : new api.WasmWallet()
const emit = value => process.stdout.write(JSON.stringify(value) + '\n')
const fixed = name => JSON.parse(readFileSync(new URL(name,import.meta.url)))
let state
const review = createG3Review({wallet, policy, isCurrent:()=>true, readVerifiedState:async()=>state})
try {
  if (mode === 'existing') {
    // The pre-existing public D0 test account is the only import allowed in this driver.
    const v = fixed('../../../../docs/contracts/castalia-wallet-custody-v1.vector.json')
    wallet.unlock(Buffer.from(JSON.stringify(v.container)),v.inputs.passphraseUnicode)
  } else {
    wallet.create(randomBytes(32).toString('hex'),1n)
  }
  const identity = JSON.parse(wallet.g3Identity())
  const setup = mode === 'existing' ? fixed('./d0-account.json') : null
  if (setup && setup.identity.pair !== identity.pair) throw Error('fixture mismatch')
  emit({identity, setup_account_proof:setup?.account_proof ?? null})
  const input = createInterface({input:process.stdin,crlfDelay:Infinity,terminal:false})
  try {
    for await (const line of input) {
      try {
        if (Buffer.byteLength(line)>8192) throw Error()
        const q = JSON.parse(line)
        // Exact round-trip rejects duplicate properties and unsafe numeric conversions.
        if (JSON.stringify(q)!==line) throw Error()
        const fields = Object.keys(q).sort().join(',')
        if (q.op==='cancel' && fields==='op') {
          review.cancel()
          emit({cancelled:true})
        } else if (q.op==='prepare' && fields==='intent,op,state' && q.intent.mode===mode) {
          state=JSON.stringify(q.state)
          emit(await review.prepare(JSON.stringify(q.intent)))
        } else if (q.op==='approve' && fields==='consent,op,review_id,state') {
          state=JSON.stringify(q.state)
          const output=await review.approve(q.review_id,q.consent)
          emit(output)
          break
        } else throw Error()
      } catch {
        review.cancel()
        emit({error:'g3_refused'})
      }
    }
  } finally {
    input.close()
    process.stdin.pause()
  }
} finally {
  review.cancel()
  wallet.lock()
  wallet.free()
}
