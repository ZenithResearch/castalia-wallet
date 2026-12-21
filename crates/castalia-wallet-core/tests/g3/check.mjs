// Node 24.18+, synthetic keys only, no network. Verify independently of the Rust encoder.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { randomBytes, createPublicKey, verify } from 'node:crypto'
import { pathToFileURL } from 'node:url'
import { blake3 } from '@noble/hashes/blake3.js'

import { spawn } from 'node:child_process'
import { createInterface } from 'node:readline'
import { once } from 'node:events'
import { fileURLToPath } from 'node:url'
import { createG3Review } from '../../g3/review.mjs'

const [base, profile, origin] = process.argv.slice(2)
const api = await import(pathToFileURL(base + '/wallet.js'))
api.initSync({ module: readFileSync(base + '/wallet_bg.wasm') })
globalThis.location = { origin }
globalThis.fetch = () => assert.fail('network access')
const web = profile === 'web'
const Type = web ? api.WebWalletCustody : api.WasmWallet
assert.equal(typeof Type.prototype.prepareG3, 'function')
assert.equal((web ? api.WasmWallet : api.WebWalletCustody).prototype.prepareG3, undefined)
for (const cls of [api.WasmWallet,api.WebWalletCustody]) {
  for (const method of ['sign','signDreggPq','prepareDirectJoin','approveDirectJoin','preparePublication'])
    assert.equal(cls.prototype[method], undefined)
}
const w = new Type()
const refused = f => assert.throws(f, e => e === 'g3_refused')
refused(() => w.g3Identity())
const password = randomBytes(32).toString('hex')
const encrypted = Buffer.from(w.create(password,1n))
const identity = JSON.parse(w.g3Identity())
const b = h => Buffer.from(h,'hex')
const hex = bytes => Buffer.from(bytes).toString('hex')
const u = n => { const x = Buffer.alloc(8); x.writeBigUInt64LE(BigInt(n)); return x }
const d = (label,...parts) => Buffer.from(blake3(Buffer.concat(parts),{context:Buffer.from(label)}))
const length = b('a0070000')
const pair = k => d('dregg-hybrid-id-v1',b(k.ed),length,b(k.pq))
const addr = (k,t) => d('dregg-cell-id-v1',b(k.ed),t)
const pk = (raw,pq=false) => createPublicKey({format:'der',type:'spki',key:Buffer.concat([
  b(pq?'308207b2300b0609608648016503040312038207a100':'302a300506032b6570032100'), b(raw)])})
const fixture = mode => JSON.parse(readFileSync(new URL('./'+mode+'.json',import.meta.url)))
const zero = Buffer.alloc(32)
function check(policy,s,i,output,consent) {
  const a=output.approval, k=a.member
  assert.equal(a.profile,'castalia/account/draft-1')
  assert.equal(a.fee,s.fee)
  for (const field of ['expires','replay_id','recovery']) assert.equal(a[field],i[field])
  const asset=blake3(Buffer.from('default')), member=d('castalia-membership-id-v1',pair(k))
  const token=d('castalia-membership-token-v0',member)
  assert.equal(s.member_pair,hex(pair(k)))
  const pq=pk(k.pq,true)
  function pqValid(message,signature,domain) {
    assert(verify(null,message,{key:pq,context:Buffer.from(domain)},signature))
    assert(!verify(null,message,{key:pq,context:Buffer.from('other')},signature))
  }
  function create(t,sig) {
    const msg=d('dregg-cell-pq-creation-v1',addr(k,t),b(k.ed),t,length,b(k.pq))
    assert.equal(b(sig).length,3309)
    pqValid(msg,b(sig),'dregg-hybrid-turn-v1')
    return d('castalia/account/create-hybrid/draft-1',msg,u(0),b(sig))
  }
  const reuse=i.mode==='existing'
  if (reuse) assert.equal(a.account_proof,null)
  const first=reuse?b(s.account.leaf):create(asset,a.account_proof)
  const second=create(token,a.membership_proof)
  const domain='castalia/account/member/draft-1', custom=i.recovery!=='same-keys'
  const bytes=Buffer.concat([b(policy.genesis),b(policy.federation),pair(policy.validator),pair(policy.authority),
    b(policy.rules),pair(policy.sponsor),addr(policy.sponsor,asset),asset,b(policy.recipient),u(s.fee),
    u(s.height),b(s.root),s.receipt?b(s.receipt):zero,u(s.nonce),s.previous?b(s.previous):zero,
    u(i.expires),b(i.replay_id),member,pair(k),addr(k,asset),token,addr(k,token),Buffer.from([+reuse]),
    first,second,Buffer.from([+custom]),custom?b(i.recovery):zero])
  assert.equal(bytes.length,706)
  const msg=d(domain,bytes)
  assert.equal(hex(msg),consent)
  const sig=a.member_signature
  assert(verify(null,msg,pk(k.ed),b(sig.ed)))
  pqValid(msg,b(sig.pq),domain)
  assert.equal(output.request_id,hex(d('castalia/account/admission/draft-1',msg,b(sig.ed),b(sig.pq))))
  assert.equal(a.admission_signature,undefined)
}
for (const mode of ['new','existing']) {
  const v=fixture(mode)
  const {admission_signature,...approval}=v.approval
  check(v.policy,v.state,v.intent,{approval,request_id:v.expected.request_id},v.expected.consent)
  const decision=b(v.expected.request_id)
  assert(verify(null,decision,pk(v.policy.authority.ed),b(admission_signature.ed)))
  assert(verify(null,decision,{key:pk(v.policy.authority.pq,true),
    context:Buffer.from('castalia/account/admission/draft-1')},b(admission_signature.pq)))
  assert.equal('ca1/'+hex(d('castalia/account/memo/draft-1',decision,b(admission_signature.ed),
    b(admission_signature.pq))),v.expected.memo)
}
const {policy,state,intent}=fixture('new')
state.member_pair=identity.pair
const args=()=>[policy,state,intent].map(v=>JSON.stringify(v))
const prepare=()=>JSON.parse(w.prepareG3(...args()))
const approve=(r,...current)=>JSON.parse(w.approveG3(r.token,r.summary.consent,...current))
const fresh=()=>{ intent.replay_id=hex(randomBytes(32));return prepare() }
const original = args()
// Exercise the actual host exports and verify the signed bytes independently.
function checkDeadlines() {
  const H = 2 ** 40 + 7
  const tip = {...state, height:H, receipt:'91'.repeat(32), nonce:2, previous:'35'.repeat(32)}
  const params = (s,i) => [original[0],JSON.stringify(s),JSON.stringify(i)]
  const review = (s,i) => JSON.parse(w.prepareG3(...params(s,i)))
  const sign = (s,expires,expected=expires) => {
    const i = {...intent,expires,replay_id:hex(randomBytes(32))}
    const p = review(s,i)
    assert.equal(p.summary.expires,expected)
    const out = approve(p,...params(s,i))
    check(policy,s,{...i,expires:expected},out,p.summary.consent)
  }
  for (const expires of [H-1,H,H+1801,null,H+0.5,Number.MAX_SAFE_INTEGER+1])
    refused(()=>review(tip,{...intent,expires}))
  sign(tip,H+1799)
  const replaced = {...tip,nonce:0,previous:null}
  sign(replaced,H+1800)
  sign({...replaced,height:7},107)
  const max = Number.MAX_SAFE_INTEGER
  sign({...tip,height:max-1},max)
  if (web) sign(replaced,undefined,H+1800)
  else refused(()=>review(replaced,{...intent,expires:undefined}))
  refused(()=>review({...tip,height:max-1},{...intent,expires:undefined}))
  refused(()=>review({...tip,height:max-1},{...intent,expires:max+1}))
  const i = {...intent,expires:H+1800}
  for (const [s2,i2] of [
    [{...tip,height:H+1,receipt:'92'.repeat(32)},i],
    [tip,{...i,expires:H+1799}],
    [replaced,i]
  ]) {
    const p = review(tip,i)
    refused(()=>approve(p,...params(s2,i2)))
    refused(()=>approve(p,...params(tip,i)))
  }
  console.log(profile,'deadline bounds, payer lag and replacement, signatures and review invalidation passed')
}
checkDeadlines()
for (const mutate of [
  ([p])=>{p.genesis='34'.repeat(32)}, ([,s])=>{s.member_pair='00'.repeat(32)},
  ([,s])=>{s.pending='unknown'}, ([,s])=>{s.registration='present'},
  ([,s])=>{delete s.pending}, ([,s])=>{s.root='AA'.repeat(32)}, ([,s])=>{s.fee=0},
  ([,s])=>{s.fee=Number.MAX_SAFE_INTEGER+1}, ([,s])=>{s.fee=1.2}, ([,s])=>{s.nonce=1}, ([,s])=>{s.receipt='11'.repeat(32)},
  ([,,i])=>{delete i.recovery}, ([,,i])=>{i.recovery='00'.repeat(32)},
  ([,,i])=>{i.expires=0}, ([,,i])=>{i.mode='existing'}, ([,,i])=>{i.hash='11'.repeat(32)}
]) {
  const values=original.map(v=>JSON.parse(v));mutate(values)
  refused(()=>w.prepareG3(...values.map(v=>JSON.stringify(v))))
}
refused(()=>w.prepareG3(original[0],original[1].replace('{','{"pending":null,'),original[2]))
for (const invalidate of [
  () => w.cancelG3(),
  ...(web ? [() => w.restoreFromRecoveryKey(w.recoveryKey(),password,3n)] : []), () => { w.lock(); w.unlock(encrypted,password) },
  () => w.unlock(encrypted,password), () => w.create(password,2n),
  () => assert.throws(()=>w.unlock(encrypted,password+'x')),
  () => refused(()=>w.prepareG3('',original[1],original[2])),
  () => fresh(),
  r => refused(()=>approve(r,original[0]+' ',args()[1],args()[2])),
  r => refused(()=>approve(r,args()[0],args()[1],JSON.stringify({...intent,expires:intent.expires+1}))),
  r => refused(()=>w.approveG3(r.token,'00'.repeat(32),...args())),
  r => refused(()=>w.approveG3('00'.repeat(32),r.summary.consent,...args())),
  r => refused(()=>approve(r,args()[0],JSON.stringify({...state,fee:1}),args()[2])),
  r => {globalThis.location.origin='https://wrong.invalid';refused(()=>approve(r,...args()));globalThis.location.origin=origin},
  r => {const old=Date.now;Date.now=()=>old()+121000;try{refused(()=>approve(r,...args()))}finally{Date.now=old}}
]) {
  const r=fresh()
  const captured=args()
  invalidate(r)
  refused(()=>approve(r,...captured))
  refused(()=>approve(r,...args()))
  w.unlock(encrypted,password)
}
for (const mode of ['new','existing']) {
  if (mode==='existing') {
    Object.assign(state,{height:4,nonce:2,previous:'ab'.repeat(32),receipt:'cd'.repeat(32),fee:7383,
      account:{address:identity.account,pair:identity.pair,leaf:'22'.repeat(32)}})
    Object.assign(intent,{mode,recovery:'55'.repeat(32)})
    for (const field of ['address','pair','leaf']) {
      const account={...state.account,[field]:'00'.repeat(32)}
      refused(()=>w.prepareG3(args()[0],JSON.stringify({...state,account}),args()[2]))
    }
  }
  const r=fresh()
  assert(!JSON.stringify(r).includes('_proof'))
  assert.equal(r.summary.account,identity.account)
  assert.equal(r.summary.cell,identity.cell)
  assert.equal(r.summary.mode,mode)
  assert.equal(r.summary.member_cost,0)
  assert.deepEqual(r.summary.operations,mode==='new'?['create-account','create-membership']:['create-membership'])
  assert.equal(r.summary.recovery,intent.recovery)
  assert.equal(r.summary.fee,state.fee)
  assert.equal(r.summary.expires,intent.expires)
  const out=approve(r,...args())
  check(policy,state,intent,out,r.summary.consent)
  refused(()=>approve(r,...args()))
  refused(prepare)
}
w.lock()

console.log(profile,'G3 signatures, 2 public fixtures, review invalidation and replay passed')
// Exercise the actual CLI rather than mocking its verification boundary.
const policyText=JSON.stringify(policy)
const stateText=JSON.stringify(state)
const intentText=JSON.stringify({...intent,replay_id:hex(randomBytes(32))})
w.unlock(encrypted,password)
let enabled=true, read=()=>stateText
const gate=createG3Review({wallet:w,policy:policyText,isCurrent:()=>enabled,readVerifiedState:()=>read()})
enabled=false
await assert.rejects(gate.prepare(intentText))
enabled=true
for (const reason of ['cancel','revoked','changed','double','replace']) {
  const p=await gate.prepare(intentText)
  assert(!('token' in p))
  const wait=Promise.withResolvers()
  read=()=>wait.promise
  const pending=gate.approve(p.review_id,p.summary.consent)
  read=()=>stateText
  if (reason==='cancel') gate.cancel()
  if (reason==='revoked') enabled=false
  if (reason==='double') await assert.rejects(gate.approve(p.review_id,p.summary.consent))
  if (reason==='replace') await gate.prepare(intentText)
  wait.resolve(reason==='changed'?JSON.stringify({...state,fee:9999}):stateText)
  await assert.rejects(pending)
  enabled=true
  gate.cancel()
}
w.lock()
w.free()
for (const mode of ['new','existing']) {
  const child=spawn(process.execPath,['--permission','--allow-fs-read=*',fileURLToPath(new URL('./driver.mjs',import.meta.url)),
    base,process.argv[5],mode],{stdio:['pipe','pipe','inherit']})
  const exit=once(child,'exit')
  const lines=createInterface({input:child.stdout})[Symbol.asyncIterator]()
  const recv=async()=>JSON.parse((await lines.next()).value)
  const send=q=>child.stdin.write(JSON.stringify(q)+'\n')
  try {
    const {identity:owner,setup_account_proof}=await recv()
    const v=fixture(mode),s=v.state,i=v.intent
    s.member_pair=owner.pair
    if(mode==='existing') {
      s.account.address=owner.account
      s.account.pair=owner.pair
      const defaultToken=blake3(Buffer.from('default'))
      const msg=d('dregg-cell-pq-creation-v1',b(owner.account),b(owner.keys.ed),defaultToken,length,b(owner.keys.pq))
      assert(verify(null,msg,{key:pk(owner.keys.pq,true),context:Buffer.from('dregg-hybrid-turn-v1')},b(setup_account_proof)))
    } else assert.equal(setup_account_proof,null)
    const begin={op:'prepare',state:s,intent:i}
    send(begin)
    const r=await recv()
    assert(r.summary && !r.token)
    const finish=p=>({op:'approve',review_id:p.review_id,consent:p.summary.consent,state:s})
    send({op:'cancel'})
    assert((await recv()).cancelled)
    send(finish(r))
    assert.equal((await recv()).error,'g3_refused')
    send(begin)
    const p=await recv()
    send(finish(p))
    const output=await recv()
    check(policy,s,i,output,p.summary.consent)
    child.stdin.end()
    assert.equal((await exit)[0],0)
  } finally {child.stdin.end()}
}
console.log(profile,'worker cancellation during recheck, permission loss and both disposable driver modes passed')
