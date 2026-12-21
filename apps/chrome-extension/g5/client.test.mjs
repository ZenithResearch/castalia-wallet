import assert from 'node:assert/strict'
import {readFileSync as read} from 'node:fs'
import {inputs} from './inputs.mjs'
import {createClient,markerKey} from './client.mjs'
import {ORIGIN} from './transport.mjs'
import {encode,replay} from './reader.mjs'
const [P,O,host='signer',launch]=process.argv.slice(2)
const wasm=await import(O+'/pinned/sequence.js')
wasm.initSync({module:read(O+'/pinned/sequence_bg.wasm')})
globalThis.location={origin:ORIGIN}
globalThis.fetch=()=>assert.fail('network')
const signer=await import(O+'/'+host+'/wallet.js')
signer.initSync({module:read(O+'/'+host+'/wallet_bg.wasm')})
const preflight=launch?await import(O+'/module/reader.js'):null
if(preflight)preflight.initSync({module:read(O+'/module/reader_bg.wasm')})
const gateway=launch?await import(launch+'/ops/account/member_preflight.cjs'):null
let checked=0
const fixtures=P+'/G3-mixed-service/evidence/'
const load=name=>read(fixtures+name+'.json')
const pins=inputs(P,'mixed')
const key=JSON.parse(read('../../../docs/contracts/castalia-wallet-custody-v1.vector.json'))
const wallet=new signer.WasmWallet()
function open(){wallet.unlock(encode(key.container),key.inputs.passphraseUnicode)}
open()
const {member,pair,keys}=JSON.parse(wallet.g3Identity())
const identity={member,pair,keys}
assert.deepEqual(identity,JSON.parse(load('owner-4')))
let live=true,height=3,attempts=0,lookup=0,reply,received
const entries=new Map()
const storage={
  async get(k){return {[k]:structuredClone(entries.get(k))}},
  async set(values){for(const [k,v] of Object.entries(values))entries.set(k,structuredClone(v))}
}
function network(){
  const cfg={...pins,floor:JSON.parse(load('checkpoint-0'))}
  const get=n=>n==='tip'?encode(JSON.parse(load('checkpoint-'+height)).tip):load('page-'+n)
  const io={
    history:get,
    status:async id=>reply??{kind:id.pair===pair?'funded':'opening',request_id:null,data:id.pair===pair?'verified-history':''},
    async register(id,input){
      attempts++
      assert(JSON.stringify([...entries.values()]).includes(input.request_id))
      assert(Buffer.byteLength(JSON.stringify({identity:id,input}))<=32768)
      assert.deepEqual(Object.keys(input).sort(),['approval','request_id'])
      assert.deepEqual(Object.keys(input.approval).sort(),
        'profile member account_proof membership_proof fee expires replay_id recovery member_signature'.split(' ').sort())
      if(gateway){
        const state=await replay(wasm,cfg,get,{identity:id})
        gateway.checkMember(preflight,id,state,input)
        assert.throws(()=>gateway.checkMember(preflight,id,state,{...input,request_id:'0'.repeat(64)}))
        checked++
      }
      received=input
      throw Error('reply_lost')
    },
    async receipt(id,req){
      lookup++
      if(reply)return reply
      return {kind:'pending',request_id:req,data:''}
    }
  }
  return {io,pins:cfg,wasm,wallet,storage,current:()=>live}
}
const consent={backup:true,recovery:'same-keys'}
const approve=(c,r)=>c.approve(r.review_id,r.summary.consent)
let c=createClient(network())
await assert.rejects(c.prepare({...consent,backup:false}))
await assert.rejects(c.prepare({...consent,recovery:''}))
const cancelled=await c.prepare(consent)
c.cancel()
await assert.rejects(approve(c,cancelled))
const wrongConsent=await c.prepare(consent)
await assert.rejects(c.approve(wrongConsent.review_id,'0'.repeat(64)))
await assert.rejects(approve(c,wrongConsent))
const displaced=await c.prepare(consent)
live=false
await assert.rejects(approve(c,displaced))
live=true
const stale=await c.prepare(consent)
height=2
await assert.rejects(approve(c,stale))
height=3
const r=await c.prepare(consent)
assert.equal(r.summary.mode,'existing')
assert.equal(r.summary.fee,7383)
assert.equal(r.summary.expires,1803)
assert.equal(r.summary.account_leaf,JSON.parse(load('funded-leaf')).leaf)
assert.equal(attempts,0)
await assert.rejects(approve(c,r))
assert.equal(attempts,1)
assert.equal(received.approval.account_proof,null)
await assert.rejects(approve(c,r))
c=createClient(network())
assert.equal((await c.status()).request_id,received.request_id)
await assert.rejects(c.prepare(consent))
assert.equal(attempts,1)
assert(lookup>0)
console.log('Funded signing, cancel, displacement, rollback, lost reply and restart passed')

// A pre-existing signed approval in this stock capture permits exact recovery.
entries.clear()
const ctx=network()
const {review}=await replay(wasm,ctx.pins,ctx.io.history,{identity})
const approval=JSON.parse(load('page-3')).rows[0].operation.approval
const reference=JSON.parse(wasm.pending_reference_json(encode(review),encode({...approval,admission_signature:null})))
assert(reference)
const id=reference.request_id
reply={kind:'registered',request_id:id,data:load('download-4').toString('base64')}
height=6
const restored=createClient(ctx)
entries.set(markerKey(pins,pair),{kind:'pending',request_id:id,reference})
const recovered=await restored.status()
assert.equal(recovered.record.request_id,id)
assert.equal(recovered.record.height,4)
assert.equal(recovered.record.pair,pair)
await assert.rejects(restored.prepare(consent))
assert.equal(attempts,1)
console.log('Existing registration and historical receipt passed')

entries.clear()
height=3
reply=undefined
wallet.lock()
wallet.create(crypto.randomUUID(),1n)
const fresh=createClient(network())
const next=await fresh.prepare(consent)
assert.equal(next.summary.mode,'new')
assert.equal(next.summary.fee,14266)
await assert.rejects(approve(fresh,next))
assert.equal(attempts,2)
assert.equal(received.approval.account_proof.length,6618)
assert.equal(received.approval.membership_proof.length,6618)
assert.equal((await createClient(network()).status()).kind,'pending')
console.log('Fresh signatures and restart passed')
wallet.lock()
wallet.free()
if(gateway){
  assert.equal(checked,2)
  console.log('Both real Wallet requests passed the launch member preflight. Wrong IDs refused.')
}
