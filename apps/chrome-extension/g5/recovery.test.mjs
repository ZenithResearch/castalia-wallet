import assert from 'node:assert/strict'
import {readFileSync as read} from 'node:fs'
import {inputs} from './inputs.mjs'
import {createClient,markerKey,directory} from './client.mjs'
import {encode,replay,recoverProof} from './reader.mjs'
const [P,O]=process.argv.slice(2)
const wasm=await import(O+'/pinned/sequence.js')
wasm.initSync({module:read(O+'/pinned/sequence_bg.wasm')})
const mixed=P+'/G3-mixed-service/evidence/'
const load=name=>read(mixed+name+'.json')
const pins=inputs(P,'mixed')
const replayPins={...pins,floor:JSON.parse(load('checkpoint-0'))}
for(const n of [3,4]){
  const identity=JSON.parse(load('owner-'+n))
  const {member,pair}=identity
  const k=markerKey(pins,pair)
  const get=h=>offset=>offset==='tip'?encode(JSON.parse(load('checkpoint-'+h)).tip):load('page-'+offset)
  const {review}=await replay(wasm,replayPins,get(n-1),{identity})
  const a=JSON.parse(load('page-'+(n-1))).rows[0].operation.approval
  const reference=JSON.parse(wasm.pending_reference_json(encode(review),encode({...a,admission_signature:null})))
  assert(reference)
  const request_id=reference.request_id
  const state={[k]:{kind:'pending',request_id,reference}}
  const storage={get:async key=>({[key]:state[key]}),set:async values=>Object.assign(state,values)}
  let proof='pages-v1',reads=0
  const ctx={wasm,pins,wallet:{g3Identity:()=>JSON.stringify(identity)},current:()=>true,storage,
    io:{history:get(6),receipt:async(id,req)=>{
      assert.equal(id.member,member)
      assert.equal(req,request_id)
      reads++
      return {kind:'registered',data:proof,request_id}
    }}}
  const bad=structuredClone(reference)
  bad.replay_id='0'.repeat(64)
  state[k].reference=bad
  await assert.rejects(createClient(ctx).status())
  assert.equal(reads,0)
  state[k].reference=reference
  proof=load('download-6').toString('base64')
  await assert.rejects(createClient(ctx).status())
  assert.equal(state[k].kind,'pending')
  proof=load('download-'+n).toString('base64')
  const result=await createClient(ctx).status()
  assert.equal(result.record.height,n)
  assert.equal(result.record.request_id,request_id)
  assert.equal(result.record.pair,pair)
  assert.equal(state[k].kind,'registered')
  proof='pages-v1'
  assert.deepEqual(await createClient(ctx).status(),result)
  await assert.rejects(directory(wasm,replayPins,get(5),storage,()=>{}))
  console.log('Verified stored reference to exact receipt, denied altered reference and mismatched proof',n)
}
const root=P+'/G3-paged-proofs/run/evidence/'
const big=inputs(P,'paged')
const get=n=>read(root+(n==='tip'?'target':'page-'+n)+'.json')
const {records}=await replay(wasm,big,get)
for(const r of records){
  const file=await recoverProof(wasm,big,get,r,'pages-v1',()=>{})
  console.log('Recovered and reverified registration prefix at',r.height,'bytes',file.size)
}
