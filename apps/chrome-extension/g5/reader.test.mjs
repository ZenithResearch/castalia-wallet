import assert from 'node:assert/strict'
import {readFileSync as read} from 'node:fs'
import {inputs} from './inputs.mjs'
import {proof, replay, encode} from './reader.mjs'
const [P,O]=process.argv.slice(2)
const wasm=await import(O+'/pinned/sequence.js')
wasm.initSync({module:read(O+'/pinned/sequence_bg.wasm')})
for(const [name,folder,n,proofName] of [
  ['mixed','G3-mixed-service',4,'evidence/download-6.json'],
  ['witness','G4-witness-rollback/recheck',7,'evidence/download-7.json'],
  ['paged','G3-paged-proofs/run',2,'download.ndjson']
]){
  const cfg=inputs(P,name)
  const root=P+'/'+folder+'/'
  const file=read(root+proofName)
  const paged=proofName.endsWith('.ndjson')
  const check=(bytes,c=cfg)=>proof(wasm,c,new Blob([bytes]),paged)
  const record=await check(file)
  const get=n=>read(root+'evidence/'+(n==='tip'?'target':'page-'+n)+'.json')
  const data=await replay(wasm,cfg,get)
  assert.deepEqual(data.checkpoint,cfg.floor)
  assert.equal(data.records.length,n)
  assert.deepEqual(data.records.find(r=>r.request_id===record.request_id),record)
  assert.equal(record.height,cfg.floor.tip.height)
  await assert.rejects(check(file,inputs(P,name==='mixed'?'witness':'mixed')))
  await assert.rejects(check(file.subarray(0,file.length-2)))
  await assert.rejects(replay(wasm,cfg,k=>k==='tip'?encode({...cfg.floor.tip,height:0}):get(k)))
  await assert.rejects(replay(wasm,cfg,get,{saved:{...cfg.floor,history:'11'.repeat(32)}}))
  await assert.rejects(replay(wasm,cfg,k=>k===0?Buffer.from('{}'):get(k)))
  if(paged){
    assert.equal(file.length,3231788)
    await assert.rejects(check(Buffer.concat([file,Buffer.from('{}\n')])))
    await assert.rejects(check(Buffer.alloc(1025,65)))
  }
  console.log(name,file.length,'bytes,',n,'registrations, verified height',record.height)
}
