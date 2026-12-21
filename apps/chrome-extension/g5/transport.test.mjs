import assert from 'node:assert/strict'
import {connect, ID, ORIGIN, HOST} from './transport.mjs'
let permission=true
const api={runtime:{id:ID},permissions:{contains:async p=>{assert.deepEqual(p,{origins:['https://membership.castalia.test/*']});return permission}}}
globalThis.chrome=api
globalThis.location={origin:ORIGIN}
let calls=0
globalThis.fetch=async(url,opt)=>{
  assert.equal(url,HOST+paths[calls])
  assert.equal(opt.method,'POST')
  assert.equal(opt.credentials,'omit')
  assert.equal(opt.redirect,'error')
  assert.deepEqual(opt.headers,{'Content-Type':'application/json',...(calls===0?{Authorization:'Bearer '+'X'.repeat(43)}:{})})
  assert.equal(opt.body,['{}','{}','{"member":"x"}','{"identity":{},"input":{}}','{"identity":{},"input":{"request_id":"'+'1'.repeat(64)+'"}}'][calls++])
  return new Response('{"ok":true}',{headers:{'content-type':'application/json'}})
}
const paths=['/v3/directory/history/tip','/v3/membership/history/0','/v3/membership/status','/v3/registrations','/v3/registrations/receipt']
const io=connect()
await io.directory('X'.repeat(43),'tip')
await io.history(0)
await io.status({member:'x'})
await io.register({},{})
await io.receipt({},'1'.repeat(64))
await assert.rejects(async()=>io.directory('',0))
await assert.rejects(async()=>io.history('../'))
permission=false
await assert.rejects(async()=>io.history('tip'))
permission=true
globalThis.location.origin='https://membership.castalia.test:44174'
assert.throws(connect)
await assert.rejects(async()=>io.history('tip'))
assert.equal(calls,5)
console.log('Chrome transport tests passed')
