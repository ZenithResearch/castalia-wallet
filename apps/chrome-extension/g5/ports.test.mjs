import assert from 'node:assert/strict'
import {install} from './ports.mjs'
import {ID,ORIGIN} from './transport.mjs'
const event=()=>({f:[],addListener(fn){this.f.push(fn)},emit(x){for(const f of this.f)f(x)}})
const closed=[],messages=[]
const sender={id:ID,url:ORIGIN+'/index.html',origin:ORIGIN,frameId:0,documentId:'abc',tab:{id:3,url:ORIGIN+'/index.html'}}
function port(role='viewer',overrides={}){
  const p={name:'g5-'+role,sender:{...sender,...overrides},onMessage:event(),onDisconnect:event(),
    postMessage:m=>messages.push(m),disconnect(){closed.push(p)}}
  chrome.runtime.onConnect.emit(p)
  return p
}
let locks=0
globalThis.location={origin:ORIGIN}
globalThis.chrome={runtime:{id:ID,onConnect:event()},permissions:{onRemoved:event(),contains:async()=>true},
  storage:{local:{setAccessLevel:async()=>{}},onChanged:event()}}
install({wallet:{lock(){locks++},cancelG3(){}},pins:{},wasm:{}})
for(const changed of [{origin:'https://evil.test'},{frameId:1},{id:'b'.repeat(32)},{url:ORIGIN+'/bad.html'},{tab:null}]){
  const denied=port('owner',changed)
  assert(closed.includes(denied))
}
const view=port()
view.onMessage.emit({action:'unlock',password:'test'})
await new Promise(r=>setTimeout(r,10))
assert(!messages.at(-1)?.ok)
const second=port('owner')
assert(closed.includes(second))
chrome.permissions.onRemoved.emit()
assert(closed.includes(view))
const owner=port('owner')
owner.onMessage.emit({action:'directory',viewer:'A'.repeat(43)})
await new Promise(r=>setTimeout(r,10))
assert(!messages.at(-1)?.ok)
owner.onDisconnect.emit()
assert(locks>0)
console.log('Sender, frame, role, displacement, disconnect and permission tests passed')
