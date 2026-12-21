import assert from 'node:assert/strict'
import {readFileSync as read} from 'node:fs'
import {ID,ORIGIN,HOST,permission} from './transport.mjs'
const [plan,folder]=process.argv.slice(2)
const manifest=JSON.parse(read(folder+'/manifest.json'))
assert.deepEqual(manifest.permissions,['storage'])
assert.deepEqual(manifest.optional_host_permissions,permission.origins)
assert(!manifest.content_scripts && !manifest.externally_connectable && !manifest.web_accessible_resources)
assert(manifest.content_security_policy.extension_pages.endsWith('connect-src '+HOST))
const event=()=>({listeners:[],addListener(fn){this.listeners.push(fn)},emit(x){for(const f of this.listeners)f(x)}})
const load=n=>read(plan+'/G3-mixed-service/evidence/'+n+'.json')
const vector=JSON.parse(read('../../../docs/contracts/castalia-wallet-custody-v1.vector.json'))
const identity=JSON.parse(load('owner-4'))
const slot='g5.qa.castalia-encrypted-custody-v1'
const store={}
const local={
  async setAccessLevel(v){assert.equal(v.accessLevel,'TRUSTED_CONTEXTS')},
  async get(k){return {[k]:structuredClone(store[k])}},
  async set(v){Object.assign(store,structuredClone(v))}
}
globalThis.location={origin:ORIGIN}
globalThis.chrome={runtime:{id:ID,onConnect:event()},permissions:{onRemoved:event(),contains:async()=>true},
  storage:{local,onChanged:event()},action:{onClicked:event()}}
const viewer='A'.repeat(43)
let receipts=0
globalThis.fetch=async(url,request)=>{
  assert(url.startsWith(HOST+'/v3/'))
  assert.equal(request.method,'POST')
  const route=url.slice((HOST+'/v3/').length)
  assert.equal(request.headers.Authorization,route.startsWith('directory/')?'Bearer '+viewer:undefined)
  let data
  if(route==='registrations/receipt'){
    const body=JSON.parse(request.body)
    assert.deepEqual(body.identity,identity)
    receipts++
    data=JSON.stringify({kind:'registered',request_id:body.input.request_id,data:load('download-4').toString('base64')})
  }else{
    const m=/^(?:directory|membership)\/history\/(tip|[0-9]+)$/.exec(route)
    assert(m)
    assert.equal(request.body,'{}')
    data=m[1]==='tip'?JSON.stringify(JSON.parse(load('checkpoint-6')).tip):load('page-'+m[1])
  }
  return new Response(data,{headers:{'Content-Type':'application/json'}})
}
await import(folder+'/'+manifest.background.service_worker)
function open(role){
  const url=ORIGIN+'/index.html'
  const sender={id:ID,origin:ORIGIN,url,frameId:0,documentId:'fixture',tab:{id:4,url}}
  let resolve
  const p={sender,name:'g5-'+role,onDisconnect:event(),onMessage:event(),disconnect(){},
    postMessage(m){setImmediate(()=>resolve(m))}}
  chrome.runtime.onConnect.emit(p)
  return {close:()=>p.onDisconnect.emit(),async request(message){
    const response=await new Promise(r=>{resolve=r;p.onMessage.emit(message)})
    assert(response.ok,message.action)
    return response.result
  }}
}
const v=open('viewer')
const dir=await v.request({action:'directory',viewer})
assert.equal(dir.records.length,4)
assert.equal(dir.checkpoint.tip.height,6)
v.close()
const o=open('owner')
const restored=await o.request({action:'restore',password:vector.inputs.passphraseUnicode,record:JSON.stringify(vector.container)})
assert(restored.restored)
assert.equal(store[slot].publicKey,identity.keys.ed)
const unlocked=await o.request({action:'unlock',password:vector.inputs.passphraseUnicode})
assert.equal(unlocked.member,identity.member)
const backup=await o.request({action:'backup'})
assert.deepEqual(JSON.parse(backup.encryptedRecord),vector.container)
const result=await o.request({action:'status'})
assert.equal(result.kind,'registered')
assert.equal(result.record.height,4)
assert.deepEqual(await o.request({action:'status'}),result)
assert.equal(receipts,2)
o.close()
console.log('Packaged worker simulation passed with four Directory records and one restored funded receipt')
