import test from 'node:test'
import assert from 'node:assert/strict'
import {API} from './runtime.mjs'
import {installedAccess} from './wire.mjs'
import {proof,replay} from '../reader.mjs'
import {readFileSync} from 'node:fs'

const binding={id:'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',publicKey:'fixture-only'}
const origin='chrome-extension://'+binding.id
const manifest={manifest_version:3,version:'0.0.14',optional_host_permissions:[API+'/*'],
  content_security_policy:{extension_pages:'connect-src '+API}}
const pins={trusted:JSON.stringify({site:{profile:'castalia/site-opening/v1',xmss_root:'12'.repeat(32),deployment_domain:'fixture'},
  opening:{genesis:'genesis',opening:'opening'}}),payer:'payer',policy:'{"genesis":"genesis"}',floor:{network:'fixture'}}
const wasm={site_opening_json:()=>JSON.stringify({deployment_domain:'fixture',sponsor:'payer',opening:'opening',genesis:'genesis'})}
const response=(data='{}',status=200)=>new Response(data,{status,headers:{'Content-Type':'application/json'}})
function setup(t,overrides={}) {
  const previous={chrome:globalThis.chrome,location:globalThis.location,fetch:globalThis.fetch}
  t.after(()=>Object.assign(globalThis,previous))
  const calls=[]
  const config={allowed:true,respond:()=>response()}
  globalThis.location={origin}
  globalThis.chrome={runtime:{id:binding.id,getURL:path=>origin+path,getManifest:()=>manifest},
    permissions:{contains:async value=>{
      assert.deepEqual(value,{origins:[API+'/*']})
      return config.allowed
    }}}
  globalThis.fetch=async(url,options)=>{
    calls.push({url,options})
    return config.respond(url,options)
  }
  const inputs={binding,wasm,pins,descriptor:new Uint8Array([0]),replay,proof,...overrides}
  const access=installedAccess(inputs)
  return {access,config,calls,inputs}
}
test('both public collections use anonymous GET for tip and offset only',async t=>{
  const {access,calls}=setup(t)
  const io=access.connect()
  for(const [method,scope] of [['directory','directory'],['history','membership']]){
    for(const cursor of ['tip',0,7]){
      assert.deepEqual(await io[method](cursor),new TextEncoder().encode('{}'))
      const {url,options}=calls.at(-1)
      assert.equal(url,API+'/v3/'+scope+'/history/'+cursor)
      assert.equal(options.method,'GET')
      assert.equal(options.credentials,'omit')
      assert.equal(options.redirect,'error')
      assert.equal(options.cache,'no-store')
      assert.equal(options.referrerPolicy,'no-referrer')
      assert(!('body' in options) && !('headers' in options))
    }
    for(const cursor of ['../','0',-1,0.5,Number.MAX_SAFE_INTEGER+1,{},null])
      await assert.rejects(async()=>io[method](cursor))
    await assert.rejects(async()=>io[method]('tip','extra'))
    await assert.rejects(async()=>io[method]('X'.repeat(43),0))
  }
  assert.equal(calls.length,6)
})
test('membership operations retain their separate JSON POST envelopes',async t=>{
  const {access,calls}=setup(t)
  const io=access.connect()
  const id={member:'fixture'}
  await io.status(id)
  await io.register(id,{request_id:'test'})
  await io.receipt(id,'test')
  assert.deepEqual(calls.map(({url,options:o})=>{
    assert.equal(o.method,'POST')
    assert.equal(o.credentials,'omit')
    assert.deepEqual(o.headers,{'Content-Type':'application/json'})
    return [url,JSON.parse(o.body)]
  }),[[API+'/v3/membership/status',id],[API+'/v3/registrations',{identity:id,input:{request_id:'test'}}],
    [API+'/v3/registrations/receipt',{identity:id,input:{request_id:'test'}}]])
  await assert.rejects(io.register(id,{data:'x'.repeat(32768)}),/size/)
  assert.equal(calls.length,3)
})
test('size, status, origin, reader, abort and permission checks fail closed',async t=>{
  const {access,calls,config,inputs}=setup(t)
  const io=access.connect()
  for(const [cursor,size] of [['tip',1024],[0,400000]]){
    config.respond=()=>response('a'.repeat(size))
    assert.equal((await io.history(cursor)).length,size)
    config.respond=()=>response('a'.repeat(size+1))
    await assert.rejects(io.directory(cursor),/size/)
  }
  for(const invalid of [()=>response(''),()=>response('{}',503),()=>new Response('text')]){
    config.respond=invalid
    await assert.rejects(io.history('tip'))
  }
  config.respond=()=>{config.allowed=false;return response()}
  await assert.rejects(io.directory(0))
  const n=calls.length
  await assert.rejects(io.directory(0))
  config.allowed=true
  const aborted=new AbortController()
  aborted.abort()
  await assert.rejects(async()=>access.connect(aborted.signal).history(0))
  assert.throws(()=>installedAccess({...inputs,wasm:{}}))
  location.origin=API
  await assert.rejects(io.history(0))
  assert.equal(calls.length,n)
})
test('public access has no writer or Wallet and searches only verified public fields locally',async t=>{
  const record={member:'abcd',account:'1234',cell:'5678',height:1,privateNote:'never search this'}
  const {access,calls,config}=setup(t,{
    async replay(_wasm,_pins,get,{saved}){
      assert.equal(saved,undefined)
      await get('tip')
      return {checkpoint:{height:1},records:[record]}
    },
    async proof(){return 'offline'}
  })
  const values={}
  const storage={get:async()=>values,set:async v=>Object.assign(values,v)}
  const view=access.openPublic(storage)
  assert.deepEqual(Object.keys(view).sort(),['read','verify'])
  const result=await view.read()
  assert.equal(result.search().length,1)
  assert.equal(result.search('ABC')[0].account,'1234')
  assert.equal(result.search('1234')[0].member,'abcd')
  assert.equal(result.search('never').length,0)
  assert(!('privateNote' in result.search()[0]))
  assert.throws(()=>result.search('x'.repeat(129)))
  assert.throws(()=>result.search('',-1))
  assert.deepEqual(values['g5.tip.fixture'],{height:1})
  config.allowed=false
  assert.equal(await view.verify(new Blob(['{}'])),'offline')
  assert.equal(calls.length,1)
  assert.equal(calls[0].url,API+'/v3/directory/history/tip')
})
test('installed adapter has no trial transport dependency',()=>{
  const src=readFileSync(new URL('review.mjs',import.meta.url),'utf8')
  assert.doesNotMatch(src,/\.\.\/transport\.mjs|function offset\(/)
  assert.match(src,/installedAccess/)
  const wire=readFileSync(new URL('wire.mjs',import.meta.url),'utf8')
  assert.doesNotMatch(wire,/Bearer|Authorization|membership\.castalia\.test|viewer/i)
})
test('failed replay, changed checkpoint or lost permission cannot commit stale evidence',async t=>{
  const key='g5.tip.fixture'
  let saved={height:1},writes=0,mode
  const storage={get:async()=>({[key]:saved}),set:async()=>{writes++}}
  const {access,config}=setup(t,{
    async replay(_wasm,_pins,_get,options){
      assert.deepEqual(options.saved,{height:1})
      if(mode==='rollback')throw Error('verification_failed')
      if(mode==='race')saved={height:3}
      if(mode==='revoked')config.allowed=false
      return {checkpoint:{height:2},records:[]}
    }
  })
  const view=access.openPublic(storage)
  for(const [cause,error] of [['rollback',/verification_failed/],['race',/checkpoint_changed/],['revoked',/permission_required/]]){
    mode=cause
    saved={height:1}
    await assert.rejects(view.read(),error)
    assert.equal(writes,0)
  }
  config.allowed=true
  mode='discard'
  await assert.rejects(view.read(),/checkpoint_write/)
  assert.equal(writes,1)
})
test('search pages are bounded and offline proofs never update the live checkpoint',async t=>{
  const records=Array.from({length:130},(_,height)=>({height,member:'abc'+height}))
  const {access,calls}=setup(t,{replay:async()=>({records,checkpoint:{height:130}})})
  const data={}
  const result=await access.openPublic({get:async()=>data,set:async v=>Object.assign(data,v)}).read()
  assert.equal(result.search('ABC').length,128)
  assert.deepEqual(result.search('abc',128).map(r=>r.height),[128,129])
  assert.equal(result.search('abc129',1).length,0)
  assert.throws(()=>{result.search()[0].member='overwritten'})
  await assert.rejects(access.openPublic().verify(new Blob([])),/verification_failed/)
  assert.equal(calls.length,0)
})
