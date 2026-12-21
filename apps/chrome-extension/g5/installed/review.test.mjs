import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync, mkdtempSync, writeFileSync, symlinkSync, rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {createHash} from 'node:crypto'
import {spawnSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'
import {verifyIdentity, reviewSite, prepareInstalled} from './review.mjs'
import {checkOpening, checkRuntime, API, WEB, validateId} from './runtime.mjs'
import {ID as trial, HOST as qa} from '../transport.mjs'

const sha=b=>createHash('sha256').update(b).digest('hex')
// Reuse the non-Store installation string in the public access-request vector.
const fixture='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
const control='abcdefghijklmnopabcdefghijklmnop'
test('absent identity stops before reading site inputs or producing output',()=>{
  assert.throws(()=>prepareInstalled({get site(){assert.fail('read before ID')}}),/Store item/)
  const cmd=spawnSync(process.execPath,[fileURLToPath(new URL('review.mjs',import.meta.url))],
    {encoding:'utf8',env:{...process.env,CASTALIA_CHROME_MEMBERSHIP_ID:control}})
  assert.equal(cmd.status,1)
  assert.equal(cmd.stdout,'')
  assert.match(cmd.stderr,/Store item/)
})
test('no QA, fixed control, malformed ID or dashboard secret is an identity',()=>{
  for(const id of [undefined,null,'',trial,control,'A'.repeat(32),'z'.repeat(32),trial+'\n','chrome-extension://'+trial])
    assert.throws(()=>validateId(id))
  // Use existing public test text, never generate or retrieve a Store ID.
  for(const pem of [undefined,'','-----BEGIN PRIVATE KEY-----','-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----'])
    assert.throws(()=>verifyIdentity(fixture,pem),/PUBLIC KEY/)
})
test('extension check rejects no binding, a Web page or the QA extension',()=>{
  assert.equal(API,'https://node.castalia.zenith-research.ca')
  assert.equal(WEB,'https://castalia.zenith-research.ca')
  assert.notEqual(API,qa)
  assert.throws(()=>checkRuntime())
  assert.throws(()=>checkRuntime({id:trial}))
  assert.throws(()=>checkRuntime({id:control}))
})
test('independently pinned site required, no substituted, partial, linked or QA inputs',()=>{
  const dir=mkdtempSync(join(tmpdir(),'chrome-site-'))
  try {
    const file=join(dir,'site.json')
    const spec={version:1,origin:WEB,api:API,domain:'castalia.zenith-research.ca',files:{}}
    for(const changed of [{api:qa},{api:API+'/'},{origin:API},{domain:'castalia-executor-qa-test'},{version:2},{}]){
      const raw=JSON.stringify({...spec,...changed})
      writeFileSync(file,raw)
      assert.throws(()=>reviewSite(dir,'0'.repeat(64)),/digest/)
      assert.throws(()=>reviewSite(dir,sha(raw)),/site|files/)
    }
    const original=readFileSync(file)
    writeFileSync(join(dir,'elsewhere'),original)
    rmSync(file)
    symlinkSync('elsewhere',file)
    assert.throws(()=>reviewSite(dir,sha(original)),/file/)
  }finally{rmSync(dir,{recursive:true,force:true})}
})

test('public certificate cannot stand in for a matching Store key',async()=>{
  const {X509Certificate}=await import('node:crypto')
  const {rootCertificates}=await import('node:tls')
  const pem=new X509Certificate(rootCertificates[0]).publicKey.export({type:'spki',format:'pem'})
  assert.throws(()=>verifyIdentity(fixture,pem),/disagree/)
  assert.throws(()=>verifyIdentity(fixture,pem+pem),/PUBLIC KEY/)
  assert.throws(()=>verifyIdentity(trial,pem),/Store item/)
})

test('runtime guard checks browser ID, URL, host grants and development mirror key',t=>{
  // Unit-test the runtime guard only. This fixture cannot pass verifyIdentity.
  const binding={id:fixture,publicKey:'fixture-only'}
  const origin='chrome-extension://'+fixture
  const good={manifest_version:3,version:'0.0.14',content_security_policy:{extension_pages:'connect-src '+API},optional_host_permissions:[API+'/*']}
  let m=good
  const runtime={id:fixture,getURL:path=>origin+path,getManifest:()=>m}
  const previous={chrome:globalThis.chrome,location:globalThis.location}
  t.after(()=>Object.assign(globalThis,previous))
  globalThis.chrome={runtime}
  globalThis.location={origin}
  checkRuntime(binding)
  for(const csp of ['', 'connect-src *','connect-src '+API+' '+WEB,'connect-src '+API+'; CONNECT-SRC *']){
    m={...good,content_security_policy:{extension_pages:csp}}
    assert.throws(()=>checkRuntime(binding),/connect-src/)
  }
  m={...good,version:'0.0.13'}
  assert.throws(()=>checkRuntime(binding),/draft/)
  m={...good,key:binding.publicKey}
  checkRuntime(binding)
  for(const bad of [{manifest_version:2},{key:'other'},{host_permissions:[API+'/*']},
    {optional_host_permissions:[]},{optional_host_permissions:['https://*/*']},
    {optional_host_permissions:[API+'/*',qa+'/*']}]){
    m={...good,...bad}
    assert.throws(()=>checkRuntime(binding),/permission/)
  }
  m=good
  for(const wrong of [WEB,API,qa,origin+'.invalid','chrome-extension://'+trial]){
    globalThis.location={origin:wrong}
    assert.throws(()=>checkRuntime(binding),/origin/)
  }
  globalThis.location={origin}
  runtime.id=trial
  assert.throws(()=>checkRuntime(binding),/origin/)
  runtime.id=fixture
  runtime.getURL=()=>WEB+'/'
  assert.throws(()=>checkRuntime(binding),/origin/)
})

test('a missing site reader or rejected opening cannot enable transport',()=>{
  const descriptor=new Uint8Array([0])
  const trusted=JSON.stringify({site:{profile:'castalia/site-opening/v1',xmss_root:'12'.repeat(32),deployment_domain:'fixture'},
    opening:{genesis:'genesis',opening:'opening'}})
  const pins={trusted,payer:'payer',policy:'{"genesis":"genesis"}'}
  const record={deployment_domain:'fixture',genesis:'genesis',opening:'opening',sponsor:'payer'}
  const reader=value=>({site_opening_json:(b,d)=>{
    assert.equal(new TextDecoder().decode(b),trusted)
    assert.equal(d,descriptor)
    return JSON.stringify(value)
  }})
  checkOpening(reader(record),pins,descriptor)
  assert.throws(()=>checkOpening({},pins,descriptor),/reader/)
  for(const k of Object.keys(record))
    assert.throws(()=>checkOpening(reader({...record,[k]:'changed'}),pins,descriptor),/rejected/)
  assert.throws(()=>checkOpening(reader(null),pins,descriptor),/rejected/)
})

test('explicit v2 reaches the pinned reader and v1 retains its XMSS root',()=>{
  const descriptor=new Uint8Array([0])
  const opening={genesis:'genesis',opening:'opening'}
  const record={deployment_domain:'fixture',...opening,sponsor:'payer'}
  for(const site of [
    {profile:'castalia/site-opening/v1',xmss_root:'12'.repeat(32)},
    {profile:'castalia/site-opening/v2'}
  ]){
    const trusted=JSON.stringify({site:{...site,deployment_domain:'fixture'},opening})
    const pins={trusted,payer:'payer',policy:'{"genesis":"genesis"}'}
    const wasm={site_opening_json:()=>JSON.stringify(record)}
    checkOpening(wasm,pins,descriptor)
    for(const field of Object.keys(record))
      assert.throws(()=>checkOpening({site_opening_json:()=>JSON.stringify({...record,[field]:'wrong'})},pins,descriptor))
    assert.throws(()=>checkOpening({site_opening_json:()=>null},pins,descriptor))
  }
})

test('mixed profiles fail before the reader is called',()=>{
  for(const site of [
    {profile:'castalia/site-opening/v3'},
    {profile:'castalia/site-opening/v1'},
    {profile:'castalia/site-opening/v1',xmss_root:null},
    {profile:'castalia/site-opening/v1',xmss_root:'00'.repeat(32)},
    {profile:'castalia/site-opening/v2',xmss_root:null},
    {profile:'castalia/site-opening/v2',xmss_root:'12'.repeat(32)}
  ]){
    assert.throws(()=>checkOpening({site_opening_json:()=>assert.fail('reader called')},
      {trusted:JSON.stringify({site})},new Uint8Array([0])),/profile/)
  }
})
