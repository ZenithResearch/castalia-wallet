// Deliberately separate from the normal build, install and publishing pipelines.
// Run from this directory. Inputs are SHA-pinned review packets, never imported proofs.
import {readFileSync as read,writeFileSync as write,mkdirSync} from 'node:fs'
import {stripTypeScriptTypes} from 'node:module'
import {join,isAbsolute} from 'node:path'
import {createHash} from 'node:crypto'
import assert from 'node:assert/strict'
import {inputs} from './inputs.mjs'
import {ID,ORIGIN,HOST,permission} from './transport.mjs'

const [plan,privateTest,reader,signer,network,out]=process.argv.slice(2)
assert([plan,privateTest,reader,signer,out].every(isAbsolute))
const hash=buf=>createHash('sha256').update(buf).digest('hex')
const entry=JSON.parse(read(privateTest))
const der=Buffer.from(entry.key,'base64')
assert.equal(hash(der),'c83e7d283f27c824007031325d1d0ba286bb950ac49f62075ea1af952c8ecd51')
assert.equal(entry.id,ID)
assert.equal(hash(der).slice(0,32).replace(/./g,c=>String.fromCharCode(97+parseInt(c,16))),ID)
const profiles=Object.fromEntries(['mixed','witness','paged'].map(name=>[name,inputs(plan,name)]))
assert(Object.hasOwn(profiles,network))
const info=name=>read(join(signer,name),'utf8').trim()
assert.equal(info('origin'),ORIGIN)
assert.equal(info('host'),'chrome')
assert.equal(info('policy.sha256'),hash(profiles[network].policy))
const module=read(join(reader,'sequence_bg.wasm'))
const bindings=read(join(reader,'sequence.js'))
assert.equal(hash(module),'9085bcedcfd0ffe5fd5c2427391b4c9e59cb8dd1a4f0639d4636b06ab04effdf')
assert.equal(hash(bindings),'cd79ae3ebfe5f967787db7ba60bb0b878c33d7e07045c309cc908c951a6d6a22')
const w=read(join(signer,'wallet_bg.wasm'))
// Check the actual build, including a missing signing API or metadata swapped from another host.
assert(w.includes(Buffer.from(ORIGIN)) && w.includes(Buffer.from(info('policy.sha256'))))
const exports=new Set(WebAssembly.Module.exports(new WebAssembly.Module(w)).map(v=>v.name))
for(const name of ['prepareG3','approveG3','cancelG3','g3Identity'])assert(exports.has('wasmwallet_'+name))
for(const name of ['sign','signDreggPq','prepareDirectJoin'])assert(!exports.has('wasmwallet_'+name))
mkdirSync(out)
const put=(name,body)=>write(join(out,name),body,{flag:'wx'})
for(const name of ['index.html','page.css','page.mjs','consent.mjs','worker.mjs','reader.mjs','transport.mjs'])put(name,read(name))
for(const name of ['state/custody-state','custody-operation-queue']){
  put(name.split('/').at(-1)+'.mjs',stripTypeScriptTypes(read('../src/'+name+'.ts','utf8')))
}
put('ports.mjs',read('ports.mjs','utf8').replace('../src/state/custody-state.ts','./custody-state.mjs')
  .replace('../src/custody-operation-queue.ts','./custody-operation-queue.mjs'))
put('review.mjs',read('../../../crates/castalia-wallet-core/g3/review.mjs'))
put('client.mjs',read('client.mjs','utf8').replace('../../../crates/castalia-wallet-core/g3/review.mjs','./review.mjs'))
put('sequence.js',bindings)
put('wallet.js',read(join(signer,'wallet.js')))
const literal=b=>"Uint8Array.from(atob('"+b.toString('base64')+"'),c=>c.charCodeAt(0))"
put('profiles.mjs',[
  "import * as wasm from './sequence.js'",
  'wasm.initSync({module:'+literal(module)+'})',
  'export {wasm}',
  'export const profiles='+JSON.stringify(profiles),
  'export const network='+JSON.stringify(network)
].join('\n'))
put('wallet-bytes.mjs','export default '+literal(w))
put('manifest.json',JSON.stringify({
  manifest_version:3,version:'0.1.0',name:'Castalia Wallet · Membership QA',key:entry.key,
  permissions:['storage'],optional_host_permissions:permission.origins,
  action:{default_title:'Castalia membership QA'},background:{service_worker:'worker.mjs',type:'module'},
  content_security_policy:{extension_pages:"default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; frame-ancestors 'none'; connect-src "+HOST}
},null,2))
console.log(ID,network,hash(w),out)
