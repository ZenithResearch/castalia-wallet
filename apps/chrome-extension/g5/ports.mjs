import {createCustodyStateManager,CUSTODY_STORAGE_KEY} from '../src/state/custody-state.ts'
import {createCustodyOperationQueue} from '../src/custody-operation-queue.ts'
import {createClient,directory} from './client.mjs'
import {bytes,requireValid} from './reader.mjs'
import {ID,ORIGIN,requireExtension,connect,permission} from './transport.mjs'

const page=ORIGIN+'/index.html'
const slot='g5.qa.'+CUSTODY_STORAGE_KEY
function senderOK(s){
  return s?.id===ID && s.origin===ORIGIN && s.url===page && s.frameId===0 &&
    !!s.documentId && Number.isInteger(s.tab?.id) && s.tab.id>=0 && (s.tab.url===undefined || s.tab.url===page)
}

export function install({wallet,wasm,pins}){
  requireExtension()
  const local=chrome.storage.local
  // Preserve the reader's byte ordering across Chrome storage round trips.
  const storage={
    async get(key){
      const value=(await local.get(key))[key]
      return {[key]:value===undefined?undefined:JSON.parse(value)}
    },
    async set(values){
      return local.set(Object.fromEntries(Object.entries(values).map(([k,v])=>[k,JSON.stringify(v)])))
    }
  }
  const queue=createCustodyOperationQueue()
  queue.setBarrier(local.setAccessLevel({accessLevel:'TRUSTED_CONTEXTS'}))
  // Separate disposable storage. Never open or overwrite a regular Chrome Wallet.
  const custody=createCustodyStateManager({
    get:async()=>({[CUSTODY_STORAGE_KEY]:(await local.get(slot))[slot]}),
    set:v=>local.set({[slot]:v[CUSTODY_STORAGE_KEY]})
  },{
    create:(password,ts)=>wallet.create(password,BigInt(ts)),
    unlock:(raw,password)=>wallet.unlock(bytes(raw),password),
    publicKey:()=>wallet.publicKey(),lock:()=>wallet.lock()
  })
  let session
  chrome.permissions.onRemoved.addListener(()=>session?.close())
  chrome.storage.onChanged.addListener((changes,area)=>{
    if(area==='local' && changes[slot]?.oldValue && session?.owner)session.close()
  })
  chrome.runtime.onConnect.addListener(port=>{
    const owner=port.name==='g5-owner'
    if((!owner && port.name!=='g5-viewer') || session || !senderOK(port.sender)){
      port.disconnect()
      return
    }
    const controller=new AbortController()
    const io=connect(controller.signal)
    let client,busy=false,backupReady=false
    const current=()=>!controller.signal.aborted && session===connection
    function guard(){requireValid(current())}
    function close(){
      if(!current())return
      controller.abort()
      client?.cancel()
      if(owner){
        wallet.lock()
        void queue.run(()=>custody.lock()).catch(()=>{})
      }
      session=undefined
      port.disconnect()
    }
    const connection={owner,close}
    session=connection
    port.onDisconnect.addListener(close)
    async function handle(message){
      guard()
      const action=message?.action
      if(!owner){
        requireValid(action==='directory')
        return directory(wasm,pins,n=>io.directory(message.viewer,n),storage,guard)
      }
      if(action==='restore'){
        requireValid(!client && typeof message.password==='string' && message.password.length>0 &&
          typeof message.record==='string')
        await custody.importEncrypted(message.record,message.password,{replaceExisting:false})
        guard()
        return {restored:true}
      }
      if(action==='create'||action==='unlock'){
        requireValid(!client && typeof message.password==='string' && message.password.length>0)
        const state=action==='create'?await custody.create(message.password,Math.floor(Date.now()/1000)):
          await custody.unlock(message.password)
        guard()
        requireValid(state.unlocked && state.publicKey===wallet.publicKey())
        client=createClient({wasm,pins,wallet,storage,io,current})
        return {member:JSON.parse(wallet.g3Identity()).member}
      }
      if(action==='backup'){
        requireValid(client)
        client.cancel()
        const record=(await local.get(slot))[slot]
        guard()
        requireValid(record.publicKey===wallet.publicKey() && typeof record.encryptedRecord==='string')
        backupReady=true
        return {encryptedRecord:record.encryptedRecord}
      }
      requireValid(client && await chrome.permissions.contains(permission))
      guard()
      if(action==='status')return client.status()
      if(action==='prepare')return client.prepare({backup:backupReady && message.backup,recovery:message.recovery})
      if(action==='approve')return client.approve(message.review_id,message.consent)
      throw Error('unsupported')
    }
    port.onMessage.addListener(message=>{
      if(message?.action==='cancel'||busy){close();return}
      busy=true
      queue.run(()=>handle(message)).then(result=>{
        if(current())port.postMessage({ok:true,result})
      },err=>{
        client?.cancel()
        if(current())port.postMessage({ok:false,error:err.message==='capacity'?'capacity':'unavailable'})
      }).finally(()=>{busy=false}).catch(close)
    })
  })
}
