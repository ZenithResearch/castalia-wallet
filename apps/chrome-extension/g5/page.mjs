import {mountRegistrationReview} from './consent.mjs'
import {permission,requireExtension} from './transport.mjs'
import {wasm,profiles,network} from './profiles.mjs'
import {proof} from './reader.mjs'
requireExtension()
if(window.top!==window || location.pathname!=='/index.html')throw Error('frame')
const el=id=>document.getElementById(id)
const say=(id,text)=>{el(id).textContent=text}
const click=(id,fn)=>el(id).addEventListener('click',event=>{
  if(event.isTrusted && !document.hidden)void fn()
})
const describe=r=>'Member '+r.member+'\nMembership cell '+r.cell+'\nRegistered at height '+r.height+
  '\nRequest '+r.request_id+'\nReceipt '+r.receipt
for(const name of Object.keys(profiles)){
  el('profile').add(new Option(name+' · '+JSON.parse(profiles[name].policy).genesis.slice(0,16),name))
}
el('profile').value=network
say('network','Test network '+network+' · '+JSON.parse(profiles[network].policy).genesis)
click('verify',async()=>{
  const file=el('file').files[0]
  if(!file)return say('evidence','Choose a JSON or NDJSON file first.')
  for(const id of ['file','profile','verify'])el(id).disabled=true
  say('evidence','Checking signed history locally…')
  try{
    const r=await proof(wasm,profiles[el('profile').value],file,/\.ndjson$/i.test(file.name))
    say('evidence','Verified historical registration\n'+describe(r))
  }catch{say('evidence','Could not verify this file against the selected network.')}
  finally{for(const id of ['file','profile','verify'])el(id).disabled=false}
})
for(const id of ['file','profile'])el(id).onchange=()=>say('evidence','')
click('allow',async()=>{
  try{say('directory',await chrome.permissions.request(permission)?'Gateway allowed.':'Permission declined.')}
  catch{say('directory','Permission unavailable.')}
})

let port,role,review,busy=false
function clearReview(){
  review?.()
  review=undefined
}
function close(message='Wallet locked. Check any pending request before trying again.'){
  const p=port
  port=undefined
  p?.disconnect()
  clearReview()
  for(const id of ['viewer','password'])el(id).value=''
  for(const id of ['backup','recovery'])el(id).checked=false
  for(const id of ['identity','result','directory'])say(id,'')
  el('owner').hidden=true
  el('backup').disabled=true
  el('restoreFile').value=''
  busy=false
  say('notice',message)
}
function render(result){
  if(role==='viewer'){
    say('directory','Verified '+result.records.length+' registrations through height '+result.checkpoint.tip.height)
    for(const r of result.records){
      const row=document.createElement('article')
      row.textContent=describe(r)
      el('directory').append(row)
    }
  }else if(result.restored){
    say('notice','Test Wallet restored and locked. Unlock to check its registration.')
  }else if(result.encryptedRecord){
    const url=URL.createObjectURL(new Blob([result.encryptedRecord],{type:'application/json'}))
    const a=document.createElement('a')
    a.href=url
    a.download='castalia-test-wallet.json'
    a.click()
    setTimeout(()=>URL.revokeObjectURL(url),30000)
    el('backup').disabled=false
    say('notice','Confirm only after you have checked the saved file.')
  }else if(result.review_id){
    clearReview()
    try {
      review=mountRegistrationReview(el('review'),result,message=>{
        if(el('backup').checked && el('recovery').checked)send('owner',message)
        else close('Review closed.')
      },close,'test units')
    } catch { close('Review unavailable. Unlock to check again.') }
  }else if(result.kind==='registered')say('result',describe(result.record))
  else if(result.kind==='ready')say('result','Ready for '+(result.mode==='new'?'a new account.':'funded account reuse.'))
  else if(result.kind)say('result',(result.kind==='pending'?'Pending. Check again by original ID.':'Displaced request. Stop for reconciliation.')+'\n'+result.request_id)
  else{el('owner').hidden=false;say('identity','Member '+result.member)}
}
function send(next,message){
  if(busy)return
  if(port && next!==role)close('')
  if(!port){
    role=next
    const p=port=chrome.runtime.connect({name:'g5-'+role})
    p.onDisconnect.addListener(()=>{if(p===port)close()})
    p.onMessage.addListener(reply=>{
      if(port!==p)return
      busy=false
      if(!reply.ok){
        const text=reply.error==='capacity'?'Sponsor capacity unavailable.':'Could not complete the check. Confirm permission and unlock. Check any pending receipt before retrying.'
        say(role==='viewer'?'directory':'notice',text)
        return
      }
      say('notice','')
      render(reply.result)
    })
  }
  clearReview()
  busy=true
  say('result','')
  say(next==='viewer'?'directory':'notice','Checking…')
  port.postMessage(message)
}
click('read',()=>{
  const viewer=el('viewer').value
  el('viewer').value=''
  send('viewer',{action:'directory',viewer})
})
for(const action of ['create','unlock'])click(action,()=>{
  if(!el('owner').hidden)return
  const password=el('password').value
  el('password').value=''
  send('owner',{action,password})
})
click('restore',async()=>{
  const file=el('restoreFile').files[0]
  if(busy||!el('owner').hidden||!file||file.size>1048576)return say('notice','Choose a test Wallet up to 1 MiB before unlocking.')
  const password=el('password').value
  el('password').value=''
  el('restoreFile').value=''
  try{
    const record=await file.text()
    if(!document.hidden && el('owner').hidden)send('owner',{action:'restore',password,record})
  }catch{say('notice','Could not read the test Wallet.')}
})
click('save',()=>send('owner',{action:'backup'}))
click('status',()=>send('owner',{action:'status'}))
click('prepare',()=>{
  if(!el('backup').checked||!el('recovery').checked)return say('notice','Confirm backup and recovery first.')
  send('owner',{action:'prepare',backup:true,recovery:'same-keys'})
})
for(const id of ['backup','recovery'])el(id).onchange=()=>{if(busy||review)close('Review canceled.')}
click('cancel',()=>close())
window.addEventListener('pagehide',()=>close())
document.addEventListener('visibilitychange',()=>{if(document.hidden)close()})
