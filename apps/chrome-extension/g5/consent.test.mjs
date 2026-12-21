import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {ID, ORIGIN} from './transport.mjs'
import {mountRegistrationReview, mountOwnerReview, disclosure} from './consent.mjs'

class Element {
  constructor(tag) { this.tag=tag; this.children=[]; this.hidden=false }
  append(...nodes) { for(const node of nodes){ this.children.push(node); node.parentNode=this } }
  replaceChildren(...nodes) { for(const node of this.children)node.parentNode=null; this.children=[]; this.append(...nodes) }
  setAttribute(name,value) { this[name]=value }
  addEventListener(name,fn) { this[name]=fn }
  checkVisibility() { return !!this.parentNode && !this.hidden && !this.parentNode.hidden }
}
const read=name=>readFileSync(new URL(name,import.meta.url),'utf8')
const entry=mode=>({review_id:'review-'+mode,expires_ms:Date.now()+60000,summary:{
  mode,member:'member-id',account:'account-id',fee:1,payer:'payer',height:4,expires:1804,
  genesis:'network',consent:'original-digest'
}})
function setup(t,mode,installed=false) {
  const old={chrome:globalThis.chrome,location:globalThis.location,document:globalThis.document}
  globalThis.chrome={runtime:{id:ID}}
  globalThis.location={origin:ORIGIN}
  globalThis.document={hidden:false,createElement:tag=>new Element(tag)}
  const panel=new Element('div'),sent=[]
  const result=entry(mode)
  let disconnect
  const port={name:'g5-owner',postMessage:msg=>sent.push(msg),onDisconnect:{
    addListener:f=>{disconnect=f},removeListener:()=>{disconnect=undefined}
  }}
  const cancel=()=>sent.push('closed')
  const dispose=installed ? mountOwnerReview(panel,result,port,cancel) :
    mountRegistrationReview(panel,result,port.postMessage,cancel,'test units')
  t.after(()=>{ dispose(); Object.assign(globalThis,old) })
  const find=id=>panel.children.find(node=>node.id===id)
  return {panel,sent,result,dispose,disconnect,button:find('approve'),notice:find('disclosure'),effects:find('effects')}
}

for(const mode of ['new','existing']) {
  test(mode+' installed owner port sees disclosure before any approval',t=>{
    const {panel,button,notice,effects,result,sent}=setup(t,mode,true)
    assert(notice.checkVisibility())
    assert.equal(notice.textContent,disclosure)
    assert.match(effects.textContent,/computrons/)
    assert.deepEqual(sent,[])
    button.click({isTrusted:true})
    assert.deepEqual(sent,[{action:'approve',review_id:result.review_id,consent:result.summary.consent}])
    assert(panel.hidden)
  })
  test(mode+' review makes the permanent linkage visible before the original one-use approval',t=>{
    const {panel,sent,button,notice,effects,result}=setup(t,mode)
    assert(notice.checkVisibility())
    assert.equal(notice.tag,'p')
    assert.equal(notice.textContent,disclosure)
    assert.match(disclosure,/permanent signed registration/i)
    assert.match(disclosure,/Anyone can link your Wallet public keys, founding account and Member ID/)
    assert.match(disclosure,/without a Directory viewer code/)
    assert.match(disclosure,/Your name and profile stay private unless you share them separately/)
    assert.equal(panel.children.indexOf(notice)+1,panel.children.indexOf(button))
    assert.equal(button['aria-describedby'],notice.id)
    assert.match(effects.textContent,/Founding account account-id/)
    assert.match(effects.textContent,/Member ID member-id/)
    assert.match(effects.textContent,mode==='new'?/Create an account/:/funded account unchanged/)
    button.click({isTrusted:false})
    assert.deepEqual(sent,[])
    button.click({isTrusted:true})
    button.click({isTrusted:true})
    assert.deepEqual(sent,[{action:'approve',review_id:result.review_id,consent:result.summary.consent}])
    assert(panel.hidden)
  })
}
test('installed viewer and disconnected owner cannot approve',t=>{
  const {panel,result,button,sent,disconnect}=setup(t,'existing',true)
  assert.throws(()=>mountOwnerReview(panel,result,{name:'g5-viewer'},()=>{}),/owner/)
  disconnect()
  button.click({isTrusted:true})
  assert.deepEqual(sent,[])
})
for(const condition of ['hidden','changed','expired','cancelled','background','origin']) {
  test('no approval when '+condition,t=>{
    const {button,notice,sent,dispose}=setup(t,'existing')
    if(condition==='hidden')notice.hidden=true
    if(condition==='changed')notice.textContent='Join'
    if(condition==='expired')t.mock.method(Date,'now',()=>Number.MAX_SAFE_INTEGER)
    if(condition==='cancelled')dispose()
    if(condition==='background')document.hidden=true
    if(condition==='origin')location.origin='https://castalia.zenith-research.ca'
    button.click({isTrusted:true})
    assert(!sent.some(msg=>msg?.action==='approve'))
  })
}
test('private and installed paths both include the review, with no private page in the installed path',()=>{
  assert.match(read('page.mjs'),/mountRegistrationReview\(/)
  assert.doesNotMatch(read('page.mjs'),/action:\s*['"]approve/)
  assert.match(read('package.mjs'),/'consent.mjs'/)
  assert.match(read('installed/review.mjs'),/registrationReviewSource.*consent\.mjs/)
  assert.doesNotMatch(read('installed/review.mjs'),/index\.html|page\.mjs/)
  assert.doesNotMatch(read('consent.mjs'),/Disposable|private test|test units|g5\.qa\./i)
  assert.match(read('index.html'),/permanent signed registration without a Directory viewer code/)
  assert.doesNotMatch(read('index.html'),/key pair and membership public|id="approve"/)
})
