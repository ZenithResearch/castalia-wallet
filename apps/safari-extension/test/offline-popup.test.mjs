import {test} from 'node:test';
import assert from 'node:assert/strict';
import {popup} from './support/offline-dom.mjs';
const myURL='https://castalia.zenith-research.ca/my-castalia';
const dirURL='https://castalia.zenith-research.ca/directory';
function noEffects(p){assert.deepEqual(p.opens,[]);assert.deepEqual(p.forbidden,[]);}
test('G5 bootstrap has no implicit navigation, requests, storage, profile or permission access',()=>{
  const p=popup();assert.equal(p.my.disabled,false);assert.equal(p.review.hidden,true);assert.equal(p.proceed.disabled,true);noEffects(p);
});
test('G5 exact My Castalia destination and no data transfer across review and Continue',()=>{
  const p=popup();const poison=new Proxy({},{get(){throw Error('Payload must never be read');}});
  p.my.click({detail:poison,proof:poison,pins:poison,member:poison,invitation:poison});
  assert.equal(p.destination.textContent,myURL);assert.equal(p.review.hidden,false);noEffects(p);
  p.proceed.click({detail:poison});assert.deepEqual(p.opens,[[myURL,'_blank','noopener,noreferrer']]);assert.deepEqual(p.forbidden,[]);
  assert.match(p.status.textContent,/does not confirm navigation, identity, membership or enrollment/);p.proceed.emit('click');assert.equal(p.opens.length,1);assert.match(p.status.textContent,/No handoff started/);
});
test('G5 Cancel, Escape, hidden popup and pagehide discard pending review',()=>{
  for(const action of ['cancel','escape','hidden','pagehide']){
    const p=popup();p.my.click();
    if(action==='cancel')p.cancel.click();
    if(action==='escape')p.document.emit('keydown',{key:'Escape'});
    if(action==='hidden'){p.document.hidden=true;p.document.emit('visibilitychange');}
    if(action==='pagehide')p.window.emit('pagehide');
    assert.equal(p.review.hidden,true);assert.equal(p.destination.textContent,'');assert.equal(p.proceed.disabled,true);
    p.proceed.emit('click');noEffects(p);
    if(action==='pagehide'){assert.equal(p.my.disabled,true);p.my.emit('click');p.proceed.emit('click');noEffects(p);}
  }
});
test('G5 foreign origin, framed popup, altered URL and disabled builds stay inert',()=>{
  for(const options of [{url:myURL},{url:'https://evil.example/WebAssets/popup.html'},{url:'file:///WebAssets/popup.html'},{url:'safari-web-extension://offline-qa/WebAssets/popup.html?proof=ignored'},{url:'safari-web-extension://offline-qa/WebAssets/popup.html#secret'},{url:'safari-web-extension://offline-qa:8443/WebAssets/popup.html'},{frame:true},{flag:'disabled'},{flag:null},{noScript:true}]){
    const p=popup(options);assert.equal(p.my.disabled,true);assert.equal(p.directory.disabled,true);assert.equal(p.proceed.disabled,true);
    p.my.click();p.proceed.click();noEffects(p);
    if(!options.noScript){p.my.emit('click');p.proceed.emit('click');noEffects(p);}
  }
});
test('G5 synthetic/modified events and arbitrary DOM destinations cannot navigate',()=>{
  for(const props of [{isTrusted:false},{metaKey:true},{ctrlKey:true},{altKey:true},{shiftKey:true},{button:1}]){
    const p=popup();p.my.click(props);p.proceed.emit('click',props);noEffects(p);
  }
  const p=popup();p.my.dataset.handoff='https://evil.example/?token=never';p.my.click();p.proceed.emit('click');noEffects(p);
});
test('G5 blocked open is consumed, fresh review is required and reopening retains no choice',()=>{
  const p=popup({openThrows:true});p.my.click();p.proceed.click();assert.equal(p.opens.length,1);assert.equal(p.proceed.disabled,true);
  p.proceed.emit('click');assert.equal(p.opens.length,1);assert.deepEqual(p.forbidden,[]);
  const fresh=popup();fresh.proceed.emit('click');noEffects(fresh);fresh.directory.click();fresh.my.click();assert.equal(fresh.destination.textContent,myURL);
  fresh.cancel.click();fresh.directory.click();fresh.proceed.click();assert.deepEqual(fresh.opens,[[dirURL,'_blank','noopener,noreferrer']]);
});
test('E3 null navigation handle claims neither successful navigation nor same identity',()=>{
  const p=popup();p.my.click();p.proceed.click();
  assert.match(p.status.textContent,/Handoff requested/);
  assert.match(p.status.textContent,/does not confirm navigation, identity, membership or enrollment/);
  assert.match(p.status.textContent,/select and review again/);
  assert.equal(p.proceed.disabled,true);assert.equal(p.opens.length,1);assert.deepEqual(p.forbidden,[]);
});
