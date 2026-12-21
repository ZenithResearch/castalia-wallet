// Controlled DOM adapter for popup wiring, not a browser or trusted-event source.
import {readFile} from 'node:fs/promises';
import vm from 'node:vm';
import {createHandoff} from '../../WebAssets/handoff.mjs';
const source = await readFile(new URL('../../WebAssets/popup.mjs',import.meta.url),'utf8');
const expectedImport="import {createHandoff} from './handoff.mjs';";
if (!source.startsWith(expectedImport)) throw Error('Review popup import before adapting the harness');
class Hub {
  listeners = new Map();
  addEventListener(type,fn,options={}) {const list=this.listeners.get(type)??[];list.push({fn,once:options.once});this.listeners.set(type,list);}
  emit(type,props={}) {
    for (const entry of [...(this.listeners.get(type)??[])]) {
      entry.fn({isTrusted:true,button:0,...props});
      if(entry.once)this.listeners.set(type,this.listeners.get(type).filter(x=>x!==entry));
    }
  }
}
class Element extends Hub {
  disabled=false;hidden=false;textContent='';dataset={};focused=false;
  focus(){this.focused=true;}
  click(props={}){if(!this.disabled)this.emit('click',props);}
}
export function popup(options={}) {
  const opens=[], forbidden=[];
  const block=(name)=>{forbidden.push(name);throw Error('Forbidden side effect: '+name);};
  const my=new Element(), directory=new Element(), review=new Element(), destination=new Element(), proceed=new Element(), cancel=new Element(), status=new Element();
  my.dataset.handoff='my-castalia';directory.dataset.handoff='directory';
  my.disabled=directory.disabled=proceed.disabled=true;review.hidden=true;
  const elements={review,destination,proceed,cancel,status};
  const document=Object.assign(new Hub(),{
    hidden:false,
    querySelector:()=>options.flag===null?null:{content:options.flag??'enabled'},
    querySelectorAll:()=>[my,directory],
    getElementById:(id)=>elements[id],
  });
  Object.defineProperty(document,'cookie',{get:()=>block('cookie')});
  const window=Object.assign(new Hub(),{
    open:(...args)=>{opens.push(args);if(options.openThrows)throw Error('blocked');return null;},
  });
  window.top=options.frame?{}:window;
  const context={createHandoff,window,document,location:Object.freeze({href:options.url??'safari-web-extension://offline-qa/WebAssets/popup.html'})};
  for (const name of ['fetch','XMLHttpRequest','WebSocket','setTimeout','setInterval']) {
    context[name]=window[name]=()=>block(name);
  }
  for (const name of ['localStorage','sessionStorage','chrome','browser','navigator','opener']) {
    Object.defineProperty(window,name,{get:()=>block(name)});
    Object.defineProperty(context,name,{get:()=>block(name)});
  }
  if(!options.noScript)vm.runInNewContext(source.slice(expectedImport.length),context,{timeout:1000,filename:'popup.mjs (offline DOM adapter)'});
  return {my,directory,review,destination,proceed,cancel,status,document,window,opens,forbidden};
}
