import {API,checkRuntime,checkOpening} from './runtime.mjs'

const fields=['member','account','cell','pair','request_id','receipt','root','height','turn','mode']
function listings({checkpoint,records}){
  function search(query='',offset=0){
    if(typeof query!=='string'||query.length>128||!Number.isSafeInteger(offset)||offset<0)
      throw Error('bad_search')
    const needle=query.trim().toLowerCase()
    const page=[]
    for(const record of records){
      if(needle&&!fields.some(k=>Object.hasOwn(record,k)&&String(record[k]).toLowerCase().includes(needle)))continue
      if(offset>0){offset--;continue}
      const row={}
      for(const k of fields)if(Object.hasOwn(record,k))row[k]=record[k]
      page.push(Object.freeze(row))
      if(page.length===128)break
    }
    return Object.freeze(page)
  }
  return Object.freeze({checkpoint,search})
}

async function readBytes(response,max){
  if(response.status!==200||response.headers.get('Content-Type')?.split(';')[0]!=='application/json'){
    await response.body?.cancel()
    throw Error(response.status===503?'capacity':'unavailable')
  }
  if(!response.body)throw Error('closed')
  const reader=response.body.getReader(),chunks=[]
  let size=0
  try {
    for(;;){
      const {done,value}=await reader.read()
      if(done)break
      size+=value.length
      if(size>max)throw Error('response_size')
      chunks.push(value)
    }
  } finally {await reader.cancel()}
  if(!size)throw Error('closed')
  const bytes=new Uint8Array(size)
  let at=0
  for(const part of chunks){bytes.set(part,at);at+=part.length}
  return bytes
}

export function installedAccess({binding,wasm,pins,descriptor,replay,proof}){
  const requireExtension=()=>checkRuntime(binding)
  requireExtension()
  checkOpening(wasm,pins,descriptor)
  const permission=Object.freeze({origins:Object.freeze([API+'/*'])})
  const guard=signal=>{
    requireExtension()
    signal?.throwIfAborted()
  }
  async function permitted(signal){
    guard(signal)
    if(!await chrome.permissions.contains(permission))throw Error('permission_required')
    guard(signal)
  }
  function connect(signal){
    guard(signal)
    async function request(route,options,max){
      await permitted(signal)
      const stop=AbortSignal.timeout(20000)
      const deadline=signal?AbortSignal.any([signal,stop]):stop
      const response=await fetch(API+'/v3/'+route,{
        ...options,credentials:'omit',cache:'no-store',redirect:'error',
        referrerPolicy:'no-referrer',signal:deadline
      })
      const bytes=await readBytes(response,max)
      await permitted(deadline)
      return bytes
    }
    const history=scope=>async(...args)=>{
      const [n]=args
      if(args.length!==1||!(n==='tip'||(Number.isSafeInteger(n)&&n>=0)))throw Error('bad_cursor')
      return request(scope+'/history/'+n,{method:'GET'},n==='tip'?1024:400000)
    }
    async function envelope(route,value){
      const body=JSON.stringify(value)
      if(!body||new TextEncoder().encode(body).length>32768)throw Error('request_size')
      const bytes=await request(route,{
        method:'POST',headers:{'Content-Type':'application/json'},body
      },4001024)
      const raw=new TextDecoder('utf-8',{fatal:true}).decode(bytes)
      const result=JSON.parse(raw)
      if(JSON.stringify(result)!==raw)throw Error('bad_envelope')
      return result
    }
    return Object.freeze({
      directory:history('directory'),
      history:history('membership'),
      status:identity=>envelope('membership/status',identity),
      register:(identity,input)=>envelope('registrations',{identity,input}),
      receipt:(identity,request_id)=>envelope('registrations/receipt',{identity,input:{request_id}})
    })
  }

  // Run read under the trusted worker's existing checkpoint writer queue.
  function openPublic(storage,signal){
    const current=()=>guard(signal)
    current()
    const key='g5.tip.'+pins.floor.network
    const load=async()=>(await storage.get(key))[key]
    return Object.freeze({
      async read(){
        const {directory}=connect(signal)
        const saved=await load()
        const result=await replay(wasm,pins,directory,{saved,guard:current})
        if(JSON.stringify(await load())!==JSON.stringify(saved))throw Error('checkpoint_changed')
        await permitted(signal)
        await storage.set({[key]:result.checkpoint})
        if(JSON.stringify(await load())!==JSON.stringify(result.checkpoint))throw Error('checkpoint_write')
        await permitted(signal)
        return listings(result)
      },
      async verify(file,paged=false){
        current()
        const record=await proof(wasm,pins,file,paged)
        current()
        return record
      }
    })
  }
  return Object.freeze({permission,requireExtension,connect,openPublic})
}
