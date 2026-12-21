// Private unpacked extension only. No caller-supplied URL, headers or redirect.
export const ID='midohncidpchmiceaahadbdcfnbnalkc'
export const ORIGIN='chrome-extension://'+ID
export const HOST='https://membership.castalia.test:44174'
// Chrome match patterns do not restrict ports. All requests below use the fixed port.
export const permission={origins:['https://membership.castalia.test/*']}
export function requireExtension(){
  if(globalThis.chrome?.runtime?.id!==ID || globalThis.location?.origin!==ORIGIN)
    throw Error('wrong_extension')
}
function offset(n){
  if(n!=='tip' && !(Number.isSafeInteger(n)&&n>=0)) throw Error('bad_cursor')
  return n
}
export function connect(signal) {
  requireExtension()
  async function post(route,body,max,viewer) {
    requireExtension()
    if(!await chrome.permissions.contains(permission)) throw Error('permission_required')
    const headers={'Content-Type':'application/json'}
    if(viewer!==undefined) headers.Authorization='Bearer '+viewer
    const text=JSON.stringify(body)
    if(new TextEncoder().encode(text).length>32768) throw Error('request_size')
    const stop=AbortSignal.timeout(20000)
    const res=await fetch(HOST+'/v3/'+route,{
      method:'POST',headers,body:text,credentials:'omit',cache:'no-store',redirect:'error',
      referrerPolicy:'no-referrer',signal:signal?AbortSignal.any([signal,stop]):stop
    })
    if(res.status!==200||res.headers.get('Content-Type')?.split(';')[0]!=='application/json'){
      await res.body?.cancel()
      throw Error(res.status===503?'capacity':'unavailable')
    }
    const r=res.body.getReader(),chunks=[]
    let size=0
    try {
      for(;;){
        const {done,value}=await r.read()
        if(done)break
        size+=value.length
        if(size>max)throw Error('response_size')
        chunks.push(value)
      }
    } finally {await r.cancel()}
    if(!size||!await chrome.permissions.contains(permission))throw Error('closed')
    signal?.throwIfAborted()
    const bytes=new Uint8Array(size)
    let at=0
    for(const part of chunks){bytes.set(part,at);at+=part.length}
    return bytes
  }
  const history=(scope,n,key)=>post(scope+'/history/'+offset(n),{},n==='tip'?1024:400000,key)
  const envelope=async(route,body)=>{
    const bytes=await post(route,body,4001024)
    const raw=new TextDecoder('utf-8',{fatal:true}).decode(bytes)
    const result=JSON.parse(raw)
    if(JSON.stringify(result)!==raw)throw Error('bad_envelope')
    return result
  }
  return Object.freeze({
    directory(viewer,n){
      if(typeof viewer!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(viewer)) throw Error('viewer_required')
      return history('directory',n,viewer)
    },
    history:n=>history('membership',n),
    status:identity=>envelope('membership/status',identity),
    register:(identity,input)=>envelope('registrations',{identity,input}),
    receipt:(identity,request_id)=>envelope('registrations/receipt',{identity,input:{request_id}})
  })
}
