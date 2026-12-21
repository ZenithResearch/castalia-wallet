// All evidence crosses the Rust boundary as bytes. A file never updates the live witness.
export const bytes=s=>new TextEncoder().encode(s)
export const encode=v=>bytes(JSON.stringify(v))
export function requireValid(ok){if(!ok)throw Error('verification_failed')}
export function digest(s){
  requireValid(typeof s==='string' && /^[a-f0-9]{64}$/.test(s))
  return Uint8Array.from(s.match(/../g),b=>parseInt(b,16))
}
function checked(raw){
  const value=JSON.parse(raw)
  requireValid(value)
  return value
}
export async function proof(wasm,pins,blob,paged=false){
  const trust=bytes(pins.trusted)
  if(!paged){
    requireValid(blob.size>0 && blob.size<=3000000)
    return checked(wasm.history_proof_json(trust,new Uint8Array(await blob.arrayBuffer())))
  }
  // Bound the current line, even when the source never emits a newline.
  let reader,used=0
  const line=new Uint8Array(400000)
  try {
    for(let pos=0;pos<blob.size;pos+=65536){
      const chunk=new Uint8Array(await blob.slice(pos,pos+65536).arrayBuffer())
      let start=0
      while(start<chunk.length){
        const end=chunk.indexOf(10,start)
        const part=chunk.subarray(start,end<0?chunk.length:end)
        requireValid(used+part.length<=(reader?400000:1024))
        line.set(part,used)
        used+=part.length
        if(end<0)break
        const data=line.subarray(0,used)
        if(reader)requireValid(reader.push_json(data))
        else {
          reader=wasm.RegistrationPages.start(trust,data)
          requireValid(reader)
        }
        start=end+1
        used=0
      }
    }
    requireValid(reader && !used)
    return checked(reader.finish_json())
  } finally { reader?.free() }
}

export async function replay(wasm,pins,get,{saved,identity,pending,guard=()=>{}}={}){
  guard()
  const target=await get('tip')
  guard()
  const floor=pins.floor
  const open=checkpoint=>{
    const h=wasm.AdmissionHistory.start(bytes(pins.trusted),target,encode(checkpoint))
    requireValid(h)
    return h
  }
  const h=open(floor)
  let witness
  try {
    if(saved && JSON.stringify(saved)!==JSON.stringify(floor)){
      requireValid(saved.tip.height>=floor.tip.height)
      witness=open(saved)
    }
    const payer=digest(pins.payer)
    if(pending)requireValid(h.watch_pending(encode(pending),encode(identity.keys),payer))
    const tip=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(target))
    let cursor=0
    while(cursor<tip.height){
      const page=await get(cursor)
      guard()
      requireValid(h.push_json(page) && (!witness||witness.push_json(page)))
      const next=checked(h.cursor_json()).height
      requireValid(Number.isSafeInteger(next)&&next>cursor)
      cursor=next
    }
    const checkpoint=checked(h.finish_json())
    if(witness)requireValid(witness.finish_json()===JSON.stringify(checkpoint))
    guard()
    if(!identity){
      const records=[]
      for(;;){
        const batch=checked(h.records_json(records.length,128))
        records.push(...batch)
        if(batch.length<128)break
      }
      return {checkpoint,records}
    }
    const outcome=pending?checked(h.pending_outcome_json()):undefined
    const found=checked(h.discovery_json(encode(identity.keys),payer))
    if(found.registered){
      const r=found.registered
      requireValid(r.member===identity.member && r.pair===identity.pair)
      const original=checked(h.original_json(digest(identity.pair),digest(r.request_id)))
      requireValid(Object.keys(original).every(k=>original[k]===r[k]))
      found.registered=original
    } else requireValid(found.review?.member_pair===identity.pair)
    return {checkpoint,outcome,...found}
  } finally {h.free();witness?.free()}
}

// Reconstruct the exact historical prefix. Discard any subsequent rows on the last page.
// Verify all bytes again with the dedicated file reader before returning a receipt.
export async function recoverProof(wasm,pins,get,record,data,guard){
  let blob
  const paged=data==='pages-v1'
  if(paged){
    const {height,root,receipt,pair,request_id}=record
    const parts=[JSON.stringify({format:'castalia.registration.pages.v1',pair,request_id,target:{height,root,receipt}})+'\n']
    for(let cursor=0;cursor<height;){
      const raw=await get(cursor)
      guard()
      const text=new TextDecoder('utf-8',{fatal:true}).decode(raw)
      const page=JSON.parse(text)
      requireValid(raw.length<=400000 && page.after.height===cursor && Array.isArray(page.rows)
        && page.rows.length>=1 && page.rows.length<=4)
      if(cursor+page.rows.length>height)page.rows.length=height-cursor
      // Preserve exact input for full pages. Re-encoded partial rows are verified again.
      parts.push((cursor+page.rows.length===height?JSON.stringify(page):text)+'\n')
      cursor+=page.rows.length
    }
    blob=new Blob(parts)
  } else {
    requireValid(typeof data==='string' && data.length<=4000000)
    const raw=atob(data)
    requireValid(btoa(raw)===data)
    blob=new Blob([Uint8Array.from(raw,c=>c.charCodeAt(0))])
  }
  const result=await proof(wasm,pins,blob,paged)
  guard()
  requireValid(JSON.stringify(result)===JSON.stringify(record))
  return blob
}
