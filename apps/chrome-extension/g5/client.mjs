import {createG3Review} from '../../../crates/castalia-wallet-core/g3/review.mjs'
import {encode,digest,requireValid,replay,recoverProof} from './reader.mjs'

const equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b)
const random=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,'0')).join('')
export const checkpointKey=pins=>'g5.tip.'+pins.floor.network
export const markerKey=(pins,pair)=>'g5.receipt.'+pins.floor.network+'.'+pair
async function load(storage,key){return (await storage.get(key))[key]}
async function persist(storage,key,value){
  await storage.set({[key]:value})
  requireValid(equal(value,await load(storage,key)))
}

// Run only in the trusted worker's single-writer queue. The viewer has no signer.
export async function directory(wasm,pins,get,storage,guard){
  const key=checkpointKey(pins)
  const result=await replay(wasm,pins,get,{saved:await load(storage,key),guard})
  guard()
  await persist(storage,key,result.checkpoint)
  guard()
  return result
}

export function createClient({wasm,wallet,pins,io,storage,current}){
  const {keys,pair,member}=JSON.parse(wallet.g3Identity())
  const identity={keys,pair,member}
  const key=markerKey(pins,pair), tipKey=checkpointKey(pins)
  const policy=JSON.parse(pins.policy)
  let active, generation=0
  function guard(expected){
    requireValid(expected===generation && current() && JSON.parse(wallet.g3Identity()).pair===pair)
  }
  function cancel(){
    generation++
    active?.gate.cancel()
    active=undefined
  }
  async function inspect(epoch){
    const check=()=>guard(epoch)
    check()
    const prior=await load(storage,key)
    check()
    if(prior!==undefined){
      requireValid(['pending','registered','superseded'].includes(prior?.kind))
      digest(prior.request_id)
      if(prior.reference)requireValid(prior.reference.request_id===prior.request_id)
    }
    const saved=await load(storage,tipKey)
    check()
    const data=await replay(wasm,pins,io.history,{identity,saved,pending:prior?.reference,guard:check})
    check()
    await persist(storage,tipKey,data.checkpoint)
    check()
    const {registered,review,outcome}=data
    const request=prior?.request_id??registered?.request_id
    if(request && registered)requireValid(registered.request_id===request)
    if(prior?.kind==='registered')requireValid(registered && equal(prior.record,registered))
    if(outcome?.kind==='superseded'){
      // No automatic retry or removal of the signed losing request.
      await persist(storage,key,{...prior,kind:'superseded'})
      check()
      return {kind:'superseded',request_id:request}
    }
    const response=request?await io.receipt(identity,request):await io.status(identity)
    check()
    requireValid(Object.keys(response).sort().join()==='data,kind,request_id')
    if(request)requireValid(response.request_id===request)
    if(registered){
      requireValid(response.kind==='registered' && (!outcome||outcome.kind==='registered'))
      await recoverProof(wasm,pins,io.history,registered,response.data,check)
      const result={kind:'registered',request_id:request,record:registered}
      await persist(storage,key,result)
      check()
      return result
    }
    if(response.kind==='pending'){
      requireValid(response.data==='')
      digest(response.request_id)
      const result={kind:'pending',request_id:response.request_id}
      if(!prior)await persist(storage,key,result)
      check()
      return result
    }
    requireValid(!prior && !outcome && response.request_id===null)
    const funded=review.account!==null
    requireValid(response.kind===(funded?'funded':'opening') &&
      response.data===(funded?'verified-history':''))
    for(const [field,value] of Object.entries(policy)) requireValid(equal(review[field],value))
    const {height,root,receipt,nonce,previous,account,member_pair,fee,registration}=review
    const state={height,root,receipt,nonce,previous,account,member_pair,fee,registration,pending:null}
    return {kind:'ready',review,state,mode:funded?'existing':'new'}
  }
  async function status(){
    cancel()
    const result=await inspect(generation)
    return result.kind==='ready'?{kind:'ready',mode:result.mode,member}:result
  }
  async function prepare(options){
    cancel()
    const epoch=generation
    requireValid(options?.backup===true && options.recovery==='same-keys')
    const start=await inspect(epoch)
    guard(epoch)
    requireValid(start.kind==='ready')
    // The trusted reader supplies every signed field. No applicant-provided state or hash.
    const expires=start.state.height+1800
    requireValid(Number.isSafeInteger(expires))
    let first=true
    const gate=createG3Review({wallet,policy:pins.policy,isCurrent:()=>current()&&epoch===generation,
      readVerifiedState:async()=>{
        const now=first?start:await inspect(epoch)
        first=false
        guard(epoch)
        requireValid(now.kind==='ready' && equal(now.review,start.review))
        return JSON.stringify(now.state)
      }})
    active={gate,epoch,review:start.review}
    try{
      const r=await gate.prepare(JSON.stringify({mode:start.mode,expires,replay_id:random(),recovery:'same-keys'}))
      guard(epoch)
      requireValid(r.summary.payer===pins.payer && r.summary.member===member &&
        r.summary.expires===expires && r.summary.fee===start.state.fee && r.summary.member_cost===0)
      return r
    }catch(e){cancel();throw e}
  }
  async function approve(id,consent){
    requireValid(active)
    const {gate,epoch,review}=active
    try{
      guard(epoch)
      const input=await gate.approve(id,consent)
      guard(epoch)
      const evidence=encode({...input.approval,admission_signature:null})
      const reference=JSON.parse(wasm.pending_reference_json(encode(review),evidence))
      requireValid(reference && reference.request_id===input.request_id)
      requireValid(await load(storage,key)===undefined)
      guard(epoch)
      await persist(storage,key,{kind:'pending',request_id:input.request_id,reference})
      guard(epoch)
      // Exactly one dispatch. A lost response leaves the reference for lookup only.
      const result=await io.register(identity,input)
      guard(epoch)
      requireValid(result.request_id===input.request_id)
      return await inspect(epoch)
    }finally{cancel()}
  }
  return {status,prepare,approve,cancel}
}
