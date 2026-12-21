// Node build and offline tests only. No trust inputs from proof files or extension messages.
import {readFileSync} from 'node:fs'
import {createHash} from 'node:crypto'
import {join} from 'node:path'
import profiles from './networks.json' with {type:'json'}

export function inputs(plan, name) {
  if(!Object.hasOwn(profiles,name))throw Error('unknown_network')
  const {folder, trusted,policy,checkpoint,descriptor}=profiles[name]
  function pinned([path,digest]){
    const bytes=readFileSync(join(plan,folder,path))
    if(createHash('sha256').update(bytes).digest('hex')!==digest)throw Error('pin_mismatch')
    return bytes.toString('utf8')
  }
  return {trusted:pinned(trusted),policy:pinned(policy),floor:JSON.parse(pinned(checkpoint)),payer:JSON.parse(pinned(descriptor)).player_grant}
}
