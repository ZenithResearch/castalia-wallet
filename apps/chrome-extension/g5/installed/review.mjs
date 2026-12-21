// Node-only input checks. No fetch, Wallet construction, key generation or package writes.
import { createHash, createPublicKey } from 'node:crypto'
import { lstatSync, readFileSync } from 'node:fs'
import { isAbsolute, join } from 'node:path'
import { isDeepStrictEqual } from 'node:util'
import { API, WEB, validateId, checkSiteProfile } from './runtime.mjs'

const sha = data => createHash('sha256').update(data).digest('hex')
const digest = s => typeof s === 'string' && /^(?!0{64}$)[a-f0-9]{64}$/.test(s)
const text = b => new TextDecoder('utf-8', {fatal:true}).decode(b)
const json = b => JSON.parse(text(b))
const same = isDeepStrictEqual
function check(ok, reason) {
  if (!ok) throw Error(reason)
}
function read(path, max = 65536) {
  check(typeof path === 'string' && isAbsolute(path), 'Absolute input file required')
  const info = lstatSync(path)
  check(info.isFile() && info.size > 0 && info.size <= max, 'Invalid input file')
  const data = readFileSync(path)
  check(data.length === info.size, 'Input changed')
  return data
}
function pinned(dir, name, expected) {
  check(digest(expected), 'Missing review digest')
  const data = read(join(dir, name), name.endsWith('.json') ? 65536 : 16 * 1024 * 1024)
  check(sha(data) === expected, 'Wrong input digest for ' + name)
  return data
}

// Compare the supplied ID with the SPKI prefix. Never assign or print a derived ID.
export function verifyIdentity(id, pem) {
  validateId(id)
  check(typeof pem === 'string' && pem.length <= 8192 &&
    /^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END PUBLIC KEY-----(?:\r?\n)?$/.test(pem),
    'Expected one dashboard PUBLIC KEY')
  let der
  try {
    der = createPublicKey(pem).export({format:'der',type:'spki'})
  } catch {
    throw Error('Invalid dashboard PUBLIC KEY')
  }
  const publicKey = der.toString('base64')
  check(publicKey === pem.split('-----')[2].replace(/[\r\n]/g,''), 'Noncanonical dashboard key')
  const fingerprint = sha(der)
  const prefix = Array.from(id, c => (c.charCodeAt(0) - 97).toString(16)).join('')
  check(fingerprint.startsWith(prefix), 'Store item and public key disagree')
  return Object.freeze({id, publicKey, fingerprint, origin:'chrome-extension://' + id})
}

export function reviewSite(dir, expected) {
  const site = json(pinned(dir,'site.json',expected))
  check(site.version === 1 && site.origin === WEB && site.api === API &&
    typeof site.domain === 'string' && /^[a-z0-9.-]{1,128}$/.test(site.domain) &&
    !site.domain.startsWith('castalia-executor-qa-'), 'Wrong site profile')
  const names = ['policy.json','opening.json','trusted.json','descriptor.json','target.json',
    'checkpoint.json','wallet.js','wallet_bg.wasm','sequence.js','sequence_bg.wasm']
  check(same(Object.keys(site.files ?? {}).sort(), names.sort()), 'Wrong site files')
  const files = Object.fromEntries(names.map(n => [n,pinned(dir,n,site.files[n])]))
  const obj = name => json(files[name+'.json'])
  const trusted = obj('trusted'), opening = obj('opening'), descriptor = obj('descriptor')
  const target = obj('target'), floor = obj('checkpoint')
  checkSiteProfile(trusted.site)
  check(
    trusted.site.deployment_domain === site.domain && descriptor.deployment_domain === site.domain &&
    same(trusted.opening, opening) && opening.genesis === site.files['descriptor.json'] &&
    digest(opening.federation) && opening.federation === descriptor.federation_id &&
    digest(descriptor.player_grant) && digest(descriptor.fee_well) &&
    Array.isArray(trusted.additional_sponsors) && digest(trusted.rules) &&
    trusted.rules !== 'f89217eda95fe629e4ec384026388793b40b3a7c98808965990f427f1a68f20d' &&
    same(obj('policy'), {
      genesis:opening.genesis, federation:opening.federation,
      validator:{ed:opening.validator,pq:opening.validator_pq}, authority:trusted.authority,
      rules:trusted.rules, sponsor:opening.payer, recipient:descriptor.fee_well
    }), 'Wrong site authority')
  check(same(target,floor.tip) && digest(floor.network) && digest(floor.history) &&
    Number.isSafeInteger(target.height) && target.height >= 0 && digest(target.root) &&
    (target.height ? digest(target.receipt) : target.root === opening.opening && target.receipt === null),
    'Wrong site checkpoint')
  const sequence = files['sequence_bg.wasm']
  check(sequence.includes(site.files['trusted.json']) &&
    WebAssembly.Module.exports(new WebAssembly.Module(sequence)).some(e => e.name === 'site_opening_json'),
    'Site reader required')
  // The Web signer is checked for profile consistency and never returned to Chrome.
  check(files['wallet_bg.wasm'].includes(WEB) && files['wallet_bg.wasm'].includes(site.files['policy.json']),
    'Wrong site Web signer')
  return {
    pins:{trusted:text(files['trusted.json']), policy:text(files['policy.json']), floor, payer:descriptor.player_grant},
    descriptor:files['descriptor.json'], reader:sequence, readerJS:files['sequence.js']
  }
}

function transport(binding) {
  return [
    "import {installedAccess} from './wire.mjs'",
    "import {wasm,pins,descriptor} from './profiles.mjs'",
    "import {replay,proof} from './reader.mjs'",
    'const binding=Object.freeze('+JSON.stringify(binding)+')',
    'export const ID=binding.id, ORIGIN=binding.origin',
    "export {API as HOST} from './runtime.mjs'",
    'export const {permission,requireExtension,connect,openPublic}=installedAccess({binding,wasm,pins,descriptor,replay,proof})'
  ].join('\n')
}

// Main supplies independent pins for the site manifest and the separate Chrome signer.
// Neither comes from the QA package, proof bytes, Chrome storage or the API.
export function prepareInstalled(options = {}) {
  const binding = verifyIdentity(options.id,options.pem)
  const site = reviewSite(options.site,options.siteSHA256)
  const signer = pinned(options.signer,'wallet_bg.wasm',options.signerSHA256)
  const signerJS = pinned(options.signer,'wallet.js',options.bindingsSHA256)
  const meta = name => text(read(join(options.signer,name),256)).trim()
  const policyHash = sha(site.pins.policy)
  check(meta('host') === 'chrome' && meta('origin') === binding.origin &&
    meta('policy.sha256') === policyHash && signer.includes(binding.origin) && signer.includes(policyHash),
    'Chrome signer identity or policy mismatch')
  const names = new Set(WebAssembly.Module.exports(new WebAssembly.Module(signer)).map(e => e.name))
  for (const method of ['g3Identity','prepareG3','approveG3','cancelG3'])
    check(names.has('wasmwallet_'+method), 'G3 Chrome signer required')
  for (const method of ['sign','signDreggPq','prepareDirectJoin','approveDirectJoin','preparePublication'])
    check(!names.has('wasmwallet_'+method), 'Mixed signing profile')
  check(!names.has('webwalletcustody_prepareG3'), 'Web signer in Chrome')
  const wireSource = text(readFileSync(new URL('./wire.mjs',import.meta.url)))
  const readerSource = text(readFileSync(new URL('../reader.mjs',import.meta.url)))
  const registrationReviewSource = text(readFileSync(new URL('../consent.mjs',import.meta.url)))
  return {...site,binding,signer,signerJS,transportSource:transport(binding),wireSource,readerSource,registrationReviewSource}
}

if (import.meta.main) {
  try {
    const [id,path,...extra] = process.argv.slice(2)
    validateId(id)
    check(extra.length === 0, 'Expected item ID and dashboard PUBLIC KEY file')
    const {fingerprint,origin} = verifyIdentity(id,text(read(path,8192)))
    console.log(JSON.stringify({identityOnly:true,origin,fingerprint,activation:false}))
  } catch (error) {
    console.error(error.code ? 'Cannot read dashboard PUBLIC KEY file' : error.message)
    process.exitCode = 1
  }
}
