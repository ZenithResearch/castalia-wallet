import type {WalletIdentitySection,WalletIdentityRecord} from './wallet-identities-store.js'
import {feedReviewRows,walletDataError,type FeedSection} from './wallet-feeds.js'
declare const chrome:any
const get=<T extends HTMLElement>(id:string)=>document.getElementById(id) as T
let token:string|null=null,busy=false,generation=0,revision=0,records:WalletIdentitySection|null=null,editing:string|null=null
const send=(message:unknown):Promise<any>=>new Promise((resolve,reject)=>chrome.runtime.sendMessage(message,(response:any)=>{if(chrome.runtime.lastError||!response?.ok)reject(Error(response?.error??'Wallet unavailable. Unlock the same Wallet and refresh.'));else resolve(response)}))
function list(element:HTMLElement,section:WalletIdentitySection){element.replaceChildren();for(const a of section.accounts){const row=document.createElement('li');const description=document.createElement('span');description.textContent=`${a.label} · ${a.kind} · ${a.identifier}${a.server?' · '+a.server:''}`;row.append(description);element.append(row)}if(!section.accounts.length){const row=document.createElement('li');row.textContent='No saved account descriptions.';element.append(row)}}
function feedList(element:HTMLElement,section:FeedSection|null){element.replaceChildren();for(const text of feedReviewRows(section)){const row=document.createElement('li');row.textContent=text;element.append(row)}}
function clearReview(){token=null;get('review').hidden=true;for(const id of ['summary','review-accounts','review-incoming-feeds','review-preserved-feeds'])get(id).replaceChildren()}
async function run(work:()=>Promise<void>){if(busy)return;busy=true;for(const b of Array.from(document.querySelectorAll<HTMLButtonElement>('button')))b.disabled=true;try{await work()}catch(error){get('notice').textContent=walletDataError(error instanceof Error?error.message:'Could not finish. Existing data was preserved.')}finally{busy=false;for(const b of Array.from(document.querySelectorAll<HTMLButtonElement>('button')))b.disabled=false}}
async function refresh(){const current=generation;const result=await send({type:'WALLET_IDENTITIES_READ'});if(current!==generation)return;revision=result.revision;records=result.identities;list(get('identities'),result.identities);feedList(get('saved-feeds'),result.feeds??null);const rows=Array.from(get('identities').querySelectorAll('li'));records?.accounts.forEach((a,index)=>{const row=rows[index];if(!row)return;const edit=document.createElement('button');edit.type='button';edit.textContent='Edit';edit.onclick=()=>{editing=a.accountId;get<HTMLInputElement>('label').value=a.label;get<HTMLSelectElement>('kind').value=a.kind;get<HTMLInputElement>('identifier').value=a.identifier;get<HTMLInputElement>('server').value=a.server;get('edit-heading').textContent='Edit identity';get('cancel-edit').hidden=false};const remove=document.createElement('button');remove.type='button';remove.textContent='Remove from Wallet';remove.onclick=()=>{const before=records;if(!before||!confirm('Remove this description from Wallet? Provider accounts, sessions and existing backup copies are unchanged.'))return;void run(async()=>{await send({type:'WALLET_IDENTITIES_SAVE',expected_revision:revision,identities:{...before,accounts:before.accounts.filter(x=>x.accountId!==a.accountId)}});await refresh();get('notice').textContent='Description removed locally. Save an updated Castaway file.'})};row.append(edit,remove)})}
function clearEdit(){editing=null;get<HTMLFormElement>('identity-form').reset();get('edit-heading').textContent='Add identity';get('cancel-edit').hidden=true}
get('cancel-edit').onclick=clearEdit
get<HTMLFormElement>('identity-form').onsubmit=event=>{event.preventDefault();const before=records;if(!before)return;const record:WalletIdentityRecord={accountId:editing??crypto.randomUUID(),kind:get<HTMLSelectElement>('kind').value as WalletIdentityRecord['kind'],label:get<HTMLInputElement>('label').value,identifier:get<HTMLInputElement>('identifier').value,server:get<HTMLInputElement>('server').value};void run(async()=>{await send({type:'WALLET_IDENTITIES_SAVE',expected_revision:revision,identities:{...before,accounts:[...before.accounts.filter(a=>a.accountId!==record.accountId),record]}});clearEdit();await refresh();get('notice').textContent='Identity saved locally. Save a Castaway file to carry it to another Wallet.'})}
const importFile = get<HTMLInputElement>('file');
const importPassword = get<HTMLInputElement>('import-password');
const passwordLabel = get('import-password-label');
const reviewFile = get<HTMLButtonElement>('review-file');
const legacyFileSchemas = ['castalia.castaway.v1', 'castalia.castaway.v2', 'castalia.castaway.v3'];
let selectedFile: { file: File; raw: string; needsPassword: boolean } | null = null;
importFile.onchange = () => {
  generation++;
  clearReview();
  selectedFile = null;
  reviewFile.disabled = true;
  passwordLabel.hidden = true;
  importPassword.required = false;
  importPassword.disabled = true;
  importPassword.value = '';
  const file = importFile.files?.[0];
  if (!file) return;
  void (async () => {
    if (file.size > 1_048_576) throw Error('Choose a Castaway file no larger than 1 MiB.');
    const raw = await file.text();
    if (importFile.files?.[0] !== file) return;
    const schema = (JSON.parse(raw) as { schema?: unknown })?.schema;
    const needsPassword = typeof schema === 'string' && legacyFileSchemas.includes(schema);
    if (!needsPassword && schema !== 'castalia.castaway-wallet.v1')
      throw Error('Unsupported Castaway file format.');
    selectedFile = { file, raw, needsPassword };
    passwordLabel.hidden = !needsPassword;
    importPassword.disabled = !needsPassword;
    importPassword.required = needsPassword;
    reviewFile.disabled = false;
  })().catch((error: unknown) => {
    if (importFile.files?.[0] === file)
      get('notice').textContent = error instanceof Error ? error.message : 'Could not read this Castaway file.';
  });
};
get<HTMLFormElement>('import-form').onsubmit=event=>{event.preventDefault();const selection=selectedFile;if(!selection||importFile.files?.[0]!==selection.file)return;const password=selection.needsPassword?importPassword.value:'';importPassword.value='';const current=++generation;clearReview();void run(async()=>{const p=await send({type:'WALLET_IDENTITIES_REVIEW',file:selection.raw,password});if(current!==generation)return;token=p.token;list(get('review-accounts'),p.identities);feedList(get('review-incoming-feeds'),p.feeds.incoming);feedList(get('review-preserved-feeds'),p.feeds.preserved);get('summary').textContent=`${p.identities.accounts.length} account description(s) after merging; ${p.proofCount} retained membership proof(s); ${p.feeds.combined?.subscriptions.length??0} source(s) and ${p.feeds.combined?.collections.length??0} collection(s) after merging. ${p.profileReplaced?'Your profile will be replaced by the imported profile.':'Your profile stays the same.'} Conflicting identities, sources or collections stop the import.`;get('review').hidden=false;get('notice').textContent='Review the data before importing.'})}
get('confirm').onclick=()=>{const reviewed=token;if(!reviewed)return;clearReview();void run(async()=>{await send({type:'WALLET_IDENTITIES_CONFIRM',token:reviewed});await refresh();get('notice').textContent='Reviewed data imported. Provider sessions and permissions are unchanged.'})}
get('cancel').onclick=()=>{generation++;clearReview();void send({type:'WALLET_IDENTITIES_CANCEL'});get('notice').textContent='Import cancelled. Existing data was preserved.'}
get<HTMLFormElement>('export-form').onsubmit=event=>{event.preventDefault();const password=get<HTMLInputElement>('export-password').value;get<HTMLInputElement>('export-password').value='';const current=generation;void run(async()=>{const result=await send({type:'WALLET_IDENTITIES_EXPORT',password});if(current!==generation)return;const url=URL.createObjectURL(new Blob([result.file],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download='Castalia.castaway';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);get('notice').textContent='Castaway download requested. Keep your separate recovery backup.'})}
get('refresh').onclick=()=>void run(refresh)
function clearPrivateView(){generation++;token=null;records=null;editing=null;get('identities').replaceChildren();get('saved-feeds').replaceChildren();clearReview();for(const id of ['import-password','export-password','label','identifier','server'])get<HTMLInputElement>(id).value='';get('notice').textContent='Wallet changed or this view was hidden. Unlock the same Wallet and refresh.'}
chrome.runtime.onMessage.addListener((message:any)=>{if(message?.type==='WALLET_IDENTITIES_INVALIDATED')clearPrivateView();return false})
window.addEventListener('pagehide',()=>{clearPrivateView();void send({type:'WALLET_IDENTITIES_CANCEL'}).catch(()=>{})})
void run(refresh)
