import {install} from './ports.mjs'
import {requireExtension,ORIGIN} from './transport.mjs'
import {wasm,profiles,network} from './profiles.mjs'
import {initSync,WasmWallet} from './wallet.js'
import walletBytes from './wallet-bytes.mjs'

requireExtension()
initSync({module:walletBytes})
install({wallet:new WasmWallet(),wasm,pins:profiles[network]})
chrome.action.onClicked.addListener(()=>chrome.tabs.create({url:ORIGIN+'/index.html'}))
