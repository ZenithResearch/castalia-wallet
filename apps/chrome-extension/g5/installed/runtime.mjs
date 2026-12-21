// Only import from an opt-in review build. No lookup in page data, storage or a server response.
export const WEB = 'https://castalia.zenith-research.ca'
export const API = 'https://node.castalia.zenith-research.ca'

export function validateId(id) {
  if (typeof id !== 'string' || !/^[a-p]{32}$/.test(id) ||
      id === 'midohncidpchmiceaahadbdcfnbnalkc' || id === 'abcdefghijklmnopabcdefghijklmnop')
    throw Error('Owner Chrome Web Store item ID required. Private test IDs are forbidden.')
}

// The trusted input is embedded by prepareInstalled after the dashboard key check.
// Only a development mirror may have manifest.key. Store builds omit it.
export function checkRuntime(binding) {
  validateId(binding?.id)
  const runtime = globalThis.chrome?.runtime
  const origin = 'chrome-extension://' + binding.id
  if (runtime?.id !== binding.id || globalThis.location?.origin !== origin ||
      runtime.getURL('/') !== origin + '/') throw Error('Wrong installed extension origin')
  const manifest = runtime.getManifest()
  const hosts = manifest.optional_host_permissions
  const csp = manifest.content_security_policy?.extension_pages
  const connections = typeof csp === 'string'
    ? csp.split(';').map(v => v.trim()).filter(v => /^connect-src(?:\s|$)/i.test(v)) : []
  if (connections.length !== 1 || connections[0] !== 'connect-src ' + API)
    throw Error('Wrong membership connect-src')
  const version = manifest.version?.split('.').map(Number)
  if (!version?.length || version.length > 4 ||
      !version.every(n => Number.isInteger(n) && n >= 0 && n <= 65535) ||
      !(version[0] > 0 || version[1] > 0 || version[2] > 13 ||
        (version[2] === 13 && version[3] > 0))) throw Error('Expected a replacement for the ID draft')
  if (manifest.manifest_version !== 3 || manifest.host_permissions?.length ||
      !Array.isArray(hosts) || hosts.length !== 1 || hosts[0] !== API + '/*' ||
      typeof binding.publicKey !== 'string' || !binding.publicKey ||
      (manifest.key !== undefined && manifest.key !== binding.publicKey))
    throw Error('Unreviewed Chrome identity or host permission')
}

// Match the shared reader's explicit profile selection before using it.
export function checkSiteProfile(site) {
  const root = site?.xmss_root
  if (site?.profile === 'castalia/site-opening/v1' &&
      typeof root === 'string' && /^(?!0{64}$)[a-f0-9]{64}$/.test(root)) return
  if (site?.profile === 'castalia/site-opening/v2' &&
      !Object.hasOwn(site, 'xmss_root')) return
  throw Error('Wrong site opening profile')
}

// Main initializes the shared, digest-pinned reader and exports the checked inputs.
// Never consume trust, a receiver URL or an identity from a proof or page message.
export function checkOpening(wasm, pins, descriptor) {
  if (typeof wasm?.site_opening_json !== 'function' || !(descriptor instanceof Uint8Array))
    throw Error('Missing shared site reader')
  const trusted = JSON.parse(pins.trusted)
  checkSiteProfile(trusted.site)
  const checked = JSON.parse(wasm.site_opening_json(new TextEncoder().encode(pins.trusted),descriptor))
  if (!checked ||
      checked.deployment_domain !== trusted.site.deployment_domain ||
      checked.opening !== trusted.opening.opening || checked.sponsor !== pins.payer ||
      checked.genesis !== trusted.opening.genesis || checked.genesis !== JSON.parse(pins.policy).genesis)
    throw Error('Shared reader rejected site opening')
}
