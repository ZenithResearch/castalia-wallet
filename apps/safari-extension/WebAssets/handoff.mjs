const targets = Object.freeze({
  'my-castalia': 'https://castalia.zenith-research.ca/my-castalia',
  directory: 'https://castalia.zenith-research.ca/directory',
});
function localPopup(pageURL) {
  try {
    const u = new URL(pageURL);
    return ['safari-web-extension:', 'chrome-extension:'].includes(u.protocol) &&
      /^[a-z0-9-]+$/i.test(u.hostname) && !u.username && !u.password && !u.port &&
      u.pathname === '/WebAssets/popup.html' && !u.search && !u.hash;
  } catch { return false; }
}
function activated(event) {
  return event?.isTrusted === true && (event.button === undefined || event.button === 0) &&
    !event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey;
}
export function createHandoff({pageURL, topLevel, enabled, open}) {
  let available = enabled === true && topLevel === true && localPopup(pageURL);
  let pending = null, closed = false;
  return Object.freeze({
    state: () => Object.freeze({enabled: available && !closed, pending, closed}),
    select(role, event) {
      pending = null;
      if (!available || closed || !activated(event) || !Object.hasOwn(targets, role)) return false;
      pending = targets[role];
      return true;
    },
    confirm(event) {
      const destination = pending;
      pending = null;
      if (!available || closed || !destination || !activated(event)) return false;
      try { open(destination, '_blank', 'noopener,noreferrer'); return true; }
      catch { return false; }
    },
    cancel() { pending = null; },
    disable() { pending = null; available = false; },
    dispose() { pending = null; available = false; closed = true; },
  });
}
