import {createHandoff} from './handoff.mjs';
const flow = createHandoff({
  pageURL: location.href,
  topLevel: window === window.top,
  enabled: document.querySelector('meta[name="castalia-handoff"]')?.content === 'enabled',
  open: (...args) => window.open(...args),
});
const buttons = [...document.querySelectorAll('[data-handoff]')];
const review = document.getElementById('review');
const destination = document.getElementById('destination');
const proceed = document.getElementById('proceed');
const status = document.getElementById('status');
let initiator;
function render() {
  const state = flow.state();
  for (const b of buttons) b.disabled = !state.enabled;
  review.hidden = !state.pending;
  proceed.disabled = !state.enabled || !state.pending;
  destination.textContent = state.pending ?? '';
  if (!state.enabled) status.textContent = 'Handoff disabled. Close this popup. No wallet data has been sent.';
}
function cancel() {
  flow.cancel(); render();
  status.textContent = 'Canceled. No page was opened and no wallet data was sent.';
  initiator?.focus();
}
for (const b of buttons) b.addEventListener('click', (event) => {
  initiator = b;
  status.textContent = '';
  flow.select(b.dataset.handoff, event); render();
  if (flow.state().pending) proceed.focus();
});
proceed.addEventListener('click', (event) => {
  const opened = flow.confirm(event); render();
  status.textContent = opened ? 'Handoff requested. Check Safari for a new tab; this does not confirm navigation, identity, membership or enrollment. If no tab appears, select and review again.' : 'No handoff started. Select a destination to try again.';
});
document.getElementById('cancel').addEventListener('click', cancel);
document.addEventListener('keydown', (event) => { if (event.key === 'Escape') cancel(); });
document.addEventListener('visibilitychange', () => { if (document.hidden) { flow.cancel(); render(); } });
window.addEventListener('pagehide', () => { flow.dispose(); render(); }, {once:true});
render();
