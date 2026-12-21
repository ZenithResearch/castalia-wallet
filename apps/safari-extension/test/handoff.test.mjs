import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
const root = new URL('../', import.meta.url);
const read = (path) => readFile(new URL(path, root), 'utf8');
test('Safari handoff has no authority-bearing APIs or injected content', async () => {
  const m = JSON.parse(await read('manifest.json'));
  assert.equal(m.manifest_version, 3);
  assert.deepEqual(m.permissions, []);
  assert.deepEqual(m.host_permissions, []);
  for (const key of ['background', 'content_scripts', 'externally_connectable', 'web_accessible_resources', 'optional_permissions', 'optional_host_permissions']) assert.equal(m[key], undefined);
  assert.match(m.content_security_policy.extension_pages, /connect-src 'none'/);
  assert.match(m.content_security_policy.extension_pages, /script-src 'self'/);
  assert.equal(m.action.default_popup, 'WebAssets/popup.html');
});
test('popup has no implicit link navigation and remains disabled without initialization', async () => {
  const html = await read('WebAssets/popup.html');
  assert.doesNotMatch(html, /<a\b|<base\b|http-equiv=/i);
  assert.match(html, /name="referrer" content="no-referrer"/);
  assert.match(html, /data-handoff="my-castalia" disabled/);
  assert.match(html, /data-handoff="directory" disabled/);
  assert.match(html, /id="proceed" disabled/);
  assert.match(html, /id="review"[^>]*hidden/);
  assert.match(html, /<script type="module" src="popup.mjs"><\/script>/);
  const controller = await read('WebAssets/handoff.mjs');
  assert.match(controller, /noopener,noreferrer/);
  assert.doesNotMatch(controller, /fetch\(|sendMessage|storage|postMessage|setTimeout|setInterval/);
});
test('UI cannot collect or transfer a key, code, proof or local wallet state', async () => {
  const html = await read('WebAssets/popup.html');
  assert.doesNotMatch(html, /<(?:form|input|textarea|iframe|object|embed)\b|\son[a-z]+\s*=|javascript:|data:/i);
  assert.match(html, /Directory access does not grant admission/);
  assert.match(html, /No membership status is checked by this extension/);
  assert.match(html, /separate approval/);
  assert.match(html, /Web wallet/);
  assert.deepEqual((await readdir(new URL('WebAssets/', root))).sort(), ['handoff.mjs', 'popup.css', 'popup.html', 'popup.mjs']);
});
test('local CSS loads no remote assets or fonts', async () => {
  const css = await read('WebAssets/popup.css');
  assert.doesNotMatch(css, /@import|url\s*\(|@font-face/i);
  assert.match(css, /min-height:\s*44px/);
});
test('packaged handoff stays in its checkout and contains only reviewed resources', async () => {
  const { execFileSync } = await import('node:child_process');
  const { createHash } = await import('node:crypto');
  const { fileURLToPath } = await import('node:url');
  const reported = execFileSync(process.execPath, [fileURLToPath(new URL('tools/package.mjs', root))], { encoding: 'utf8' }).trim();
  assert.equal(reported, fileURLToPath(new URL('../../build/safari-membership-handoff-webassets/', root)));
  const actual = new URL('../../build/safari-membership-handoff-webassets/', root);
  assert.deepEqual((await readdir(actual)).sort(), ['SHA256SUMS.json', 'WebAssets', 'manifest.json']);
  assert.deepEqual((await readdir(new URL('WebAssets/', actual))).sort(), ['handoff.mjs', 'popup.css', 'popup.html', 'popup.mjs']);
  const hashes = JSON.parse(await readFile(new URL('SHA256SUMS.json', actual), 'utf8'));
  assert.deepEqual(Object.keys(hashes).sort(), ['WebAssets/handoff.mjs', 'WebAssets/popup.css', 'WebAssets/popup.html', 'WebAssets/popup.mjs', 'manifest.json']);
  for (const file of Object.keys(hashes)) {
    const source = await readFile(new URL(file, root));
    assert.deepEqual(await readFile(new URL(file, actual)), source);
    assert.equal(hashes[file], createHash('sha256').update(source).digest('hex'));
  }
});
test('standalone Apple host has no custody bridge or secret collection', async () => {
  const host = await read('apple/App/MembershipApp.swift');
  const handler = await read('apple/Extension/SafariWebExtensionHandler.swift');
  const project = await read('apple/project.yml');
  assert.doesNotMatch(host + handler, /import (?:Security|LocalAuthentication|WebKit)|SecItem|WKWebView|TextField|SecureField|UserDefaults|Keychain|sendNativeMessage/);
  assert.match(handler, /native_bridge_unavailable/);
  assert.deepEqual([...host.matchAll(/URL\(string: "([^"]+)"/g)].map((m) => m[1]), ['https://castalia.zenith-research.ca/my-castalia', 'https://castalia.zenith-research.ca/directory']);
  assert.match(project, /com\.apple\.Safari\.web-extension/);
  assert.match(project, /ca\.zenith\.castalia\.membership\.safari\.extension/);
  assert.doesNotMatch(project, /zenith-ios|DEVELOPMENT_TEAM|NSFaceIDUsageDescription|keychain-access-groups/);
});
test('Apple extension uses an explicit complete Info.plist', async () => {
  const project = await read('apple/project.yml');
  assert.match(project, /GENERATE_INFOPLIST_FILE: NO/);
  for (const key of ['CFBundleDevelopmentRegion','CFBundleExecutable','CFBundleIdentifier','CFBundleInfoDictionaryVersion','CFBundleName','CFBundlePackageType','CFBundleShortVersionString','CFBundleVersion']) assert.match(project, new RegExp(key + ':'));
  assert.match(project, /CFBundlePackageType: XPC!/);
});
test('flat Safari bundle avoids the reserved Resources directory name', async () => {
  const folders = await readdir(root);
  assert.equal(folders.some((name) => name.toLowerCase() === 'resources'), false);
  const m = JSON.parse(await read('manifest.json'));
  assert.equal(m.action.default_popup, 'WebAssets/popup.html');
  const project = await read('apple/project.yml');
  assert.match(project, /path: \.\.\/WebAssets/);
  assert.doesNotMatch(project, /path: \.\.\/resources/i);
});
test('same-Wallet guidance stops a mismatch instead of proposing another identity or enrollment', async () => {
  const html = await read('WebAssets/popup.html');
  const host = await read('apple/App/MembershipApp.swift');
  for (const copy of [html, host]) {
    assert.match(copy, /Continue with your existing Wallet/);
    assert.match(copy, /does not recognize your intended Member ID, stop/);
    assert.match(copy, /Do not create a replacement Wallet or register again/);
    assert.match(copy, /cannot verify that identity/);
  }
  assert.ok(html.lastIndexOf('does not recognize your intended Member ID, stop') < html.indexOf('id="proceed"'));
});

test('public Directory copy separates anonymous browsing from informed membership consent', async () => {
  for (const path of ['WebAssets/popup.html', 'apple/App/MembershipApp.swift']) {
    const copy = await read(path);
    assert.match(copy, /Anyone can browse, search and verify/);
    assert.match(copy, /No login, Wallet, invitation or viewer code is required/);
    assert.match(copy, /public, permanent linkage/);
    assert.match(copy, /explicit informed consent/);
    assert.match(copy, /Profile publication is deferred/);
    assert.doesNotMatch(copy, /Invited viewers|private access codes|Directory viewer access/);
  }
});
