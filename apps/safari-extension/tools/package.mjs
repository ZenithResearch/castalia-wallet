import { mkdir, readFile, writeFile, cp } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
const source = new URL('../', import.meta.url);
const output = new URL('../../build/safari-membership-handoff-webassets/', source);
const files = ['manifest.json', 'WebAssets/popup.html', 'WebAssets/popup.css', 'WebAssets/handoff.mjs', 'WebAssets/popup.mjs'];
await mkdir(new URL('WebAssets/', output), { recursive: true });
const hashes = {};
for (const file of files) {
  const contents = await readFile(new URL(file, source));
  await cp(new URL(file, source), new URL(file, output));
  hashes[file] = createHash('sha256').update(contents).digest('hex');
}
await writeFile(new URL('SHA256SUMS.json', output), JSON.stringify(hashes, null, 2) + '\n');
console.log(fileURLToPath(output));
