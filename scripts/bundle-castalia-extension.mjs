import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { mkdir, rm, readFile } from 'node:fs/promises';
import { writeFilesystemNotices } from './filesystem-license-notices.mjs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';


const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = join(__dirname, '..');
const extensionDir = join(rootDir, 'apps/chrome-extension');
const distDir = join(extensionDir, 'dist');

async function bundle() {
  console.log('Bundling Castalia Wallet with runtime provider trust (no pretrusted issuers)...');

  // Never retain stale entry points from an older source checkout.
  await rm(distDir, { recursive: true, force: true });
  await mkdir(distDir, { recursive: true });

  const shimPath = join(extensionDir, 'src/crypto-browser.ts');

  const common = {
    bundle: true,
    platform: 'browser',
    target: 'es2022',
    minifySyntax: true,
    logLevel: 'info',
    tsconfig: join(extensionDir, 'tsconfig.json'),
    plugins: [
      {
        name: 'local-shim-resolver',
        setup(build) {
          build.onResolve({ filter: /^\.\/crypto-browser(\.ts)?$/ }, (args) => {
            return { path: shimPath };
          });
        },
      },
    ],
  };

  const id = process.env.CASTALIA_CHROME_MEMBERSHIP_ID;
  const pinned = async (file, digest) => {
    const bytes = await readFile(file);
    if (createHash('sha256').update(bytes).digest('hex') !== digest) throw Error('Membership pin mismatch');
    return JSON.stringify(bytes.toString('base64'));
  };
  const define = { __HALIFAX_ID__: JSON.stringify(id ?? '') };
  if (id !== undefined) {
    if (!/^[a-p]{32}$/.test(id)) throw Error('Invalid Chrome membership ID');
    await build({ ...common, format: 'iife', entryPoints: [join(extensionDir, 'src/halifax-page.ts')], outfile: join(distDir, 'halifax-page.js') });
  }

  // Bundle Service Worker (ESM is fine)
  await build({
    ...common,
    format: 'esm',
    define: {
      ...define,
      __HALIFAX_PINS__: id ? await pinned(process.env.CASTALIA_CHROME_PINS,
        '907b54f87332977e923799e55440452c58a07e8317704af4637283b7b3e17fc4') : '""',
      __HALIFAX_VERIFIER__: id ? await pinned(process.env.CASTALIA_CHROME_VERIFIER_WASM,
        '290c22899038093eaedc7aff1445a1f226ad86653f1b0781de09963438c3d627') : '""',
    },
    entryPoints: [join(extensionDir, 'src/service-worker.ts')],
    outfile: join(distDir, 'service-worker.js'),
  });

  await build({...common,format:'iife',entryPoints:[join(extensionDir,'src/wallet-identities.ts')],outfile:join(distDir,'wallet-identities.js')});
  await build({...common,format:'iife',entryPoints:[join(extensionDir,'src/holder-grants.ts')],outfile:join(distDir,'holder-grants.js')});
  await build({...common,format:'iife',entryPoints:[join(extensionDir,'src/session-login.ts')],outfile:join(distDir,'session-login.js')});
  await build({...common,format:'esm',entryPoints:[join(extensionDir,'src/session-login-worker.ts')],outfile:join(distDir,'session-login-worker.js')});

  // Bundle Content Script as IIFE (required for MV3 content scripts)
  await build({
    ...common,
    format: 'iife',
    entryPoints: [join(extensionDir, 'src/content-script.ts')],
    outfile: join(distDir, 'content-script.js'),
  });

  // Bundle the page-world provider as an IIFE loaded through web_accessible_resources.
  await build({
    ...common,
    format: 'iife',
    entryPoints: [join(extensionDir, 'src/provider.ts')],
    outfile: join(distDir, 'provider.js'),
  });

  await build({
    ...common,
    format: 'iife',
    entryPoints: [join(extensionDir, 'src/onboarding.ts')],
    outfile: join(distDir, 'onboarding.js'),
  });

  await build({
    ...common,
    format: 'iife',
    entryPoints: [join(extensionDir, 'src/confirmation.ts')],
    outfile: join(distDir, 'confirmation.js'),
  });

  await build({ ...common, format: 'iife', entryPoints: [join(extensionDir, 'src/files-key-confirmation.ts')], outfile: join(distDir, 'files-key-confirmation.js') });

  await build({ ...common, format: 'iife', entryPoints: [join(extensionDir, 'src/credential-presentation-confirmation.ts')], outfile: join(distDir, 'credential-presentation-confirmation.js') });

  await build({ ...common, format: 'iife', entryPoints: [join(extensionDir, 'src/registration-confirmation.ts')], outfile: join(distDir, 'registration-confirmation.js') });


  await build({
    ...common,
    format: 'iife',
    define,
    entryPoints: [join(extensionDir, 'src/popup.ts')],
    outfile: join(distDir, 'popup.js'),
  });

  await build({ ...common, format: 'iife', entryPoints: [join(extensionDir, 'src/provider-settings.ts')], outfile: join(distDir, 'provider-settings.js') });
  await build({ ...common, format: 'iife', entryPoints: [join(extensionDir, 'src/read-access-confirmation.ts')], outfile: join(distDir, 'read-access-confirmation.js') });
  for (const name of ['selected-feeds-choice', 'selected-feeds-confirmation']) {
    await build({...common,format:'iife',entryPoints:[join(extensionDir,`src/${name}.ts`)],outfile:join(distDir,`${name}.js`)});
  }
  await writeFilesystemNotices(extensionDir);
  console.log('✅ Extension bundles created successfully.');
}

bundle().catch(err => {
  console.error(err);
  process.exit(1);
});
