import { build } from 'esbuild';
import { readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
const here=dirname(fileURLToPath(import.meta.url));
const require=createRequire(import.meta.url);
const depPath=dirname(require.resolve('@noble/hashes/argon2.js'));
const license=readFileSync(join(depPath,'LICENSE'),'utf8').replaceAll('*/','* /');
const banner='/* Bundled @noble/hashes 2.5.1 (MIT):\n'+license+'\n*/';
const handler=`
if (typeof WorkerGlobalScope !== 'undefined' && self instanceof WorkerGlobalScope) {
  const allowed = new Set(['checkV2','createVerifiedV2','unlockV2','saveV2']);
  let started = false;
  self.onmessage = async event => {
    if (started) return;
    started = true;
    const { operation, args } = event.data || {};
    if (!allowed.has(operation) || !Array.isArray(args)) { self.postMessage({ ok: false }); return; }
    try { self.postMessage({ ok: true, value: await VaultCryptoV2[operation](...args) }); }
    catch { self.postMessage({ ok: false }); }
  };
}
`;
const result=await build({entryPoints:[join(here,'browser-core.mjs')],bundle:true,format:'iife',
  globalName:'VaultCryptoV2',platform:'browser',target:'es2022',minify:true,legalComments:'none',
  banner:{js:banner},footer:{js:handler},write:false,charset:'utf8'});
const generated=result.outputFiles[0].text;
const target=join(here,'crypto-v2.js');
if(process.argv.includes('--check')){
 if(readFileSync(target,'utf8')!==generated)throw Error('Crypto v2 bundle not reproducible.');
}else writeFileSync(target,generated);
