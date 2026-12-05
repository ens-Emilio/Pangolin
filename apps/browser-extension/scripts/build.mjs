import { execFileSync, spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'vite';

const app = fileURLToPath(new URL('../', import.meta.url));
const root = resolve(app, '../..');
const generated = resolve(app, '.generated/wasm');
const target = resolve(root, process.env.CARGO_TARGET_DIR ?? 'target');
const available = ['chrome', 'firefox', 'safari'];
const requested = process.argv.slice(2).map((arg) => arg.replace(/^--/, ''));
const browsers = requested.length ? requested : available;

for (const browser of browsers) {
  if (!available.includes(browser)) throw new Error(`Unknown browser: ${browser}`);
}

const wasmBindgen = process.env.WASM_BINDGEN ?? 'wasm-bindgen';
const hasWasmBindgen = spawnSync(wasmBindgen, ['--version'], { stdio: 'ignore' }).status === 0;
const prebuiltWasm = existsSync(resolve(generated, 'vault_wasm_bg.wasm')) && existsSync(resolve(generated, 'vault_wasm.js'));

if (hasWasmBindgen) {
  execFileSync('cargo', ['build', '--locked', '--release', '-p', 'vault-wasm', '--target', 'wasm32-unknown-unknown'], {
    cwd: root,
    stdio: 'inherit',
  });
  mkdirSync(generated, { recursive: true });
  execFileSync(wasmBindgen, [
    '--target', 'web', '--out-dir', generated,
    resolve(target, 'wasm32-unknown-unknown/release/vault_wasm.wasm'),
  ], { cwd: app, stdio: 'inherit' });
} else if (prebuiltWasm) {
  console.warn('wasm-bindgen not found in PATH; reusing existing .generated/wasm artifacts.');
} else {
  throw new Error('wasm-bindgen not found in PATH and no prebuilt .generated/wasm artifacts exist');
}

execFileSync(process.execPath, [resolve(app, 'node_modules/typescript/bin/tsc'), '--noEmit'], {
  cwd: app,
  stdio: 'inherit',
});

for (const browser of browsers) {
  const outDir = resolve(app, 'dist', browser);
  await build({ root: app, configFile: resolve(app, 'vite.config.ts'), build: { outDir } });
  copyFileSync(resolve(app, 'manifests', `${browser}.mv3.json`), resolve(outDir, 'manifest.json'));
}
