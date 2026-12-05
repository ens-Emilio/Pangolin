import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const app = fileURLToPath(new URL('../', import.meta.url));
const pkg = JSON.parse(readFileSync(resolve(app, 'package.json'), 'utf8'));
const available = ['chrome', 'firefox', 'safari'];
const requested = process.argv.slice(2).map((arg) => arg.replace(/^--/, ''));
const browsers = requested.length ? requested : available;

execFileSync(process.execPath, [resolve(app, 'scripts/build.mjs'), ...browsers], {
  cwd: app,
  stdio: 'inherit',
});

for (const browser of browsers) {
  const srcDir = resolve(app, 'dist', browser);
  const zipPath = resolve(app, 'dist', `pangolin-extension-${browser}-v${pkg.version}.zip`);
  execFileSync('python3', [
    '-c',
    `import os, sys, zipfile
src, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as zf:
    for root, _, files in os.walk(src):
        for name in sorted(files):
            full = os.path.join(root, name)
            zf.write(full, os.path.relpath(full, src))
print(f"Packaged {out}")`,
    srcDir,
    zipPath,
  ], { cwd: app, stdio: 'inherit' });
}
