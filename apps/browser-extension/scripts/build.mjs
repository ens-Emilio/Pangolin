import esbuild from "esbuild";
import fs from "fs";
import path from "path";

const isFirefox = process.argv.includes("--firefox");
const manifestName = isFirefox ? "firefox.mv3.json" : "chrome.mv3.json";

async function build() {
  const manifestPath = path.resolve("manifests", manifestName);
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf-8"));
  const outdir = isFirefox ? "dist/firefox" : "dist/chrome";

  fs.rmSync(outdir, { recursive: true, force: true });
  fs.mkdirSync(outdir, { recursive: true });

  // Copy manifest
  fs.writeFileSync(path.join(outdir, "manifest.json"), JSON.stringify(manifest, null, 2));

  // Build popup (React)
  await esbuild.build({
    entryPoints: ["src/popup/main.tsx"],
    bundle: true,
    platform: "browser",
    format: "esm",
    target: "es2020",
    outfile: path.join(outdir, "popup.js"),
    loader: { ".tsx": "tsx", ".ts": "ts" },
    jsx: "automatic",
    define: { "process.env.NODE_ENV": '"production"' },
  });

  // Copy popup HTML
  fs.copyFileSync("src/popup/index.html", path.join(outdir, "popup.html"));

  // Build background service worker
  await esbuild.build({
    entryPoints: ["src/background.ts"],
    bundle: true,
    platform: "node",
    format: "esm",
    target: "es2022",
    outfile: path.join(outdir, "background.js"),
    external: ["chrome"],
    mainFields: ["browser", "module", "main"],
    conditions: ["import", "module", "browser", "default"],
    loader: { ".wasm": "file" },
  });

  // Build content script
  await esbuild.build({
    entryPoints: ["src/content.ts"],
    bundle: true,
    platform: "browser",
    format: "iife",
    target: "es2020",
    outfile: path.join(outdir, "content.js"),
    globalName: "PangolinContent",
  });

  // Build autofill overlay
  await esbuild.build({
    entryPoints: ["src/autofill/Overlay.ts"],
    bundle: true,
    platform: "browser",
    format: "iife",
    target: "es2020",
    outfile: path.join(outdir, "autofill.js"),
    globalName: "PangolinAutofill",
  });

  // Copy WASM module if exists
  const wasmSrc = path.resolve("../../crates/vault-wasm/pkg");
  const wasmDest = path.join(outdir, "wasm");
  if (fs.existsSync(wasmSrc)) {
    fs.cpSync(wasmSrc, wasmDest, { recursive: true });
  }

  console.log(`Built ${isFirefox ? "Firefox" : "Chrome"} extension to ${outdir}`);
}

build().catch(() => process.exit(1));
