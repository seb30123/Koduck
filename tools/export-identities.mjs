// Exporte un jeu de données d'identités figé depuis fpgen (modèle bayésien entraîné sur du trafic réel).
// Usage : node tools/export-identities.mjs <dossier node_modules contenant fpgen-js> [tirages par couple] > data/identities.json
// Le résultat est versionné : Koduck ne tire jamais d'empreinte en ligne, il lit ce fichier.
import { pathToFileURL } from "node:url";
import { join } from "node:path";
const base = process.argv[2];
const N = Number(process.argv[3] || 4000);
const { ensureModel, generate } = await import(pathToFileURL(join(base, "fpgen-js/dist/index.js")).href);
await ensureModel();
const browsers = ["Firefox", "Chrome"];
const oses = ["Windows", "macOS", "Linux"];
const buckets = new Map();
const totals = {};
for (const browser of browsers) for (const os of oses) {
  let ok = 0;
  for (let i = 0; i < N; i++) {
    let fp;
    try { fp = generate({ browser, os }); } catch { continue; }
    const nav = fp.navigator || {};
    const m = /(?:Firefox|Chrome)\/(\d+)/.exec(nav.userAgent || "");
    if (!m) continue;
    const scr = fp.screen || {};
    const win = fp.window || {};
    const gpu = fp.gpu || {};
    // On garde ce que la VM peut rendre vrai (écran, cœurs, mémoire) et ce que le moteur doit annoncer.
    const rec = {
      browser, os, major: Number(m[1]),
      platform: nav.platform, oscpu: nav.oscpu === "undefined" ? null : nav.oscpu ?? null,
      hardwareConcurrency: nav.hardwareConcurrency, deviceMemory: nav.deviceMemory ?? null,
      maxTouchPoints: nav.maxTouchPoints ?? 0,
      screen: { width: scr.width, height: scr.height, availWidth: scr.availWidth, availHeight: scr.availHeight, colorDepth: scr.colorDepth },
      devicePixelRatio: win.devicePixelRatio ?? 1,
      gpu: { vendor: gpu.vendor ?? gpu.unmaskedVendor ?? null, renderer: gpu.renderer ?? gpu.unmaskedRenderer ?? null },
    };
    if (!rec.screen.width || !rec.hardwareConcurrency) continue;
    const key = JSON.stringify(rec);
    buckets.set(key, (buckets.get(key) || 0) + 1);
    ok++;
  }
  totals[`${browser}/${os}`] = ok;
}
const records = [...buckets.entries()].map(([k, count]) => ({ ...JSON.parse(k), count }))
  .sort((a, b) => b.count - a.count);
process.stdout.write(JSON.stringify({
  format: 1, source: "fpgen-js 1.3.0 (modèle fpgen model-2/2026, Apache-2.0)", generated: new Date().toISOString().slice(0, 10),
  drawsPerPair: N, totals, records,
}) + "\n");
