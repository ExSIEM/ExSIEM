#!/usr/bin/env node
/**
 * Download the world-countries TopoJSON used by ThreatWorldMap into
 * client/public/ so installs run without an external CDN dependency.
 *
 * Runs as the prebuild step (see package.json). Skips silently when
 * the file already exists or when there's no internet (so air-gapped
 * builds still succeed — operators can drop the file in by hand).
 *
 * Source: https://github.com/topojson/world-atlas (MIT-licensed,
 * Mike Bostock). Version pinned to 2.x for stability.
 */
const fs = require("fs");
const path = require("path");
const https = require("https");

const DEST = path.join(__dirname, "..", "client", "public", "world-atlas-countries-110m.json");
const URL  = "https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json";

if (fs.existsSync(DEST)) {
  // Skip if already present — operator may have replaced with a custom
  // (e.g. higher-resolution 50m or 10m) version they want to preserve.
  process.exit(0);
}

fs.mkdirSync(path.dirname(DEST), { recursive: true });

const req = https.get(URL, { timeout: 15_000 }, (res) => {
  if (res.statusCode !== 200) {
    console.error(`[fetch-world-atlas] HTTP ${res.statusCode} from CDN — skipping. ` +
                  `Drop ${DEST} in by hand for air-gapped installs.`);
    process.exit(0);
  }
  const f = fs.createWriteStream(DEST);
  res.pipe(f);
  f.on("finish", () => {
    f.close();
    const bytes = fs.statSync(DEST).size;
    console.log(`[fetch-world-atlas] downloaded ${bytes} bytes → ${DEST}`);
  });
  f.on("error", (err) => {
    console.error(`[fetch-world-atlas] write failed: ${err.message}`);
    try { fs.unlinkSync(DEST); } catch {}
    process.exit(0);
  });
});

req.on("error", (err) => {
  console.error(`[fetch-world-atlas] ${err.message} — skipping. ` +
                `Drop ${DEST} in by hand for air-gapped installs.`);
  process.exit(0);
});
req.on("timeout", () => {
  req.destroy();
  console.error(`[fetch-world-atlas] timeout — skipping.`);
  process.exit(0);
});
