#!/usr/bin/env node
/**
 * Fetch the world-countries TopoJSON used by ThreatWorldMap into client/public/
 * so installs render the threat map without an external CDN dependency.
 *
 * Runs as the prebuild step (see package.json).
 *
 * SOC audit F-08: a required UI data asset must NOT be silently omitted. The
 * threat map is an OPTIONAL feature, and this script now reports an EXPLICIT
 * build result instead of a silent skip:
 *   - present already            → "present" (no download)
 *   - downloaded + validated      → "downloaded"
 *   - unobtainable (offline/error)→ a prominent WARNING that the map will render
 *                                   without country shapes, plus how to vendor it
 *   - REQUIRE_WORLD_ATLAS=true     → any unobtainable outcome FAILS the build
 *                                   (exit 1) so release/air-gapped packaging can
 *                                   assert the asset is present.
 *
 * Source: https://github.com/topojson/world-atlas (MIT-licensed, Mike Bostock),
 * pinned to 2.x. For a strict-egress or air-gapped build, vendor the file:
 *   curl -fsSL https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json \
 *     -o client/public/world-atlas-countries-110m.json
 * and commit it, then this step reports "present" with no network access.
 */
const fs = require("fs");
const path = require("path");
const https = require("https");
const crypto = require("crypto");

const DEST = path.join(__dirname, "..", "client", "public", "world-atlas-countries-110m.json");
const URL  = "https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json";
const REQUIRED = process.env.REQUIRE_WORLD_ATLAS === "true";
// SHA-256 of world-atlas@2 countries-110m.json (MIT, Mike Bostock), pinned so a
// vendored/downloaded copy is verified rather than trusted blindly (F-008). The
// file is now committed to the repo, so a from-source/air-gapped build reports
// "present (verified)" with no network access. An operator may still drop in a
// custom higher-res copy (50m/10m) — that reports "present (custom)" and is
// accepted, but a corrupt/truncated pinned file is caught.
const PINNED_SHA256 = "2516c915867c7baf18ddec727aec46c315541a07cfb3d79a6559b05d5e94eee8";

function sha256(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

// Explicit, non-silent termination for an unobtainable asset. Fails the build
// when REQUIRE_WORLD_ATLAS=true; otherwise emits a prominent (multi-line) warning
// and exits 0 so an optional-map build still succeeds — but never silently.
function unavailable(reason) {
  const how =
    `      Vendor it for an air-gapped / strict-egress build:\n` +
    `        curl -fsSL ${URL} \\\n` +
    `          -o client/public/world-atlas-countries-110m.json\n` +
    `      and commit the file; this step then reports "present" with no network.`;
  if (REQUIRED) {
    console.error(
      `\n[fetch-world-atlas] ERROR: world-atlas asset is unavailable (${reason}) ` +
      `and REQUIRE_WORLD_ATLAS=true.\n${how}\n`);
    process.exit(1);
  }
  console.warn(
    `\n[fetch-world-atlas] ============================================================\n` +
    `[fetch-world-atlas] WARNING: threat-map country shapes will be MISSING (${reason}).\n` +
    `[fetch-world-atlas] The map still renders (threat markers over a plain ocean), but\n` +
    `[fetch-world-atlas] this is an explicit, degraded build result — not a silent skip.\n` +
    `${how}\n` +
    `[fetch-world-atlas] Set REQUIRE_WORLD_ATLAS=true to make this a hard build failure.\n` +
    `[fetch-world-atlas] ============================================================\n`);
  process.exit(0);
}

if (fs.existsSync(DEST) && fs.statSync(DEST).size > 0) {
  // Already vendored (committed to the repo, or a custom operator copy). Verify
  // the pinned checksum so a corrupt/truncated file is caught; a mismatch is
  // reported as "custom" (an intentional higher-res copy) rather than failing,
  // unless it also fails to parse as TopoJSON.
  const size = fs.statSync(DEST).size;
  let verified = false;
  try { verified = sha256(DEST) === PINNED_SHA256; } catch { /* fall through */ }
  if (verified) {
    console.log(`[fetch-world-atlas] present (${size} bytes, checksum verified) → ${DEST} (no download)`);
    process.exit(0);
  }
  // Not the pinned file — accept only if it is still valid country TopoJSON.
  try {
    const doc = JSON.parse(fs.readFileSync(DEST, "utf8"));
    if (doc.type !== "Topology" || !doc.objects || !doc.objects.countries) throw new Error("not a countries TopoJSON");
    console.log(`[fetch-world-atlas] present (${size} bytes, custom copy — checksum differs from pinned 110m) → ${DEST} (no download)`);
    process.exit(0);
  } catch (e) {
    unavailable(`vendored file is invalid (${e.message})`);
  }
}

// Strict offline (install.sh --offline records EXSIEM_NETWORK_OFFLINE=true in
// .env, which the build reads via --env-file-if-exists): never reach the CDN.
// Assessment 110 INS-08 — the build was the one lifecycle step that still
// fetched when the vendored file was absent.
if (process.env.EXSIEM_NETWORK_OFFLINE === "true") {
  unavailable("strict offline (EXSIEM_NETWORK_OFFLINE=true): no download attempted");
}

fs.mkdirSync(path.dirname(DEST), { recursive: true });

const req = https.get(URL, { timeout: 15_000 }, (res) => {
  if (res.statusCode !== 200) {
    res.resume();
    unavailable(`HTTP ${res.statusCode} from CDN`);
    return;
  }
  const f = fs.createWriteStream(DEST);
  res.pipe(f);
  f.on("finish", () => {
    f.close();
    // Validate it actually parses as TopoJSON with country geometries, so a
    // truncated/HTML error body isn't accepted as a good asset.
    try {
      const doc = JSON.parse(fs.readFileSync(DEST, "utf8"));
      if (doc.type !== "Topology" || !doc.objects || !doc.objects.countries) {
        throw new Error("not a countries TopoJSON");
      }
      console.log(`[fetch-world-atlas] downloaded ${fs.statSync(DEST).size} bytes → ${DEST}`);
    } catch (e) {
      try { fs.unlinkSync(DEST); } catch {}
      unavailable(`downloaded body invalid (${e.message})`);
    }
  });
  f.on("error", (err) => {
    try { fs.unlinkSync(DEST); } catch {}
    unavailable(`write failed: ${err.message}`);
  });
});

req.on("error", (err) => unavailable(err.message));
req.on("timeout", () => { req.destroy(); unavailable("timeout"); });
