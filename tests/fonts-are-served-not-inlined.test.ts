/** ExSIEM — release regression test. */
/**
 * The app's fonts are files the server serves, not `data:` URIs in the
 * stylesheet.
 *
 * Found by opening all 110 pages in a browser and reading the console: every
 * one logged "Loading the font 'data:font/woff2;base64,…' violates the
 * following Content Security Policy directive". Vite inlines any asset under
 * 4 KB, the smallest subsets of the two bundled typefaces are that small, and
 * the server's policy allows fonts from 'self' only — so those subsets were
 * refused, and an error an operator would look for was buried under one that
 * was always there.
 *
 *   npx tsx tests/fonts-are-served-not-inlined.test.ts
 */
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

console.log("\n1. the build is told not to inline fonts");
{
  const cfg = readFileSync("vite.config.ts", "utf8");
  const m = cfg.match(/assetsInlineLimit:\s*\(file\)\s*=>\s*\(([^\n]+)\),/);
  ok(!!m, "vite.config.ts sets assetsInlineLimit with a function");
  const body = m?.[1] ?? "";
  const re = body.match(/\/(.+)\/i\.test\(file\)/);
  const fontRe = re ? new RegExp(re[1], "i") : /$^/;
  for (const f of ["inter-latin-ext.woff2", "a.woff", "x.TTF", "y.otf"]) ok(fontRe.test(f), `${f} is never inlined`);
  ok(!fontRe.test("logo.svg") && !fontRe.test("icon.png"), "small images keep the default");
  ok(/\?\s*false\s*:\s*undefined/.test(body), "a font answers false; everything else falls through to Vite's default");
}

console.log("\n2. the policy still allows fonts from this server only");
{
  const sec = readFileSync("server/security.ts", "utf8");
  const m = sec.match(/fontSrc:\s*\[([^\]]*)\]/);
  ok(!!m && /'self'/.test(m[1]) && !/data:/.test(m[1]), `font-src was not loosened to make the error go away  [${m?.[1] ?? "not found"}]`);
}

console.log("\n3. a built stylesheet, when there is one, carries no inlined font");
{
  const dir = "dist/public/assets";
  const sheets = existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith(".css")) : [];
  if (sheets.length === 0) {
    console.log("  · no build in this checkout — the config above is what a build obeys");
  } else {
    for (const f of sheets) ok(!/url\(["']?data:font\//.test(readFileSync(join(dir, f), "utf8")), `${f} has no data: font`);
  }
}

console.log(`\n${failed === 0 ? "✅" : "❌"} fonts-are-served-not-inlined: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
