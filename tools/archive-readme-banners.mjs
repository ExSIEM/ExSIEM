#!/usr/bin/env node
/** ExSIEM — moves the README's older release banners to docs/RELEASE_HISTORY.md. */
// The release tool does this on every cut. This is the same function run on its
// own, for a tree that is already over the limit (as main was at 2.1405.0, with
// 972 banner blocks) or one a hand-cut release left over it.
//
// Usage: node tools/archive-readme-banners.mjs [--check]
//   --check   write nothing; exit 1 if the README holds more than it should.
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "fs";
import { dirname } from "path";
import { archiveReadmeBanners, RELEASE_HISTORY_FILE, README_BANNERS_KEPT } from "./lib/readme-banners.mjs";

const check = process.argv.includes("--check");
const readme = readFileSync("README.md", "utf8");
const history = existsSync(RELEASE_HISTORY_FILE) ? readFileSync(RELEASE_HISTORY_FILE, "utf8") : null;
const r = archiveReadmeBanners(readme, history);

if (check) {
  if (r.moved > 0) {
    console.error(`README.md holds ${r.kept + r.moved} release banners; it keeps ${README_BANNERS_KEPT}.`);
    console.error(`  Run: node tools/archive-readme-banners.mjs`);
    process.exit(1);
  }
  console.log(`README.md holds ${r.kept} release banner(s) — within the ${README_BANNERS_KEPT} it keeps.`);
  process.exit(0);
}

if (r.readme !== readme) writeFileSync("README.md", r.readme);
if (r.moved > 0 || history === null) {
  mkdirSync(dirname(RELEASE_HISTORY_FILE), { recursive: true });
  writeFileSync(RELEASE_HISTORY_FILE, r.history);
}
console.log(`moved ${r.moved} banner(s) to ${RELEASE_HISTORY_FILE}; README.md keeps ${r.kept}.`);
