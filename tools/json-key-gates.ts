/**
 * Writes (or checks) the key gates on the JSON dispatcher's vendor-parser sites.
 *
 *   npx tsx tools/json-key-gates.ts            # check: exit 1 if the file differs from what the parsers' guards imply
 *   npx tsx tools/json-key-gates.ts --write    # rewrite server/parsers/jsonDispatch.ts
 *   npx tsx tools/json-key-gates.ts --report   # list the sites left ungated, and why
 *
 * The derivation is tools/lib/json-key-requirements.ts — read its header for
 * what a gate does and does not promise.
 */
import fs from "node:fs";
import path from "node:path";
import { DISPATCH, KEYS_FILE, regenerate } from "./lib/json-key-requirements";

const ROOT = path.resolve(import.meta.dirname, "..");
const r = regenerate(ROOT);
console.log(`${r.sites} parser sites the tool owns: ${r.gated} gated by key, ${r.ungated.length} left to run on every document`);
if (process.argv.includes("--report")) {
  const by = new Map<string, string[]>();
  for (const u of r.ungated) by.set(u.why, [...(by.get(u.why) ?? []), u.parser]);
  for (const [why, ps] of by) console.log(`\n${why} (${ps.length}):\n  ${ps.join(", ")}`);
}
const pure = r.parts.filter((p) => p.pure);
console.log(`${r.parts.length} parts: ${pure.length} entered only when the document carries one of their keys, ${r.parts.length - pure.length} always`);
if (process.argv.includes("--report")) for (const p of r.parts.filter((x) => !x.pure)) console.log(`  part ${p.id} always runs (${p.statements} statements): ${p.why ?? "no gated site"}`);
const stale = r.text !== r.current || r.keysText !== r.keysCurrent;
if (process.argv.includes("--write")) {
  if (r.text !== r.current) { fs.writeFileSync(path.join(ROOT, DISPATCH), r.text); console.log(`wrote ${DISPATCH}`); }
  if (r.keysText !== r.keysCurrent) { fs.writeFileSync(path.join(ROOT, KEYS_FILE), r.keysText); console.log(`wrote ${KEYS_FILE}`); }
  if (!stale) console.log("already up to date");
} else if (stale) {
  console.log(`\n${r.text !== r.current ? DISPATCH : KEYS_FILE} does not match what the parsers' guards imply — run: npx tsx tools/json-key-gates.ts --write`);
  process.exit(1);
}
