/**
 * The deception tables have exactly ONE DDL.
 *
 * `honeypots` and `deception_events` are boot-created: drizzle.config.ts lists
 * them in BOOT_CREATED_TABLES and filters them out of `drizzle-kit push`, so a
 * database that has only ever been db:push'd does not have them. Two things went
 * wrong as a result, both on main:
 *
 *  - tests/deception-agent-decoy-bridge.test.ts queried `honeypots` directly and
 *    failed every CI run with `relation "honeypots" does not exist`, because the
 *    db-simulation job never boots the server.
 *  - tests/honey-token-immediate-arming.test.ts worked around that by pasting its
 *    own CREATE TABLE. That copy then drifted: it was missing
 *    active_content_approved (NOT NULL DEFAULT FALSE), so on a fresh database
 *    whichever of the two tests ran first decided whether that column existed.
 *
 * The fix is one exported `ensureDeceptionTables()` in server/deceptionEngine.ts
 * that initDeceptionEngine and the tests all call. This gate pins that: no second
 * copy of the DDL may exist, and the columns the engine's own pgTable declares
 * must all appear in it.
 *
 * Source-only. Run: npx tsx tests/deception-ddl-single-source.test.ts
 */
import { readFileSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const engineSrc = readFileSync(join(root, "server", "deceptionEngine.ts"), "utf8");

console.log("\n=== the DDL lives in one exported function ===");
ok(/export async function ensureDeceptionTables\(\)/.test(engineSrc),
  "server/deceptionEngine.ts exports ensureDeceptionTables()");

// Extract its body by brace-matching, so a growing function cannot slip past.
function bodyOf(src: string, signature: string): string {
  const at = src.indexOf(signature);
  if (at < 0) return "";
  let i = src.indexOf("{", at), depth = 0;
  for (; i < src.length; i++) {
    if (src[i] === "{") depth++;
    else if (src[i] === "}") { depth--; if (depth === 0) return src.slice(at, i + 1); }
  }
  return "";
}
const ensureBody = bodyOf(engineSrc, "export async function ensureDeceptionTables()");
ok(ensureBody.length > 500, "located the ensureDeceptionTables body");
ok(/CREATE TABLE IF NOT EXISTS honeypots/.test(ensureBody),
  "it creates honeypots");
ok(/CREATE TABLE IF NOT EXISTS deception_events/.test(ensureBody),
  "it creates deception_events");

const initBody = bodyOf(engineSrc, "export async function initDeceptionEngine(");
ok(/await ensureDeceptionTables\(\);/.test(initBody),
  "initDeceptionEngine calls it rather than carrying its own copy");
ok(!/CREATE TABLE IF NOT EXISTS honeypots/.test(initBody.replace(ensureBody, "")),
  "initDeceptionEngine has no inline honeypots DDL of its own");

console.log("\n=== every declared column reaches the DDL ===");
// server/deceptionEngine.ts declares the honeypots pgTable; drizzle-kit never
// creates it (it is filtered out), so the DDL above is the only thing that does.
// A column added to the pgTable and not to the DDL is a runtime "column does not
// exist" on a fresh install — the exact shape of the active_content_approved bug.
const pgTableBody = bodyOf(engineSrc, 'export const honeypots = pgTable("honeypots"');
ok(pgTableBody.length > 200, "located the honeypots pgTable declaration");
const snake = (s: string) => s.replace(/[A-Z]/g, (c) => "_" + c.toLowerCase());
const declared = [...pgTableBody.matchAll(/\b(?:varchar|text|boolean|integer|timestamp|jsonb)\("([a-z_]+)"/g)]
  .map((m) => m[1]);
ok(declared.length >= 12, `read ${declared.length} declared honeypots columns`);
for (const col of declared) {
  // Scoped to the whole function body, not just the CREATE: a column added later
  // via ALTER TABLE … ADD COLUMN IF NOT EXISTS is created just as surely.
  ok(new RegExp(`\\b${col}\\b`).test(ensureBody),
    `honeypots.${col} is created by the DDL (CREATE TABLE or an ADD COLUMN)`);
}
void snake;

console.log("\n=== no test keeps a second copy ===");
const testFiles = readdirSync(join(root, "tests")).filter((f) => f.endsWith(".ts") || f.endsWith(".mjs"));
const offenders: string[] = [];
for (const f of testFiles) {
  const src = readFileSync(join(root, "tests", f), "utf8");
  if (/CREATE TABLE IF NOT EXISTS honeypots/i.test(src) || /CREATE TABLE IF NOT EXISTS deception_events/i.test(src)) {
    // This gate names them in prose; it must not flag itself.
    if (f === "deception-ddl-single-source.test.ts") continue;
    offenders.push(f);
  }
}
ok(offenders.length === 0,
  `no test restates the deception DDL${offenders.length ? ` (found in: ${offenders.join(", ")})` : ""}`);

console.log("\n=== the tests that need the tables ask for them ===");
for (const f of ["deception-agent-decoy-bridge.test.ts", "honey-token-immediate-arming.test.ts"]) {
  const src = readFileSync(join(root, "tests", f), "utf8");
  ok(/await ensureDeceptionTables\(\)/.test(src),
    `${f} calls ensureDeceptionTables() before touching the tables`);
}

console.log("\n=== the tables stay boot-created, so this stays necessary ===");
const cfg = readFileSync(join(root, "drizzle.config.ts"), "utf8");
for (const t of ["honeypots", "deception_events"]) {
  ok(new RegExp(`"${t}"`).test(cfg),
    `drizzle.config.ts still excludes ${t} from drizzle-kit push`);
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
