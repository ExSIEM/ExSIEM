/**
 * SOAR authored-vocabulary contract.
 *
 * The shipped playbook library authors step configuration in a vocabulary that
 * the execution engine has to actually read. Measured before this gate existed:
 * 584 of the library's 1,256 config keys were read by NOTHING, and the failure
 * modes were the two worst available —
 *
 *   • the step cannot run at all: all 49 shipped `api_call` steps addressed
 *     their endpoint as `endpoint` while the executor read `url`/`target`, so
 *     every one of them failed with "No URL specified for API call". 27 of the
 *     52 playbooks carry at least one.
 *   • the step runs and quietly does something else: `query_logs.timeRange`
 *     (69 steps) was applied to no query, so a step authored "last 2h" counted
 *     all of retained history and the condition reading its matchCount branched
 *     on a number the author never wrote. `collect_evidence` went further and
 *     REPORTED a windowHours it did not filter on.
 *
 * Neither shape produces a stack trace, and the second produces no error at all,
 * so the only thing that can hold the contract is a check that reads both sides
 * from source and compares them.
 *
 * The contract: every (actionType, configKey) the shipped library authors must be
 *   READ     — the executor reads config.<key>, or
 *   ALIASED  — CONFIG_KEY_ALIASES maps it onto a key the executor reads, or
 *   ADVISORY — ADVISORY_CONFIG_KEYS declares that no effector can carry it out,
 *              in which case the engine echoes it in the step result under
 *              `declaredNotEnforced` so the run log names it.
 *
 * Anything else is a key the author wrote and the product silently ignored.
 */
import { readFileSync } from "fs";
import { randomBytes } from "crypto";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

// server/soarEngine reaches server/db, which THROWS on an unset DATABASE_URL at
// import time — and a static `import` is hoisted above every statement in this
// file, so assigning the env var up here cannot help a static import. The engine
// is therefore pulled in with a dynamic import inside main(), after these run.
// Nothing below queries anything; no connection is opened.
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const engineSrc = read("server/soarEngine.ts");
const librarySrc = read("server/outOfBoxPlaybooks.ts");

// ── Side 1: what the SHIPPED LIBRARY authors ─────────────────────────────────
// Walk each `actionType: "x"` and take the `actionConfig: { ... }` that follows,
// counting brace depth so nested objects/arrays come along whole.
function libraryKeys(src: string): Map<string, Map<string, number>> {
  const out = new Map<string, Map<string, number>>();
  const re = /actionType:\s*"([a-z_]+)"/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(src)) !== null) {
    const action = m[1];
    const cfgAt = src.indexOf("actionConfig:", m.index);
    if (cfgAt < 0) continue;
    const open = src.indexOf("{", cfgAt);
    if (open < 0) continue;
    let depth = 0, i = open;
    for (; i < src.length; i++) {
      if (src[i] === "{") depth++;
      else if (src[i] === "}") { depth--; if (depth === 0) break; }
    }
    const body = src.slice(open + 1, i);
    // TOP-LEVEL keys only, and STRING-AWARE: a notification body is prose like
    // "Manager: {{x}}\nCountry: {{y}}", and a naive scan reads `Manager:` /
    // `Country:` as config keys. Skip quoted spans (and nested objects/arrays)
    // so only real top-level identifiers survive.
    let flat = "", d = 0, quote = "";
    for (let c = 0; c < body.length; c++) {
      const ch = body[c];
      if (quote) {
        if (ch === "\\") { c++; continue; }
        if (ch === quote) quote = "";
        continue;
      }
      if (ch === '"' || ch === "'" || ch === "`") { quote = ch; continue; }
      if (ch === "{" || ch === "[") d++;
      else if (ch === "}" || ch === "]") { d--; if (d === 0) flat += " "; }
      else if (d === 0) flat += ch;
    }
    const bucket = out.get(action) ?? new Map<string, number>();
    for (const km of flat.matchAll(/(?:^|,)\s*([A-Za-z_][A-Za-z0-9_]*)\s*:/g)) {
      bucket.set(km[1], (bucket.get(km[1]) ?? 0) + 1);
    }
    out.set(action, bucket);
  }
  return out;
}

// ── Side 2: what the ENGINE reads ────────────────────────────────────────────
function engineReads(src: string): { perAction: Map<string, Set<string>>; global: Set<string> } {
  const all = new Set<string>();
  for (const m of src.matchAll(/\bconfig\??\.([A-Za-z_][A-Za-z0-9_]*)/g)) all.add(m[1]);
  for (const m of src.matchAll(/actionConfig\??\.([A-Za-z_][A-Za-z0-9_]*)/g)) all.add(m[1]);
  // `authoredConfig` is the alias-normalised but UN-interpolated view of the
  // step's config. Two decisions read it instead of `config` on purpose (which
  // script runs, which branch a condition takes, so trigger data cannot choose
  // either), and those are still real reads of the authored key.
  for (const m of src.matchAll(/authoredConfig\??\.([A-Za-z_][A-Za-z0-9_]*)/g)) all.add(m[1]);
  const start = src.indexOf("switch (step.actionType) {");
  const end = src.indexOf("throw new Error(`Unknown action type:", start);
  const body = src.slice(start, end);
  const perAction = new Map<string, Set<string>>();
  const parts = body.split(/\n      case "([a-z_]+)": \{/);
  const union = new Set<string>();
  for (let i = 1; i < parts.length; i += 2) {
    const keys = new Set<string>();
    for (const m of parts[i + 1].matchAll(/\b(?:authored)?[Cc]onfig\??\.([A-Za-z_][A-Za-z0-9_]*)/g)) { keys.add(m[1]); union.add(m[1]); }
    perAction.set(parts[i], keys);
  }
  // Keys read OUTSIDE any case block apply to every action (storeAs, gotoStep).
  const global = new Set([...all].filter((k) => !union.has(k)));
  return { perAction, global };
}

async function main(): Promise<void> {
  const {
    CONFIG_KEY_ALIASES, ADVISORY_CONFIG_KEYS,
    normalizeActionConfig, parseAuthoredDuration, windowStart,
  } = await import("../server/soarEngine");

  const lib = libraryKeys(librarySrc);
  const { perAction, global } = engineReads(engineSrc);

  console.log("\n=== the extraction is reading real data, not an empty set ===");
  ok(lib.size >= 12, `library parsed: ${lib.size} action types authored`);
  const totalAuthored = [...lib.values()].reduce((n, m) => n + [...m.values()].reduce((a, b) => a + b, 0), 0);
  ok(totalAuthored >= 900, `library parsed: ${totalAuthored} authored config keys`);
  ok(perAction.size >= 12, `engine parsed: ${perAction.size} action executors`);
  ok(global.has("storeAs"), "engine's cross-action reads include storeAs (honored in the step loop, not a case)");
  ok((perAction.get("api_call") ?? new Set()).has("url"), "engine's api_call executor reads config.url");

  console.log("\n=== every key the shipped library authors is read, aliased, or declared advisory ===");
  const orphans: string[] = [];
  for (const [action, keys] of lib) {
    const reads = perAction.get(action);
    if (!reads) { orphans.push(`${action}: NO EXECUTOR`); continue; }
    const aliases = CONFIG_KEY_ALIASES[action] ?? {};
    const advisory = new Set(ADVISORY_CONFIG_KEYS[action] ?? []);
    for (const [key, n] of keys) {
      if (reads.has(key) || global.has(key) || key in aliases || advisory.has(key)) continue;
      orphans.push(`${action}.${key} (${n} step${n === 1 ? "" : "s"})`);
    }
  }
  ok(orphans.length === 0,
    orphans.length === 0
      ? "no orphaned config keys in the shipped playbook library"
      : `${orphans.length} orphaned key(s) — authored by the library, read by nothing:\n      ${orphans.join("\n      ")}`);

  console.log("\n=== the alias and advisory maps are themselves honest ===");
  for (const [action, aliases] of Object.entries(CONFIG_KEY_ALIASES)) {
    const reads = perAction.get(action) ?? new Set<string>();
    for (const [authored, canonical] of Object.entries(aliases)) {
      ok(reads.has(canonical) || global.has(canonical),
        `alias ${action}.${authored} → ${canonical}: the executor really reads ${canonical}`);
    }
  }
  const bothWays: string[] = [];
  for (const [action, keys] of Object.entries(ADVISORY_CONFIG_KEYS)) {
    const reads = perAction.get(action) ?? new Set<string>();
    for (const k of keys) if (reads.has(k)) bothWays.push(`${action}.${k}`);
  }
  ok(bothWays.length === 0,
    bothWays.length === 0
      ? "no key is declared advisory while the executor actually reads it"
      : `declared advisory but read: ${bothWays.join(", ")}`);

  console.log("\n=== advisory intent is REPORTED, never silently dropped ===");
  ok(/declaredNotEnforced/.test(engineSrc), "the engine has a declaredNotEnforced channel");
  ok(/status: "success",[\s\S]{0,600}?declaredNotEnforced/.test(engineSrc),
    "…and a successful step result carries it");
  {
    const { config, declaredNotEnforced } = normalizeActionConfig("block_ip", { ip: "1.2.3.4", duration: "24h" });
    // `duration` IS enforced now: an effected block records a containment_leases
    // row and the leader-gated sweep lifts it, so reporting it as unenforceable
    // would be the inaccuracy this file exists to prevent. `direction` is still
    // advisory — nothing in the block path reads it.
    ok(!declaredNotEnforced.includes("duration"), "block_ip duration is NOT reported unenforced (containment leases enforce it)");
    ok(normalizeActionConfig("block_ip", { ip: "1.2.3.4", direction: "inbound" }).declaredNotEnforced.includes("direction"),
      "…while a genuinely unenforceable key is still collected");
    ok(config.ip === "1.2.3.4", "…and the config still carries the operational keys");
  }

  console.log("\n=== aliases fill an absent canonical key and never override an explicit one ===");
  {
    const a = normalizeActionConfig("api_call", { endpoint: "/api/waf/geo-block", method: "POST" });
    ok(a.config.url === "/api/waf/geo-block", "api_call endpoint fills url when url is absent");
    const b = normalizeActionConfig("api_call", { endpoint: "/authored", url: "https://explicit.example" });
    ok(b.config.url === "https://explicit.example", "an explicitly authored url wins over the endpoint alias");
    const c = normalizeActionConfig("api_call", { endpoint: "", url: "" });
    ok(c.config.url === "", "an empty endpoint does not manufacture a url");
    const d = normalizeActionConfig("run_script", { script: "kill-process", targetHost: "web01" });
    ok(d.config.scriptName === "kill-process" && d.config.target === "web01", "run_script script/targetHost alias onto scriptName/target");
  }

  console.log("\n=== authored durations parse the way the library writes them ===");
  ok(parseAuthoredDuration("2h") === 7_200_000, '"2h" → 2 hours');
  ok(parseAuthoredDuration("30d") === 2_592_000_000, '"30d" → 30 days');
  ok(parseAuthoredDuration("15m") === 900_000, '"15m" → 15 minutes');
  ok(parseAuthoredDuration(3600) === 3_600_000, "a bare number is seconds");
  ok(parseAuthoredDuration("permanent") === null, '"permanent" is open-ended, not a window');
  ok(parseAuthoredDuration("banana") === null, "an unparseable value is not silently treated as zero");
  ok(windowStart(null) === null, "no duration → no window");
  ok(Math.abs(Date.now() - 7_200_000 - windowStart(7_200_000)!.getTime()) < 5_000, "windowStart is `now` minus the duration");

  console.log("\n=== the executors that must apply a window really do ===");
  ok(/getSecurityLogsPaginated\(\{[\s\S]{0,320}?startDate: since/.test(engineSrc),
    "query_logs passes its resolved window to the store as startDate");
  ok(/evidenceSince \? \{ startDate: evidenceSince \}/.test(engineSrc),
    "collect_evidence filters on the window it reports");
  ok(/SOAR_INTEGRATION_BASE_URL/.test(engineSrc),
    "api_call resolves a relative endpoint against a configured integration base");
  ok(/relative path naming an integration this install has not been pointed at/.test(engineSrc),
    "…and an unconfigured base fails with what to set, not 'private/loopback addresses blocked'");

  console.log(`\n${passed} passed, ${failed} failed`);
    process.exit(failed === 0 ? 0 : 1);

}

main().catch((e) => { console.error(e); process.exit(1); });
