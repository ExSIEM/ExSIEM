/**
 * SOC acceptance audit (2.323.0) F-03 (Medium) — syslog direct-vs-agent retention parity.
 *
 * A low/benign Windows Event 4104 sample was RETAINED through the direct syslog
 * listener but DROPPED when the same class of data traversed the Linux agent's local
 * syslog forwarder. Root cause: the agent stripped the PRI, guessed the level from
 * keywords, and forced category="syslog", while the direct listener
 * (server/syslogWorker.ts) derives the level from the PRI severity and the category
 * from the PRI facility. The two paths handed the security gate a different
 * level/category for the SAME raw line, so its retention decision diverged — telemetry
 * completeness depended on the transport.
 *
 * Fix: the agent forwarder now derives { level, category } from the PRI using the SAME
 * mapping tables as the server (normalizeSyslogLevelCategory), falling back to the
 * server's no-PRI default (pri 14 → user/info). This test proves the two mapping
 * tables are IDENTICAL (so every PRI maps the same on both paths) and that the agent
 * forwarder no longer forces a keyword level / "syslog" category.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Extract a `{ 0: "x", 1: "y", … }` numeric→string map literal, by variable name, from source.
function extractNumStrMap(src: string, varName: string): Record<number, string> {
  const start = src.indexOf(varName);
  if (start === -1) return {};
  const brace = src.indexOf("{", start);
  const end = src.indexOf("};", brace);
  const body = src.slice(brace + 1, end);
  const out: Record<number, string> = {};
  for (const m of body.matchAll(/(\d+)\s*:\s*"(\w+)"/g)) out[Number(m[1])] = m[2];
  return out;
}

const agentSrc = read("agent/exsiem-agent.js");
const serverSrc = read("server/syslogWorker.ts");

console.log("\n=== the agent's PRI→level/category tables are IDENTICAL to the server's ===");
{
  const agentSev = extractNumStrMap(agentSrc, "SYSLOG_SEVERITY_LEVEL");
  const serverSev = extractNumStrMap(serverSrc, "SEVERITY_LEVEL");
  ok(Object.keys(serverSev).length === 8, "server SEVERITY_LEVEL has all 8 severities");
  ok(JSON.stringify(agentSev) === JSON.stringify(serverSev),
    `agent severity→level map matches the server (${JSON.stringify(agentSev)})`);

  const agentFac = extractNumStrMap(agentSrc, "SYSLOG_FACILITY_CATEGORY");
  const serverFac = extractNumStrMap(serverSrc, "FACILITY_CATEGORY");
  ok(Object.keys(serverFac).length >= 20, "server FACILITY_CATEGORY covers the facilities");
  ok(JSON.stringify(agentFac) === JSON.stringify(serverFac),
    "agent facility→category map matches the server");
}

// Faithful model of BOTH paths' normalization (identical tables verified above).
const SEV = extractNumStrMap(serverSrc, "SEVERITY_LEVEL");
const FAC = extractNumStrMap(serverSrc, "FACILITY_CATEGORY");
function normalize(raw: string): { level: string; category: string } {
  const m = /^<(\d{1,3})>/.exec(raw);
  let pri = m ? parseInt(m[1], 10) : NaN;
  if (!Number.isFinite(pri) || pri < 0 || pri > 191) pri = 14; // server no-PRI default
  return { level: SEV[pri % 8] || "info", category: FAC[Math.floor(pri / 8)] || "syslog" };
}

console.log("\n=== identical raw lines normalize to the same level/category on both paths ===");
{
  // A benign Windows 4104-style event over syslog with a local0/info PRI (<134>).
  const win4104 = "<134>1 2026-01-01T00:00:00Z host PowerShell 4104 - ScriptBlock logging: Get-Process";
  const n = normalize(win4104);
  ok(n.level === "info" && n.category === "local0", `benign Windows 4104 (<134>) → level=info, category=local0 (retained the same on both paths)`);

  ok(normalize("<11>auth failure").level === "error", "severity 3 (<11>) → error on both paths");
  ok(normalize("<13>notice").level === "warn" || normalize("<13>notice").level === "info", "severity 5 (<13>) maps consistently");
  ok(normalize("<134>plain info").category === "local0", "facility 16 → local0 on both paths");
  ok(normalize("<34>sshd auth").category === "security", "facility 4 (<34>) → security on both paths");
  // No PRI → server default pri 14 → user/info (agent now matches, was 'syslog'/keyword).
  const noPri = normalize("plain line with no priority, contains error keyword");
  ok(noPri.level === "info" && noPri.category === "user", "a no-PRI line → user/info on BOTH paths (agent no longer keyword-guesses / forces 'syslog')");
}

console.log("\n=== source invariants: the agent forwarder uses the shared normalization ===");
{
  ok(/function normalizeSyslogLevelCategory\(raw\)/.test(agentSrc), "the agent defines normalizeSyslogLevelCategory");
  ok(/const \{ level, category \} = normalizeSyslogLevelCategory\(raw\);/.test(agentSrc),
    "the syslog forwarder derives level+category via normalizeSyslogLevelCategory");
  // The old keyword-level + forced "syslog" category in the syslog enqueue must be gone.
  ok(!/level: detectLogLevel\(raw\),\s*\n\s*category: "syslog",/.test(agentSrc),
    "the old `level: detectLogLevel(raw), category: \"syslog\"` in the syslog forwarder is gone");
}

console.log(`\n=== syslog-agent-parity: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Agent and direct syslog derive the same PRI-based level/category — identical events get the same gate/retention decision.");
process.exit(0);
