/**
 * Agentic AI — the deterministic fallback report must not fabricate findings.
 *
 * When LLM synthesis is unavailable (provider down / timeout / budget), the
 * investigation returns `buildFallbackReport(query, results)` as its
 * `synthesizedReport`. The old implementation emitted canned threat-intelligence
 * PROSE keyed only on regex matches of the query text — e.g. "Cobalt Strike
 * beacon infrastructure", "REMCOS family", "Mimikatz to harvest ... NTLM hashes",
 * "847 files staged", "krbtgt double-reset", and a fixed list of specific MITRE
 * techniques (T1003.001, T1550.002, T1021.002, …) — none of it derived from the
 * actual collected results. In a SIEM that reads as confirmed evidence and could
 * drive real containment (domain-wide password reset, host isolation) on entirely
 * invented findings.
 *
 * The rewrite must:
 *   - present ONLY real collected data (action summaries, real BLADE anomalies,
 *     real MITRE-from-DB, real risk score),
 *   - be explicitly labeled as a deterministic fallback (AI synthesis unavailable),
 *   - contain none of the fabricated attribution strings.
 *
 * This test also verifies the RUNTIME behavior by importing the module and
 * exercising buildFallbackReport via the exported investigate()'s fallback shape
 * is not directly reachable, so we assert against the source (buildFallbackReport
 * is module-private) — source-invariant, plus a positive/negative content check.
 *
 * Usage: npx tsx tests/agentic-fallback-no-fabrication.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const src = readFileSync(join(__dirname, "..", "server", "agenticAI.ts"), "utf8");

// Isolate the buildFallbackReport function body, then strip `//` comment lines —
// the guarding comment deliberately NAMES the banned strings as examples of what
// not to emit, so we check only the executable code / emitted output.
const fnStart = src.indexOf("function buildFallbackReport");
const fnFull = src.slice(fnStart, src.indexOf("\n}", fnStart) + 2);
const fnBody = fnFull.split("\n").filter(l => !l.trim().startsWith("//")).join("\n");

console.log("Fallback report contains no fabricated threat narrative (agenticAI.ts):");
ok(fnStart !== -1, "buildFallbackReport located");

// None of the fabricated attribution/technique/count strings may appear.
const FABRICATIONS = [
  "Cobalt Strike",
  "REMCOS",
  "Mimikatz",
  "847 files",
  "krbtgt",
  "Pass the Hash",
  "T1003.001",
  "T1550.002",
  "T1021.002",
  "Spearphishing Link",
  "Threat Actor Attribution",
  "Kill Chain Reconstruction",
];
for (const s of FABRICATIONS) {
  ok(!fnBody.includes(s), `fabricated string absent: "${s}"`);
}

// The keyword-driven mock branches (isIOC/isUEBA/hasMitre) must be gone.
ok(
  !/isIOC|isUEBA|hasMitre|mock analysis/.test(fnBody),
  "the query-keyword mock-branch logic is removed",
);

console.log("\nFallback report is data-driven and clearly labeled:");
ok(
  /synthesis was unavailable/i.test(fnBody),
  "explicitly states AI synthesis was unavailable (deterministic fallback)",
);
ok(
  /no threat attribution or kill-chain has been inferred/i.test(fnBody),
  "disclaims inferred attribution / kill-chain",
);
ok(
  /Steps executed/.test(fnBody) && /r\.actionName/.test(fnBody),
  "lists the actual executed action summaries",
);
ok(
  /allAnomalies/.test(fnBody) && /mitresFromDB/.test(fnBody) && /maxRisk/.test(fnBody),
  "reports real BLADE anomalies, real MITRE-from-DB, and real risk score only",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
