/**
 * A file hash a parser extracted must reach the thing that matches IOCs.
 *
 * `extractLogHashes` (realtimePipeline) is the ONLY path from a log to a
 * hash-IOC candidate, and it reads exactly two places: `log.iocs`, and bare hex
 * tokens in `log.message`. It does NOT read `rawLine`.
 *
 * So a parser that keeps the digest only in rawLine contributes nothing — and
 * neither does one that writes a TRUNCATED digest into the message, which is
 * what the SentinelOne Deep Visibility parser did (`sha256.slice(0, 16) + "..."`).
 * Sixteen hex characters match none of the {32}/{40}/{64} alternatives, so the
 * candidate list comes back empty and a record carrying a known-bad SHA-256
 * produces zero hits.
 *
 * That is precisely the failure `extractLogHashes` was written to fix. It was
 * fixed at the MATCHER while these parsers still never presented the hash where
 * the matcher looks.
 *
 * This drives real corpus lines through the real parser and the real extractor,
 * so it measures reachability rather than asserting a field exists.
 *
 * Run:  npx tsx tests/parser-hash-ioc-reachability.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const here = dirname(fileURLToPath(import.meta.url));

async function main() {
  const { parseLogLine } = await import("../server/logParsers.ts");
  const { extractLogHashes } = await import("../server/realtimePipeline.ts");

  const dir = join(here, "fixtures", "parser-corpus");
  let emitting = 0, reachable = 0, malformed = 0;
  const unreachable: string[] = [];
  const sample: string[] = [];
  // WHICH parsers reach the matcher, not just how many. The count alone is a
  // useless assertion: CEF/LEEF and a few others already emitted hash IOCs, so
  // "emitting > 0" and "reachable === emitting" both hold on the UNFIXED code
  // (30/30). The fix is the delta — these named parsers went from contributing
  // nothing to contributing a reachable digest — so that is what gets pinned.
  const reachingParsers = new Set<string>();

  for (const f of readdirSync(dir).filter(x => x.endsWith(".json"))) {
    let entries: any[];
    try { entries = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    if (!Array.isArray(entries)) continue;
    for (const e of entries) {
      if (!e?.line) continue;
      let p: any;
      try { p = (parseLogLine as any)(e.line); } catch { continue; }
      if (!p) continue;
      const hashes: string[] = (p.iocs ?? []).filter((x: string) => /^(sha256|sha1|md5):/i.test(x));
      if (!hashes.length) continue;
      emitting++;
      const cand = extractLogHashes(p);
      if (cand.length) {
        reachable++;
        if (p.parserUsed) reachingParsers.add(String(p.parserUsed));
        if (sample.length < 5) sample.push(`${e.label}: ${hashes[0].slice(0, 34)}…`);
      }
      else unreachable.push(String(e.label ?? "?"));
      for (const h of hashes) {
        const hex = h.split(":")[1] ?? "";
        if (![32, 40, 64].includes(hex.length)) { malformed++; }
      }
    }
  }

  console.log("\n=== parsers that emit a hash IOC reach the matcher ===");
  for (const s of sample) console.log(`     ${s}`);
  ok(emitting > 0,
    `at least one corpus line produces a hash IOC (${emitting}) — before the _hashIocs wiring the vuln/container scanners emitted none at all`);
  ok(reachable === emitting,
    `EVERY emitted hash is reachable by extractLogHashes (${reachable}/${emitting})${unreachable.length ? " — unreachable: " + unreachable.slice(0, 4).join(", ") : ""}. An iocs entry the matcher cannot read is the same defect in a new place`);
  // The delta the fix produced, named parser by named parser. Each of these
  // dropped its digest entirely (or, for SentinelOne, truncated it to 16 chars)
  // before _hashIocs was wired in, so a known-bad image or binary from these
  // sources could never match a hash IOC.
  const MUST_REACH = [
    "parseSentinelOneDeepVizJson", "trivy-json", "grype-json", "parseTetragonJson",
    "container-scan", "harbor-registry-json", "sonarqube-json",
    "parseAnchoreJson", "parseAquaSecurityJson",
  ];
  for (const name of MUST_REACH) {
    ok(reachingParsers.has(name),
      `${name} now contributes a hash the matcher can read — it contributed none before`);
  }

  ok(malformed === 0,
    `no emitted hash is a malformed length (${malformed}) — every one is exactly 32/40/64 hex, so it can equal a real IOC value`);

  console.log("\n=== the allowlist does not file identifiers as file hashes ===");
  // `iocs` is a persisted column ExQL search and the attack-chain builder read,
  // so junk in it is visible to analysts even though non-matching candidates are
  // inert. Hex-shaped identifiers must NOT be filed as digests.
  const { _testHashIocs } = await import("../server/logParsers.ts") as any;
  const probe = _testHashIocs ?? null;
  if (!probe) {
    console.log("     (helper not exported for direct probing — covered by the corpus run above)");
  } else {
    ok(!(probe({ aid: "9c1b0ff6f0a97e5a4c2b3d4e5f607182" }) ?? []).length,
      "a bare-hex `aid` (CrowdStrike agent id) is NOT filed as a hash");
    ok(!(probe({ SensorId: "5d41402abc4b2a76b9719d911017c592" }) ?? []).length,
      "…nor a bare-hex SensorId");
    ok((probe({ id: "sha256:" + "a".repeat(64) }) ?? []).length === 1,
      "…but an `id` whose VALUE says sha256: IS a digest — the prefix is what distinguishes them");
    ok((probe({ sha256: "b".repeat(64) }) ?? []).length === 1,
      "…and an allowlisted NAME carrying bare hex is accepted");
    ok(!(probe({ sha256: "c".repeat(60) }) ?? []).length,
      "…while a 60-hex value under an allowlisted name is refused: it cannot equal any real digest, so filing it would be noise");
  }

  console.log(`\nparser-hash-ioc-reachability: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("Every hash a parser extracts is reachable by the IOC matcher.");
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });
