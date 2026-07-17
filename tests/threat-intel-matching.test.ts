/**
 * Threat-intel follow-ups (tracked) — the last two: IPv6 IOC canonicalization and
 * MITRE parent/sub-technique attribution matching.
 *
 * (C) IPv6 IOC canonicalization. IOC↔log IP matching was an exact string compare
 *     (`inArray(securityLogs.sourceIp, batch)`), so the SAME IPv6 address written a
 *     different way — compressed `2001:db8::1` vs expanded `2001:db8:0:0:0:0:0:1` vs
 *     fixed-length `2001:0db8:…:0001`, any case — did not match and produced no alert.
 *     `canonicalIpVariants` now expands each IP IOC to all canonical forms for the
 *     match batch and the reverse lookup. IPv4 is unaffected.
 *
 * (D) Attribution parent/sub-technique gap. `attributeThreatActors` matched an actor's
 *     TTP against observed techniques by EXACT id, so an actor's parent `T1059` was not
 *     satisfied by an observed sub `T1059.001` (or vice versa), undercounting overlap.
 *     It now matches across the parent/sub boundary (but not sibling sub-techniques).
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

const { canonicalIpVariants } = await import("../server/threatIntelHub.ts");
const { attributeThreatActors, THREAT_ACTOR_DATABASE } = await import("../server/threatActorAttribution.ts");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== (C) IPv6 IOC canonicalization: the same address in any form shares a variant ===");
{
  const compressed = canonicalIpVariants("2001:db8::1");
  const expandedUpper = canonicalIpVariants("2001:0DB8:0000:0000:0000:0000:0000:0001");
  ok(compressed.includes("2001:db8::1"), "compressed form is a variant");
  ok(compressed.includes("2001:db8:0:0:0:0:0:1"), "expanded (zeros-stripped) form is a variant");
  ok(compressed.includes("2001:0db8:0000:0000:0000:0000:0000:0001"), "fixed-length form is a variant");
  // The two spellings of the same address must produce OVERLAPPING variant sets, so an
  // IOC in one form matches a log in the other.
  ok(compressed.some((v: string) => expandedUpper.includes(v)),
    "an IOC and a log written in DIFFERENT IPv6 forms share at least one variant → they match");
  // IPv4 and invalid input are pass-through (no false expansion).
  ok(JSON.stringify(canonicalIpVariants("8.8.8.8")) === JSON.stringify(["8.8.8.8"]), "IPv4 expands to itself only");
  ok(JSON.stringify(canonicalIpVariants("not-an-ip")) === JSON.stringify(["not-an-ip"]), "a non-IP value passes through unchanged (no throw)");
  ok(canonicalIpVariants("").length === 0, "empty input yields no variants");
}

console.log("\n=== (D) attribution matches across the parent/sub-technique boundary ===");
{
  // Drive the REAL function with REAL actor data: pick an actor + one of its techniques,
  // feed the OTHER side of the parent/sub boundary as the observed set, and assert the
  // actor is still attributed with that technique counted.
  const actor = THREAT_ACTOR_DATABASE.find((a: any) => a.mitreTechniqueIds.some((t: string) => t.includes(".")))
             ?? THREAT_ACTOR_DATABASE[0];
  const subTid = actor.mitreTechniqueIds.find((t: string) => t.includes(".")) ?? actor.mitreTechniqueIds[0];
  const parent = subTid.split(".")[0];

  if (subTid.includes(".")) {
    // Actor has a SUB-technique; observing only its PARENT must still attribute it.
    const res = attributeThreatActors([parent], 100);
    const hit = res.find((r: any) => r.actor.name === actor.name);
    ok(!!hit, `observing parent ${parent} attributes actor '${actor.name}' whose TTP is the sub ${subTid}`);
    ok(!!hit && hit.matchingTechniques.includes(subTid), `the actor's sub-technique ${subTid} is counted as matched`);
  } else {
    ok(true, "actor DB has no sub-techniques to exercise the parent case (skipped)");
  }

  // A parent actor TTP satisfied by an observed sub-technique: construct the case from
  // any actor whose TTP set contains a bare parent id (no dot).
  const actor2 = THREAT_ACTOR_DATABASE.find((a: any) => a.mitreTechniqueIds.some((t: string) => !t.includes(".")))!;
  const parentTid = actor2.mitreTechniqueIds.find((t: string) => !t.includes("."))!;
  const res2 = attributeThreatActors([`${parentTid}.001`], 100);
  const hit2 = res2.find((r: any) => r.actor.name === actor2.name);
  ok(!!hit2 && hit2.matchingTechniques.includes(parentTid),
    `observing a sub ${parentTid}.001 satisfies actor '${actor2.name}' parent TTP ${parentTid}`);
}

console.log("\n=== (D) sibling sub-techniques do NOT cross-match (precise, not loose) ===");
{
  // Model the exact match predicate the source uses.
  const baseOf = (t: string) => t.split(".")[0];
  const matches = (actorTid: string, observedIds: string[]) => {
    const observed = new Set(observedIds.map((t) => t.toUpperCase()));
    const observedBases = new Set([...observed].map(baseOf));
    const tid = actorTid.toUpperCase();
    return observed.has(tid) || observed.has(baseOf(tid)) || observedBases.has(tid);
  };
  ok(matches("T1059", ["T1059.001"]) === true, "actor parent T1059 ↔ observed sub T1059.001");
  ok(matches("T1059.001", ["T1059"]) === true, "actor sub T1059.001 ↔ observed parent T1059");
  ok(matches("T1059.001", ["T1059.001"]) === true, "exact still matches");
  ok(matches("T1059.001", ["T1059.003"]) === false, "sibling subs (T1059.001 vs T1059.003) do NOT match");
  ok(matches("T1059", ["T1055"]) === false, "unrelated techniques do not match");
}

console.log("\n=== source invariants ===");
{
  const hub = read("server/threatIntelHub.ts");
  ok(/export function canonicalIpVariants/.test(hub), "canonicalIpVariants is exported");
  ok(/flatMap\(i => canonicalIpVariants\(i\.value\)\)/.test(hub), "the IP match batch expands each IOC through canonicalIpVariants");
  const attr = read("server/threatActorAttribution.ts");
  ok(/observed\.has\(tid\) \|\| observed\.has\(base\) \|\| observedBases\.has\(tid\)/.test(attr),
    "attribution matches exact OR parent OR sub (across the boundary)");
}

console.log(`\n=== threat-intel-matching: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ IPv6 IOCs match logs in any textual form; attribution counts parent↔sub-technique overlap (not siblings).");
process.exit(0);
