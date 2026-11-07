/** ExSIEM — release regression test. */
/**
 * OPS-10 / OPS-11 / OPS-14 — the OSV mirror never loses or rewrites an
 * advisory because of what it could not read.
 *
 * OPS-10: `{ id, affected: [{}] }` classified as out-of-scope, and out-of-scope
 *   is a DELETE: a damaged record removed a real advisory from the mirror.
 * OPS-11: the 2,001st event of a range and the 20,001st listed version were
 *   silently dropped, changing which versions the stored advisory applies to.
 * OPS-14: eight delta workers share one Ingestor; flush awaited the database
 *   and then cleared the shared buffers, discarding records added meanwhile.
 *
 * Runs the real classifyAdvisory and the real Ingestor (its database writer
 * stubbed with a controllable one).
 *
 * Run: npx tsx tests/ops-osv-mirror-completeness.test.ts
 */
import { loadModule } from "./_ops-vm-load";

process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
const { classifyAdvisory } = await import("../server/osvMirrorStore");

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };

const P = ["Debian:12"];
console.log("\n── OPS-10: an unreadable affected[] is never a removal ──");
{
  ok(classifyAdvisory({ id: "DSA-1", modified: "2026-01-01T00:00:00Z", affected: [{}] }, P, "Debian").kind === "malformed",
    "affected: [{}] → malformed (kept), not out-of-scope (deleted)");
  ok(classifyAdvisory({ id: "DSA-2", affected: [{ package: { ecosystem: "Debian:12" } }] }, P, "Debian").kind === "malformed",
    "an entry with no package name → malformed");
  ok(classifyAdvisory({ id: "DSA-3", affected: [{ package: { ecosystem: "Debian:12", name: "x" }, ranges: [{ type: "ECOSYSTEM", events: [{ bogus: 1 }] }] }] }, P, "Debian").kind === "malformed",
    "an in-scope entry whose listed range cannot be read → malformed");
  ok(classifyAdvisory({ id: "PYSEC-1", affected: [{ package: { ecosystem: "PyPI", name: "x" }, versions: ["1.0"] }] }, P, "Debian").kind === "out-of-scope",
    "a readable entry in an ecosystem the mirror does not hold is still out-of-scope");
  ok(classifyAdvisory({ id: "OSV-GIT", affected: [{ ranges: [{ type: "GIT", repo: "https://x", events: [{ introduced: "0" }] }] }] }, P, "Debian").kind === "out-of-scope",
    "a package-less GIT-only entry (valid OSV) is out-of-scope, not damage");
  ok(classifyAdvisory({ id: "DSA-4", affected: [{ package: { ecosystem: "Debian:12", name: "x" }, versions: ["1.0"] }] }, P, "Debian").kind === "keep",
    "a readable in-scope record is kept");
}

console.log("\n── OPS-11: over-limit applicability is refused, not truncated ──");
{
  const events = Array.from({ length: 2001 }, (_, i) => (i % 2 === 0 ? { introduced: `1.${i}` } : { fixed: `1.${i}` }));
  const v1 = classifyAdvisory({ id: "DSA-E", affected: [{ package: { ecosystem: "Debian:12", name: "x" }, ranges: [{ type: "ECOSYSTEM", events }] }] }, P, "Debian");
  ok(v1.kind === "malformed" && /limit/.test((v1 as any).reason), `2,001 range events → malformed with a limit reason (got ${v1.kind})`);
  const v2 = classifyAdvisory({ id: "DSA-V", affected: [{ package: { ecosystem: "Debian:12", name: "x" }, versions: Array.from({ length: 20_001 }, (_, i) => `1.${i}`) }] }, P, "Debian");
  ok(v2.kind === "malformed", `20,001 listed versions → malformed (got ${v2.kind})`);
  const v3 = classifyAdvisory({ id: "DSA-OK", affected: [{ package: { ecosystem: "Debian:12", name: "x" }, ranges: [{ type: "ECOSYSTEM", events: events.slice(0, 2000) }] }] }, P, "Debian");
  ok(v3.kind === "keep" && (v3 as any).advisory.affected[0].ranges[0].events.length === 2000, "exactly 2,000 events is stored whole");
}

console.log("\n── OPS-14: concurrent flushes never drop buffered records ──");
{
  const applied: string[] = [];
  const gates: Array<() => void> = [];
  const store = {
    applyAdvisoryBatch: async (_a: string, ups: any[], dels: string[]) => {
      await new Promise<void>((r) => gates.push(r));
      for (const u of ups) applied.push(u.id);
      return { advisories: ups.length, deleted: dels.length };
    },
    classifyAdvisory, ensureOsvMirrorSchema: async () => {}, pruneArchive: async () => {}, readMirrorStates: async () => [],
    recountArchive: async () => {}, writeMirrorState: async () => {}, trimRevisionFor: () => 3,
  };
  const syncMod = loadModule("server/osvMirrorSync.ts", {
    "./db": { db: {}, pool: {} },
    "drizzle-orm": { sql: () => ({}) },
    "./lib/zipArchive": { openZip: async () => { throw new Error("unused"); } },
    "./osvMirrorStore": store,
    "./osvMirrorConfig": { archiveForEcosystem: () => "Debian", effectivePrefixes: () => P, FIRST_TICK_MS: 0, matchesAnyPrefix: () => true, orderArchives: (x: any) => x, readOsvMirrorConfig: () => ({}), RETRY_BACKOFF_MS: 0 },
    "./osvMirrorLookup": { clearMirrorStateMemo: () => {} },
    "./vulnScanner": { APP_DEP_ECOSYSTEMS: [], mapOsToEcosystem: () => null },
  }, "module.exports.Ingestor = Ingestor;");
  const ing = new syncMod.Ingestor("Debian", P, true);
  const rec = (n: number) => ({ id: `DSA-${n}`, modified: "2026-01-01T00:00:00Z", affected: [{ package: { ecosystem: "Debian:12", name: `p${n}` }, versions: ["1.0"] }] });
  // 300 records fill a batch and start flush #1 (held open by the gate).
  const adds: Promise<void>[] = [];
  for (let i = 0; i < 300; i++) adds.push(ing.add(rec(i), `DSA-${i}`));
  await new Promise((r) => setImmediate(r));
  // While #1 is in flight, another worker adds one more record.
  const late = ing.add(rec(300), "DSA-300");
  await new Promise((r) => setImmediate(r));
  // Release flush #1, then let done() flush the rest.
  const drain = (async () => { for (let k = 0; k < 50; k++) { while (gates.length) gates.shift()!(); await new Promise((r) => setTimeout(r, 1)); } })();
  await Promise.all([...adds, late]);
  const out = await ing.done();
  await drain;
  ok(applied.includes("DSA-300"), `the record added during an in-flight flush was applied (applied ${applied.length}/301)`);
  ok(out.stored === 301 && applied.length === 301, `report and writes agree: stored=${out.stored}, written=${applied.length}`);
}

console.log(`\nOPS OSV mirror completeness: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
