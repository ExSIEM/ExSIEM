/**
 * BLADE detectDataStaging (T1074.001 Local Data Staging) — archive-creation axis.
 *
 * HIGH (silent FN): the archive-verb gate was `/\b(creat|writ|copy|mov)\b/i`. The
 * trailing `\b` forbids each stem from being a PREFIX of a longer word, so
 * `\bcreat\b` never matches "create/created/creating", `\bwrit\b` never matches
 * "write/written", `\bmov\b` never matches "moved/moving". The ONLY message that
 * ever satisfied the gate was the exact standalone word "copy". Realistic archive
 * logs ("created archive out.zip", "user copied secrets.7z", "moved dump.tar.gz")
 * all failed it, so a user zipping/raring collected data before exfiltration —
 * a classic collection/staging signal, often OUTSIDE a temp dir so the
 * staging-directory branch also misses it — produced NO data_staging anomaly.
 *
 * Fix: anchor only the start of each verb stem (drop the trailing `\b`) and add
 * the common irregulars/synonyms. Still ANDed with the archive-extension test and
 * gated by archiveCount>=3, so it cannot fire on everything.
 *
 * Runs against the REAL detector (exported via DETECTORS; pure — no DB).
 * Usage: npx tsx tests/ueba-data-staging-archive-verb.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const mod: any = await import("../server/uebaEngine.ts");
const DETECTORS = mod.DETECTORS as { name: string; fn: (t: string, logs: any[]) => any[] }[];
const detectDataStaging = DETECTORS.find(d => d.name === "data_staging")!.fn;
const T = "tenant-staging";

let _id = 0;
const L = (o: any) => ({
  id: `l${_id++}`, timestamp: new Date(), sourceIp: null, destinationIp: null,
  port: null, user: null, level: "info", message: "", category: null, protocol: null, source: "h", ...o,
});

// --- The core fix: 3 archives created with realistic verbs must fire ---
console.log("\n=== realistic archive-creation verbs (created/copied/moved) fire ===");
{
  const logs = [
    L({ user: "insider", message: "process created archive C:\\stage\\collected1.zip" }),
    L({ user: "insider", message: "user copied secrets to loot.7z" }),
    L({ user: "insider", message: "moved dump.tar.gz to staging share" }),
  ];
  const out = detectDataStaging(T, logs);
  const hit = out.find((a: any) => a.detectorName === "data_staging" && a.entityId === "insider");
  ok(!!hit, "data_staging fires on 3 archive-creation events with real verbs");
  ok(!!hit && hit.mitreTechniqueId === "T1074.001", "emits T1074.001");
  ok(!!hit && hit.evidence.archiveCount === 3, `archiveCount counted all 3 (got ${hit?.evidence?.archiveCount})`);
}

// --- Each individual conjugation the old regex dropped is now counted ---
console.log("\n=== each conjugation counts as an archive event ===");
for (const verb of ["created", "creating", "create", "wrote", "written", "write", "moved", "moving", "compressed", "archived"]) {
  const logs = [
    L({ user: "u", message: `${verb} evil1.zip` }),
    L({ user: "u", message: `${verb} evil2.rar` }),
    L({ user: "u", message: `${verb} evil3.tar` }),
  ];
  const out = detectDataStaging(T, logs);
  const hit = out.find((a: any) => a.detectorName === "data_staging");
  ok(!!hit && hit.evidence.archiveCount === 3, `"${verb} …archive" → archiveCount=3 (got ${hit?.evidence?.archiveCount ?? 0})`);
}

// --- Guard: does NOT fire on everything. An archive extension with NO verb, or a
//     verb with NO archive extension, must not be counted as an archive event. ---
console.log("\n=== no false-positive broadening ===");
{
  // 3 archive extensions but no create/copy/move verb → not archive-staging
  const noVerb = [
    L({ user: "b", message: "downloaded update1.zip" }),
    L({ user: "b", message: "scanned pkg2.tar.gz" }),
    L({ user: "b", message: "verified sig3.7z" }),
  ];
  ok(detectDataStaging(T, noVerb).length === 0, "archive extension without a staging verb does not fire");

  // Verbs but no archive extension, no temp dir → nothing
  const noArchive = [
    L({ user: "c", message: "created report.docx" }),
    L({ user: "c", message: "moved notes.txt" }),
    L({ user: "c", message: "wrote config.yaml" }),
  ];
  ok(detectDataStaging(T, noArchive).length === 0, "verbs without an archive extension do not fire");

  // Only 2 archive events → below the >=3 threshold
  const two = [
    L({ user: "d", message: "created a.zip" }),
    L({ user: "d", message: "created b.zip" }),
  ];
  ok(detectDataStaging(T, two).length === 0, "2 archive events stay below the >=3 threshold");
}

console.log(`\n=== ueba-data-staging-archive-verb: ${passed} passed, ${failed} failed ===`);
process.exit(failed === 0 ? 0 : 1);
