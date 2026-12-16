/** ExSIEM — release regression test. */
/**
 * The GeoIP database keeps itself current.
 *
 * ExSIEM downloaded MaxMind's GeoLite2 when an administrator called the sync
 * API and never again — and no screen called that API, so linking a license at
 * all took a hand-written request. Every install's countries aged from the day
 * it was loaded with nothing saying so.
 *
 * Pinned here, without the network: when MaxMind is asked and when it is not;
 * that an unchanged checksum costs no download; that a failed check or load is
 * recorded and reported; what System Health says at each age; and that the
 * schedule, the check, the screen and the documents are all wired.
 *
 * NOT covered: a real download from MaxMind (it needs a license key).
 *
 *   npx tsx tests/the-geoip-database-keeps-itself-current.test.ts
 */
import { readFileSync } from "node:fs";
import { resolve, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(root, p), "utf8");
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

async function main(): Promise<void> {
  const G = await import("../server/geoipAutoSync");
  const NOW = Date.parse("2026-12-15T12:00:00Z"), DAY = 86_400_000;
  const ago = (days: number) => new Date(NOW - days * DAY).toISOString();
  const base = { enabled: true, hasLicense: true, offline: false, everyDays: 7, state: "success" as const, lastSyncAt: ago(8), lastCheckedAt: null, now: NOW };

  console.log("\n── 1. when MaxMind is asked ──");
  ok(G.geoipAutoSyncDecision(base).action === "check", "a database 8 days old with a license linked: ask MaxMind");
  ok(G.geoipAutoSyncDecision({ ...base, lastSyncAt: ago(3) }).action === "skip", "3 days old: not yet");
  ok(G.geoipAutoSyncDecision({ ...base, lastSyncAt: ago(7) }).action === "check", "exactly 7 days old: ask");
  ok(G.geoipAutoSyncDecision({ ...base, lastCheckedAt: ago(0.3) }).action === "skip", "asked seven hours ago and told nothing is new: not again today");
  ok(G.geoipAutoSyncDecision({ ...base, lastCheckedAt: ago(1.1) }).action === "check", "…asked yesterday: ask again");
  ok(G.geoipAutoSyncDecision({ ...base, hasLicense: false }).action === "off", "no license linked: nothing to download with");
  ok(G.geoipAutoSyncDecision({ ...base, enabled: false }).action === "off", "GeoIP not enabled: off");
  ok(G.geoipAutoSyncDecision({ ...base, offline: true }).action === "off", "EXSIEM_OFFLINE: no outbound request is made");
  ok(G.geoipAutoSyncDecision({ ...base, everyDays: 0 }).action === "off", "GEOIP_AUTO_SYNC_DAYS=0: off");
  ok(G.geoipAutoSyncDecision({ ...base, state: "syncing" }).action === "skip", "a sync is running: wait");
  ok(G.geoipAutoSyncDecision({ ...base, state: "never", lastSyncAt: null }).action === "skip", "never loaded: the first sync is started by hand, so a mistyped key is seen when it is typed");
  ok(G.geoipAutoSyncDecision({ ...base, state: "error", lastSyncAt: ago(20) }).action === "check", "a failed sync over an old database is tried again");
  ok(G.geoipAutoSyncDays({}) === 7 && G.geoipAutoSyncDays({ GEOIP_AUTO_SYNC_DAYS: "30" }) === 30 && G.geoipAutoSyncDays({ GEOIP_AUTO_SYNC_DAYS: "0" }) === 0
     && G.geoipAutoSyncDays({ GEOIP_AUTO_SYNC_DAYS: "soon" }) === 7 && G.geoipAutoSyncDays({ GEOIP_AUTO_SYNC_DAYS: "-3" }) === 7, "the setting reads a number of days; nonsense is the default, 0 is off");

  console.log("\n── 2. one pass: what is downloaded, what is recorded ──");
  const SHA = createHash("sha256").update("the archive already loaded").digest("hex");
  const NEWER = createHash("sha256").update("a newer archive").digest("hex");
  const run = async (o: { facts?: any; loaded?: string | null; remote?: any; sync?: any }) => {
    const calls = { remote: 0, sync: 0, notes: [] as string[] };
    const r = await G.geoipAutoSyncPass({
      facts: o.facts ?? base, loadedSha256: o.loaded === undefined ? SHA : o.loaded,
      remoteSha256: async () => { calls.remote++; return o.remote ?? { ok: true, sha256: SHA }; },
      sync: async () => { calls.sync++; return o.sync ?? { state: "success", error: null, networkCount: 3_512_004 }; },
      note: async (t) => { calls.notes.push(t); },
    });
    return { r, calls };
  };
  {
    const { r, calls } = await run({});
    ok(r.ran === "unchanged" && calls.remote === 1 && calls.sync === 0, "MaxMind's checksum is the one already loaded: nothing is downloaded");
    ok(calls.notes.length === 1 && /not published a newer/.test(calls.notes[0]), "…and the check is recorded as a check");
  }
  {
    const { r, calls } = await run({ remote: { ok: true, sha256: NEWER } });
    ok(r.ran === "updated" && calls.sync === 1 && /loaded a newer database \(3,512,004 networks\)/.test(calls.notes[0] ?? ""), "a different checksum: the new database is downloaded and loaded, and that is recorded");
  }
  {
    const { r, calls } = await run({ loaded: null, remote: { ok: true, sha256: NEWER } });
    ok(r.ran === "updated" && calls.sync === 1, "a database loaded before checksums were kept is refreshed once, then compared from there");
  }
  {
    const { r, calls } = await run({ remote: { ok: false, message: "MaxMind rejected the license key (401)" } });
    ok(r.ran === "failed" && calls.sync === 0 && /could not check — MaxMind rejected the license key/.test(calls.notes[0] ?? ""), "MaxMind refuses the key: nothing is downloaded and the reason is recorded");
  }
  {
    const { r, calls } = await run({ remote: { ok: true, sha256: NEWER }, sync: { state: "error", error: "GeoIP archive exceeds the cap", networkCount: 0 } });
    ok(r.ran === "failed" && /loading it failed — GeoIP archive exceeds the cap/.test(calls.notes[0] ?? ""), "a download that will not load is a failure with its reason, not a silent retry");
  }
  for (const facts of [{ ...base, lastSyncAt: ago(2) }, { ...base, offline: true }, { ...base, hasLicense: false }]) {
    const { r, calls } = await run({ facts });
    ok((r.ran === "skipped" || r.ran === "off") && calls.remote === 0 && calls.sync === 0 && calls.notes.length === 0, `not due / offline / no license: MaxMind is not contacted at all  [${r.ran}: ${r.detail}]`);
  }

  console.log("\n── 3. what System Health says ──");
  const fresh = (o: any) => G.geoipFreshness({ ...base, lastCheckNote: null, error: null, networkCount: 3_512_004, ...o });
  ok(fresh({ lastSyncAt: ago(2) }).level === "ok" && /loaded 2 days ago/.test(fresh({ lastSyncAt: ago(2) }).message) && /refreshed automatically every 7 days/.test(fresh({ lastSyncAt: ago(2) }).message), "two days old, license linked: current, and it says it is refreshed every 7 days");
  ok(fresh({ lastSyncAt: ago(60) }).level === "warning" && /out of date/.test(fresh({ lastSyncAt: ago(60) }).title), "sixty days old: a warning that it is out of date");
  {
    const air = fresh({ lastSyncAt: ago(60), hasLicense: false });
    ok(air.level === "warning" && /not refreshed automatically: no MaxMind license/.test(air.message) && /load a newer archive from a file/.test(air.message), "…and an install with no license is told why nothing refreshes it and what to do");
  }
  ok(fresh({ lastSyncAt: ago(10), state: "error", error: "MaxMind download failed: HTTP 401" }).level === "warning", "a failed sync over a ten-day-old database is a warning with the error");
  ok(fresh({ enabled: false, hasLicense: false, state: "never", lastSyncAt: null, networkCount: 0 }).level === "not_verified", "never set up: said plainly, not raised as a fault");
  ok(fresh({ state: "never", lastSyncAt: null, networkCount: 0 }).level === "not_verified" && /Sync now/.test(fresh({ state: "never", lastSyncAt: null, networkCount: 0 }).message), "license saved, never synced: it says to press Sync now");
  ok(/last check: MaxMind has not published a newer database/.test(fresh({ lastSyncAt: ago(9), lastCheckNote: "MaxMind has not published a newer database" }).message), "the last check's outcome is part of the message");

  console.log("\n── 4. it is wired, shown and documented ──");
  const svc = read("server/maxmindService.ts");
  ok(/archiveSha256: downloaded \? createHash\("sha256"\)\.update\(zipBuf\)\.digest\("hex"\) : null/.test(svc), "a sync records the checksum of the archive it downloaded (none for a file loaded by hand)");
  ok(/export async function remoteArchiveSha256\(\)/.test(svc) && /"zip\.sha256"/.test(svc) && /\\b\[0-9a-f\]\{64\}\\b/.test(svc), "MaxMind's published checksum is read from its .sha256 file");
  ok(/export async function noteAutoCheck[\s\S]{0,160}writeStatus\(\{ lastCheckedAt: [^}]*lastCheckNote: note \}\)/.test(svc), "recording a check never touches when the data was last loaded");
  ok(/if \(workerId\(\) <= 1\) startGeoipAutoSync\(\);/.test(read("server/index.ts")), "one worker per node runs the schedule");
  const auto = read("server/geoipAutoSync.ts");
  ok(/pg_try_advisory_lock/.test(auto) && /const fresh = await readGeoipFacts\(\);/.test(auto), "nodes take turns, and the turn re-reads the facts so two nodes do not both download");
  ok(/key: "geoip_freshness"/.test(read("server/maintenanceMonitor.ts")), "System Health has the check");
  ok(/autoSync: \{ everyDays: facts\.everyDays, active: d\.action !== "off", reason: d\.reason, freshness: geoipFreshness\(facts\) \}/.test(read("server/routes/geoip.ts")), "the status API carries what the schedule will do");
  const card = read("client/src/components/GeoipCard.tsx");
  ok(/"\/api\/geoip\/maxmind", "PUT"/.test(card) && /"\/api\/geoip\/maxmind\/test", "POST"/.test(card) && /"\/api\/geoip\/maxmind\/sync", "POST"/.test(card), "there is a screen that links a license, tests it and syncs (there was none)");
  ok(/type="password"/.test(card) && !/data\.licenseKey|syncStatus\.licenseKey/.test(card), "the license key is typed in and never shown back");
  ok(/isSuperAdmin \?/.test(card) && /geoip-superadmin-only/.test(card), "setup is superadmin work; an admin sees the status and is told why");
  ok(!/<Select|<select/.test(card), "the edition is picked with buttons, not a dropdown");
  ok(/<GeoipCard \/>/.test(read("client/src/pages/system-health.tsx")), "the card is on System → Health");
  for (const [doc, re] of [[".env.example", /^# GEOIP_AUTO_SYNC_DAYS=7$/m], ["docs/CONFIGURATION.md", /\| `GEOIP_AUTO_SYNC_DAYS` \| `7` \|/], ["README.md", /GEOIP_AUTO_SYNC_DAYS/]] as const) {
    ok(re.test(read(doc)), `${doc} names GEOIP_AUTO_SYNC_DAYS`);
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} the GeoIP database keeps itself current: ${passed} passed, ${failed} failed`);
  process.exit(failed === 0 ? 0 : 1);
}
main().catch((e) => { console.error(e); process.exit(1); });
