/**
 * The mirror's sync keeps what it holds correct and never lies about how fresh it is.
 *
 * WHAT IS PINNED. server/osvMirrorSync.ts moves OSV's published files onto this
 * manager three ways — a FULL archive, a DELTA from modified_id.csv, and zips
 * dropped in an IMPORT directory for an air-gapped install — and records, per
 * archive, when it last finished and how far its data reaches. The network here is
 * an injected fetch serving OSV's real file layout, so what is proven is OUR
 * handling of that layout (paths, checksums, watermark, failure), not the
 * availability of the storage bucket:
 *
 *   1. FULL: the first sync downloads `<Archive>/all.zip`, verifies the published
 *      MD5, ingests only mirrored entries, drops withdrawn records, stamps
 *      synced_at with the sync time and the watermark with the newest advisory,
 *      and leaves no temp file behind;
 *   2. a second sync inside the cadence does nothing and fetches nothing;
 *   3. DELTA: past the cadence only `modified_id.csv` and the changed records are
 *      fetched, an updated advisory is REPLACED, a record that is now 404 is
 *      removed, and the watermark advances;
 *   4. a record that fails mid-delta fails the archive, keeps every earlier row,
 *      records the error, and does NOT advance synced_at or the watermark — so the
 *      next run re-reads the same window; the next success advances both;
 *   5. a bad checksum or a short download fails the archive and leaves the old data;
 *      (a volume too small for the archive fails before it is read, saying so);
 *      (a failed archive is then left alone for 30 minutes by the scheduler, and Sync now ignores that);
 *   6. a release added to the configuration forces a FULL download (a delta cannot
 *      supply a release it never held); a release removed PRUNES its rows;
 *   7. more changes than DELTA_FALLBACK_LIMIT falls back to one archive download;
 *   8. EXSIEM_OFFLINE: no network call at all;
 *   9. IMPORT: a zip in the import directory is ingested with synced_at set to its
 *      NEWEST ADVISORY (a six-month-old archive must not read as fresh), is not
 *      re-imported on the next tick, and a symlink, a zip of an unmirrored
 *      archive, a non-OSV zip and a corrupt file are each refused with a reason
 *      without stopping the others;
 *   10. one sync at a time; disabled and no-ecosystem runs say why they did not run;
 *   12. (EXSIEM-106-003) a record this manager could not READ is never a
 *      removal, is counted, and past a threshold fails the archive so it is not
 *      stamped as current — and a failed run re-reads how much it actually
 *      holds instead of going on reporting the previous run's count.
 *
 * Run: DATABASE_URL=… SESSION_SECRET=… FIELD_ENCRYPTION_KEY=… npx tsx tests/osv-mirror-sync.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sql } from "drizzle-orm";
import { strToU8, zipSync } from "fflate";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const S = `T${Date.now().toString(36)}`;
const A = `Arc${S}`;                    // a fake OSV archive: it cannot collide with a real mirror
const BASE = "https://osv.test/bucket";
const P1 = `${A}:1`;
const P2 = `${A}:2`;

const rec = (id: string, modified: string, pkg: string, fixed: string, eco = P1, extra: Record<string, unknown> = {}) => ({
  id, modified, published: modified, summary: `s ${id}`, upstream: ["CVE-2026-1111"],
  affected: [{ package: { ecosystem: eco, name: pkg }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed }] }], versions: ["1", "2", "3"] }],
  ...extra,
});
const zipOf = (records: Array<Record<string, any>>): Uint8Array =>
  zipSync(Object.fromEntries(records.map((r) => [`${r.id}.json`, strToU8(JSON.stringify(r))])));
const md5 = (b: Uint8Array) => createHash("md5").update(b).digest("base64");
const csvOf = (rows: Array<[string, string]>) => rows.map(([t, id]) => `${t},${id}`).join("\n") + "\n";

type Handler = () => Response;
function net(routes: Record<string, Handler>) {
  const calls: string[] = [];
  const fetchFn = async (url: string): Promise<Response> => {
    calls.push(url.replace(BASE, ""));
    const h = routes[url.replace(BASE, "")];
    return h ? h() : new Response("not found", { status: 404 });
  };
  return { calls, fetchFn };
}
const zipResponse = (bytes: Uint8Array, over: { md5?: string; length?: number } = {}): Handler => () =>
  new Response(Buffer.from(bytes), { headers: { "content-length": String(over.length ?? bytes.length), "x-goog-hash": `crc32c=AAAAAA==,md5=${over.md5 ?? md5(bytes)}`, "last-modified": "Wed, 07 Oct 2026 04:00:00 GMT" } });
const jsonResponse = (o: unknown): Handler => () => new Response(JSON.stringify(o), { status: 200 });

async function main(): Promise<void> {
  const store = await import("../server/osvMirrorStore");
  const sync = await import("../server/osvMirrorSync");
  const { readOsvMirrorConfig } = await import("../server/osvMirrorConfig");
  const { db } = await import("../server/db");
  await store.ensureOsvMirrorSchema();

  const importDir = mkdtempSync(join(tmpdir(), "osv-import-test-"));
  const tmpBefore = readdirSync(tmpdir()).filter((n) => n.startsWith("exsiem-osv-")).length;
  const cfg = (over: Record<string, unknown> = {}) => ({
    ...readOsvMirrorConfig({}), baseUrl: BASE, importDir, auto: false, explicitPrefixes: [P1], syncIntervalHours: 24, maxAgeHours: 72, ...over,
  });
  const run = (deps: Record<string, unknown>, trigger: "schedule" | "manual" | "boot" = "schedule") =>
    sync.syncMirror(trigger, { skipClusterLock: true, ...deps } as any);
  const state = async () => (await store.readMirrorStates()).find((s) => s.archive === A);
  const ids = async () => ((await db.execute(sql`SELECT id FROM osv_mirror_advisories WHERE archive = ${A} ORDER BY id`)) as any).rows.map((r: any) => r.id as string);
  const cleanup = async () => {
    await db.execute(sql`DELETE FROM osv_mirror_advisories WHERE archive = ${A}`);
    await db.execute(sql`DELETE FROM osv_mirror_state WHERE archive = ${A}`);
    rmSync(importDir, { recursive: true, force: true });
  };

  const T0 = new Date("2026-10-07T06:00:00Z");
  try {
    console.log("1. a full first sync");
    const all1 = zipOf([
      rec(`${S}-R1`, "2026-10-01T00:00:00Z", "alpha", "1.2"),
      rec(`${S}-R2`, "2026-10-03T00:00:00Z", "beta", "2.0"),
      rec(`${S}-WD`, "2026-10-02T00:00:00Z", "gamma", "1", P1, { withdrawn: "2026-10-02T00:00:00Z" }),
      rec(`${S}-OTHER`, "2026-10-02T00:00:00Z", "delta", "1", `${A}:9`),
    ]);
    const n1 = net({ [`/${A}/all.zip`]: zipResponse(all1) });
    const r1 = await run({ config: cfg(), fetchFn: n1.fetchFn, now: () => T0 });
    const a1 = r1.archives.find((a) => a.archive === A);
    ok(a1?.outcome === "synced" && a1.mode === "full", "the first sync of an archive is a full download");
    ok(JSON.stringify(await ids()) === JSON.stringify([`${S}-R1`, `${S}-R2`]), "only mirrored, non-withdrawn records are stored (the withdrawn one and the other release are not)");
    ok(JSON.stringify(n1.calls) === JSON.stringify([`/${A}/all.zip`]), "exactly one request was made: the archive");
    const st1 = await state();
    ok(st1?.syncedAt?.toISOString() === T0.toISOString(), "synced_at is the moment of the sync");
    ok(st1?.watermark?.toISOString() === "2026-10-03T00:00:00.000Z", "the watermark is the newest advisory modification time the archive held");
    ok(st1?.mode === "full" && st1?.prefixes.join() === P1 && st1?.lastError === null && st1?.advisoryCount === 2, "mode, prefixes, advisory count recorded and no error");
    ok(readdirSync(tmpdir()).filter((n) => n.startsWith("exsiem-osv-")).length === tmpBefore, "the downloaded archive's temp directory is gone");

    console.log("2. a second sync inside the cadence does nothing");
    const n2 = net({});
    const r2 = await run({ config: cfg(), fetchFn: n2.fetchFn, now: () => new Date(T0.getTime() + 3_600_000) });
    ok(r2.archives.find((a) => a.archive === A)?.outcome === "fresh" && n2.calls.length === 0, "an hour later: fresh, and not one request");

    console.log("3. a delta");
    const T1 = new Date(T0.getTime() + 25 * 3_600_000);
    const n3 = net({
      [`/${A}/modified_id.csv`]: () => new Response(csvOf([["2026-10-08T01:00:00Z", `${S}-R3`], ["2026-10-07T20:00:00Z", `${S}-R2`], ["2026-10-02T00:00:00Z", `${S}-R1`]])),
      [`/${A}/${S}-R2.json`]: jsonResponse(rec(`${S}-R2`, "2026-10-07T20:00:00Z", "beta", "2.1")),
      [`/${A}/${S}-R3.json`]: jsonResponse(rec(`${S}-R3`, "2026-10-08T01:00:00Z", "epsilon", "9")),
    });
    const r3 = await run({ config: cfg(), fetchFn: n3.fetchFn, now: () => T1 });
    ok(r3.archives.find((a) => a.archive === A)?.mode === "delta", "past the cadence the sync is a delta");
    ok(JSON.stringify(n3.calls.sort()) === JSON.stringify([`/${A}/modified_id.csv`, `/${A}/${S}-R2.json`, `/${A}/${S}-R3.json`].sort()), "only the list and the two advisories newer than the watermark were fetched — R1 (older) was not");
    const beta = await store.readAffected(["beta"], P1);
    ok(beta.length === 1 && JSON.stringify(beta[0].ranges).includes("2.1") && !JSON.stringify(beta[0].ranges).includes('"2.0"'), "the updated advisory REPLACED its old entry");
    ok((await ids()).includes(`${S}-R3`), "the new advisory arrived");
    ok((await state())?.watermark?.toISOString() === "2026-10-08T01:00:00.000Z" && (await state())?.syncedAt?.toISOString() === T1.toISOString(), "the watermark and synced_at advanced");

    console.log("4. a record that fails mid-delta");
    const T2 = new Date(T1.getTime() + 25 * 3_600_000);
    const before = await state();
    const n4 = net({
      [`/${A}/modified_id.csv`]: () => new Response(csvOf([["2026-10-09T05:00:00Z", `${S}-R4`], ["2026-10-09T04:00:00Z", `${S}-R1`]])),
      [`/${A}/${S}-R1.json`]: jsonResponse(rec(`${S}-R1`, "2026-10-09T04:00:00Z", "alpha", "1.9")),
      [`/${A}/${S}-R4.json`]: () => new Response("boom", { status: 500 }),
    });
    const r4 = await run({ config: cfg(), fetchFn: n4.fetchFn, now: () => T2 });
    ok(r4.archives.find((a) => a.archive === A)?.outcome === "failed", "the archive reports failed");
    const st4 = await state();
    ok(st4?.syncedAt?.toISOString() === before?.syncedAt?.toISOString() && st4?.watermark?.toISOString() === before?.watermark?.toISOString(), "neither synced_at nor the watermark moved, so the window is re-read next time");
    ok(/R4|500/.test(st4?.lastError ?? ""), "the error is recorded where the status screen reads it");
    ok((await ids()).includes(`${S}-R2`) && (await ids()).includes(`${S}-R3`), "earlier rows are untouched");
    const n4b = net({
      [`/${A}/modified_id.csv`]: () => new Response(csvOf([["2026-10-09T05:00:00Z", `${S}-R4`], ["2026-10-09T04:00:00Z", `${S}-R1`]])),
      [`/${A}/${S}-R1.json`]: jsonResponse(rec(`${S}-R1`, "2026-10-09T04:00:00Z", "alpha", "1.9")),
      [`/${A}/${S}-R4.json`]: jsonResponse(rec(`${S}-R4`, "2026-10-09T05:00:00Z", "zeta", "3")),
    });
    const min = (base: Date, minutes: number) => new Date(base.getTime() + minutes * 60_000);
    const tooSoon = await run({ config: cfg(), fetchFn: n4b.fetchFn, now: () => min(T2, 10) });
    const d4 = tooSoon.archives.find((a) => a.archive === A);
    ok(d4?.outcome === "skipped" && /retrying after 30 minutes/.test(d4.detail ?? "") && n4b.calls.length === 0, "ten minutes after a failure the scheduler leaves the archive alone: skipped with the reason, and not one request");
    const r4b = await run({ config: cfg(), fetchFn: n4b.fetchFn, now: () => min(T2, 31) });
    ok(r4b.archives.find((a) => a.archive === A)?.outcome === "synced" && (await state())?.lastError === null, "past the back-off the next run succeeds and clears the error");
    ok((await state())?.watermark?.toISOString() === "2026-10-09T05:00:00.000Z" && (await ids()).includes(`${S}-R4`), "and the watermark advances past the record that had failed");

    console.log("5. a record that is now gone");
    const T3 = new Date(T2.getTime() + 26 * 3_600_000);
    const n5 = net({
      [`/${A}/modified_id.csv`]: () => new Response(csvOf([["2026-10-10T00:00:00Z", `${S}-R3`]])),
      // no route for R3.json → 404
    });
    await run({ config: cfg(), fetchFn: n5.fetchFn, now: () => T3 });
    ok(!(await ids()).includes(`${S}-R3`), "a listed advisory that answers 404 is removed from the mirror");

    console.log("6. a bad or short download");
    const T4 = new Date(T3.getTime() + 1 * 3_600_000);
    const stBefore = await state();
    const all6 = zipOf([rec(`${S}-NEW`, "2026-10-11T00:00:00Z", "eta", "1", P2)]);
    const bad = net({ [`/${A}/all.zip`]: zipResponse(all6, { md5: "AAAAAAAAAAAAAAAAAAAAAA==" }) });
    const r6 = await run({ config: cfg({ explicitPrefixes: [P1, P2] }), fetchFn: bad.fetchFn, now: () => T4 });
    ok(r6.archives.find((a) => a.archive === A)?.outcome === "failed" && /checksum/.test(r6.archives.find((a) => a.archive === A)?.detail ?? ""), "a download that does not match the published MD5 fails the archive");
    ok(!(await ids()).includes(`${S}-NEW`) && (await state())?.syncedAt?.toISOString() === stBefore?.syncedAt?.toISOString(), "and stores nothing and moves nothing");
    const short = net({ [`/${A}/all.zip`]: zipResponse(all6, { length: all6.length + 500 }) });
    const r6b = await run({ config: cfg({ explicitPrefixes: [P1, P2] }), fetchFn: short.fetchFn, now: () => new Date(T4.getTime() + 31 * 60_000) });
    ok(r6b.archives.find((a) => a.archive === A)?.outcome === "failed" && /cut short/.test(r6b.archives.find((a) => a.archive === A)?.detail ?? ""), "a download shorter than its content-length fails the archive");

    const tiny = net({ [`/${A}/all.zip`]: zipResponse(all6) });
    const r6c = await run({ config: cfg({ explicitPrefixes: [P1, P2] }), fetchFn: tiny.fetchFn, now: () => new Date(T4.getTime() + 62 * 60_000), freeBytes: async () => 100 });
    const d6c = r6c.archives.find((a) => a.archive === A);
    ok(d6c?.outcome === "failed" && /not enough free space/.test(d6c.detail ?? "") && /TMPDIR/.test(d6c.detail ?? ""), "a volume too small for the archive fails BEFORE the download is read, naming the remedy");
    ok(!(await ids()).includes(`${S}-NEW`), "and stores nothing");
    const held = net({ [`/${A}/all.zip`]: zipResponse(all6) });
    const skippedAgain = await run({ config: cfg({ explicitPrefixes: [P1, P2] }), fetchFn: held.fetchFn, now: () => new Date(T4.getTime() + 63 * 60_000) });
    ok(skippedAgain.archives.find((a) => a.archive === A)?.outcome === "skipped" && held.calls.length === 0, "a scheduled run a minute after that failure is held back");
    const forced = await run({ config: cfg({ explicitPrefixes: [P1, P2] }), fetchFn: held.fetchFn, now: () => new Date(T4.getTime() + 64 * 60_000), freeBytes: async () => 100 }, "manual");
    ok(forced.archives.find((a) => a.archive === A)?.outcome === "failed" && held.calls.length === 1, "Sync now ignores the back-off and tries at once");

    console.log("7. a release added forces a full download; a release removed prunes");
    const good = net({ [`/${A}/all.zip`]: zipResponse(zipOf([
      rec(`${S}-R1`, "2026-10-01T00:00:00Z", "alpha", "1.2"),
      rec(`${S}-NEW`, "2026-10-11T00:00:00Z", "eta", "1", P2),
    ])) });
    const r7 = await run({ config: cfg({ explicitPrefixes: [P1, P2] }), fetchFn: good.fetchFn, now: () => new Date(T4.getTime() + 100 * 60_000) });
    ok(r7.archives.find((a) => a.archive === A)?.mode === "full" && good.calls.join() === `/${A}/all.zip`, "adding a release to the set is a full archive download, not a delta");
    ok((await ids()).includes(`${S}-NEW`) && (await state())?.prefixes.join() === `${P1},${P2}`, "the new release's advisory is stored and the state names both prefixes");
    const T5 = new Date(T4.getTime() + 30 * 3_600_000);
    const shrink = net({ [`/${A}/modified_id.csv`]: () => new Response(csvOf([["2026-10-01T00:00:00Z", `${S}-OLD`]])) });
    await run({ config: cfg({ explicitPrefixes: [P2] }), fetchFn: shrink.fetchFn, now: () => T5 });
    ok((await store.readAffected(["alpha"], P1)).length === 0 && (await store.readAffected(["eta"], P2)).length === 1, "removing a release prunes its entries and keeps the others");
    ok((await state())?.prefixes.join() === P2, "and the state names only what is now mirrored");

    console.log("8. more changes than a delta should carry");
    const T6 = new Date(T5.getTime() + 30 * 3_600_000);
    const flood = Array.from({ length: sync.DELTA_FALLBACK_LIMIT + 1 }, (_, i): [string, string] => ["2026-10-20T00:00:00Z", `${S}-F${i}`]);
    const fl = net({
      [`/${A}/modified_id.csv`]: () => new Response(csvOf(flood)),
      [`/${A}/all.zip`]: zipResponse(zipOf([rec(`${S}-R5`, "2026-10-20T00:00:00Z", "theta", "1", P2)])),
    });
    const r8 = await run({ config: cfg({ explicitPrefixes: [P2] }), fetchFn: fl.fetchFn, now: () => T6 });
    ok(r8.archives.find((a) => a.archive === A)?.mode === "full" && fl.calls.length === 2, "20,001 changes is one archive download after the list, not 20,001 requests");

    console.log("9. offline never touches the network");
    const T7 = new Date(T6.getTime() + 30 * 3_600_000);
    const off = net({});
    const r9 = await run({ config: cfg({ explicitPrefixes: [P2], offline: true }), fetchFn: off.fetchFn, now: () => T7 });
    ok(off.calls.length === 0 && r9.archives.find((a) => a.archive === A)?.outcome === "skipped", "EXSIEM_OFFLINE: no request, and the archive says why it was skipped");

    console.log("10. the import directory");
    const AI = `ArcI${S}`;
    const oldest = "2026-01-02T00:00:00Z";
    writeFileSync(join(importDir, "carried-across.zip"), zipOf([
      rec(`${S}-I1`, "2026-01-01T00:00:00Z", "iota", "1", `${AI}:1`),
      rec(`${S}-I2`, oldest, "kappa", "1", `${AI}:1`),
    ]));
    writeFileSync(join(importDir, "unrelated.zip"), zipOf([rec(`${S}-U1`, "2026-01-01T00:00:00Z", "mu", "1", `Arc2${S}:1`)]));
    writeFileSync(join(importDir, "not-osv.zip"), Buffer.from(zipSync({ "readme.json": strToU8(JSON.stringify({ hello: "world" })) })));
    writeFileSync(join(importDir, "corrupt.zip"), Buffer.from("PK\u0003\u0004 this is not really a zip archive"));
    mkdirSync(join(importDir, "nested"));
    let linked = false;
    try { symlinkSync(join(importDir, "carried-across.zip"), join(importDir, "linked.zip")); linked = true; } catch { /* a platform without symlinks skips the symlink assertion */ }
    const icfg = cfg({ explicitPrefixes: [`${AI}:1`], offline: true });
    const rI = await run({ config: icfg, now: () => T7 });
    const byName = (n: string) => rI.archives.find((a) => a.archive === n || a.detail?.includes(n));
    ok(byName(AI)?.outcome === "synced" && byName(AI)?.mode === "import", "a zip dropped in the import directory is ingested — with the network off");
    const stI = (await store.readMirrorStates()).find((s) => s.archive === AI);
    ok(stI?.syncedAt?.toISOString() === "2026-01-02T00:00:00.000Z", "synced_at is the NEWEST ADVISORY in the file, not the import time — a stale archive must not read as fresh");
    ok(stI?.mode === "import" && stI?.advisoryCount === 2, "the state records an import and its counts");
    ok(rI.archives.some((a) => a.outcome === "skipped" && /no .* ecosystem is mirrored/.test(a.detail ?? "")), "a zip of an archive that is not mirrored is skipped with the reason");
    ok(rI.archives.some((a) => a.outcome === "failed" && /no OSV advisory records/.test(a.detail ?? "")), "a zip with no OSV records is refused");
    ok(rI.archives.some((a) => a.outcome === "failed" && a.archive === "corrupt.zip"), "a corrupt file is refused without stopping the rest");
    ok(!linked || rI.archives.some((a) => a.archive === "linked.zip" && a.outcome === "skipped" && /not a regular file/.test(a.detail ?? "")), "a symlink is refused as 'not a regular file' rather than followed to whatever it points at");
    const rI2 = await run({ config: icfg, now: () => new Date(T7.getTime() + 60_000) });
    ok(rI2.archives.some((a) => a.archive === AI && a.outcome === "fresh"), "the next tick does not re-import the same file");
    await db.execute(sql`DELETE FROM osv_mirror_advisories WHERE archive = ${AI}`);
    await db.execute(sql`DELETE FROM osv_mirror_state WHERE archive = ${AI}`);

    console.log("10b. a bucket that shares records with another is still recognised (real: OSV's openSUSE and SUSE)");
    {
      // OSV's `openSUSE` bucket holds 14,703 records that all carry openSUSE:* entries; 4,104 of
      // them also carry many SUSE:* entries, and the `SUSE` bucket holds those same 4,104. The
      // shared records sort FIRST and list one entry per SUSE product, so counting entries over
      // the first of them called the openSUSE file "SUSE", stamped it as the SUSE sync, and the
      // two files would have displaced each other's state on every tick.
      const PA = `ArcP${S}`, CA = `ArcC${S}`;
      const multi = (id: string, entries: Array<[string, string]>) => ({
        id, modified: "2026-03-01T00:00:00Z", published: "2026-03-01T00:00:00Z", summary: `s ${id}`, upstream: ["CVE-2026-2222"],
        affected: entries.map(([eco, pkg]) => ({ package: { ecosystem: eco, name: pkg }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "9" }] }] })),
      });
      const shared = [0, 1, 2, 3].map((i) => multi(`${S}-A${i}`, [[`${PA}:1`, `shared${i}`], ...[1, 2, 3, 4, 5].map((k): [string, string] => [`${CA}:p${k}`, `shared${i}`])]));
      const parentOnly = [0, 1, 2, 3, 4, 5].map((i) => multi(`${S}-P${i}`, [[`${PA}:1`, `parent${i}`]]));
      const childOnly = [0, 1, 2, 3, 4, 5, 6, 7].map((i) => multi(`${S}-C${i}`, [[`${CA}:p1`, `child${i}`]]));
      const dirB = mkdtempSync(join(tmpdir(), "osv-import-shared-"));
      try {
        // Neutral file names: the answer has to come from the records.
        writeFileSync(join(dirB, "bucket-one.zip"), zipOf([...shared, ...parentOnly]));
        writeFileSync(join(dirB, "bucket-two.zip"), zipOf([...shared, ...childOnly]));
        const bcfg = cfg({ explicitPrefixes: [`${PA}:1`, `${CA}`], offline: true, importDir: dirB });
        const r1 = await run({ config: bcfg, now: () => T7 });
        const synced = r1.archives.filter((a) => a.outcome === "synced").map((a) => a.archive).sort();
        ok(synced.join() === [CA, PA].sort().join(), `each file is attributed to the archive present in every record of it (${synced.join(", ")} from ${JSON.stringify(r1.archives.map((a) => `${a.archive}:${a.outcome}`))})`);
        const stP = (await store.readMirrorStates()).find((x) => x.archive === PA);
        const stC = (await store.readMirrorStates()).find((x) => x.archive === CA);
        ok(stP?.advisoryCount === 10 && stC?.advisoryCount === 12, `the parent holds its 10 advisories and the child its 12, not each other's (${stP?.advisoryCount}/${stC?.advisoryCount})`);
        const r2 = await run({ config: bcfg, now: () => new Date(T7.getTime() + 60_000) });
        ok(r2.archives.filter((a) => a.outcome === "fresh").length === 2 && !r2.archives.some((a) => a.outcome === "synced"), "the next tick re-imports neither: the two files no longer displace each other's state");
        // Two archives in EVERY record is the one case content cannot settle.
        rmSync(join(dirB, "bucket-one.zip")); rmSync(join(dirB, "bucket-two.zip"));
        const both = shared.map((r) => multi(r.id, [[`${PA}:1`, "x"], [`${CA}:p1`, "x"]]));
        writeFileSync(join(dirB, "ambiguous.zip"), zipOf(both));
        const r3 = await run({ config: cfg({ explicitPrefixes: [`${PA}:1`, `${CA}`], offline: true, importDir: dirB }), now: () => new Date(T7.getTime() + 120_000), force: true });
        const amb = r3.archives.find((a) => a.archive === "ambiguous.zip");
        ok(amb?.outcome === "failed" && new RegExp(`${PA}.*${CA}|${CA}.*${PA}`).test(amb.detail ?? "") && /name it after the archive/.test(amb.detail ?? ""), `a file whose records carry two archives equally is refused with the remedy, not guessed at (${amb?.outcome}: ${amb?.detail})`);
        rmSync(join(dirB, "ambiguous.zip"));
        writeFileSync(join(dirB, `${CA}.zip`), zipOf(both));
        const r4 = await run({ config: cfg({ explicitPrefixes: [`${PA}:1`, `${CA}`], offline: true, importDir: dirB }), now: () => new Date(T7.getTime() + 180_000) });
        ok(r4.archives.some((a) => a.archive === CA && a.outcome === "synced") && !r4.archives.some((a) => a.archive === PA && a.outcome === "synced"), "…and the same content named after its archive is attributed by its name");
      } finally {
        rmSync(dirB, { recursive: true, force: true });
        for (const a of [PA, CA]) {
          await db.execute(sql`DELETE FROM osv_mirror_advisories WHERE archive = ${a}`);
          await db.execute(sql`DELETE FROM osv_mirror_state WHERE archive = ${a}`);
        }
      }
    }

    console.log("11. one at a time, and saying why nothing ran");
    const slow = net({ [`/${A}/all.zip`]: () => new Response("x", { status: 500 }) });
    const first = sync.syncMirror("manual", { skipClusterLock: true, config: cfg({ explicitPrefixes: [P2] }), fetchFn: slow.fetchFn, now: () => new Date(T7.getTime() + 90 * 3_600_000) } as any);
    const second = await sync.syncMirror("manual", { skipClusterLock: true, config: cfg({ explicitPrefixes: [P2] }), fetchFn: slow.fetchFn } as any);
    await first;
    ok(/already running/.test(second.notRun ?? ""), "a second sync started while one runs is refused, not interleaved");
    ok(/switched off/.test((await run({ config: cfg({ enabled: false }) })).notRun ?? ""), "a disabled mirror reports that, and does nothing");
    const emptyDir = mkdtempSync(join(tmpdir(), "osv-import-empty-"));
    const none = await run({ config: cfg({ explicitPrefixes: [], auto: true, importDir: emptyDir }), fleetEcosystems: async () => [] });
    rmSync(emptyDir, { recursive: true, force: true });
    ok(/no ecosystem is selected/.test(none.notRun ?? ""), "auto with no hosts reports there is nothing to mirror yet");
    const viaFleet = await run({ config: cfg({ explicitPrefixes: [], auto: true }), fleetEcosystems: async () => [P2], fetchFn: net({}).fetchFn, now: () => new Date(T7.getTime() + 200 * 3_600_000) });
    ok(viaFleet.prefixes.join() === P2, "auto mode mirrors the ecosystems the fleet's hosts run");

    // ── 12. EXSIEM-106-003 ────────────────────────────────────────────────
    // An unreadable record used to do two wrong things at once: a parse failure
    // was log.warn'd and dropped with no count anywhere, and a record that
    // PARSED but could not be read became a DELETE — so a damaged entry removed
    // real coverage and the mirror answered "no known vulnerability" for that
    // package. Then the archive was stamped synced_at: now either way, so a
    // mirror that had read a tenth of an archive reported itself current and a
    // connected manager stopped asking api.osv.dev.
    console.log("12. an unreadable record is not a removal, and a mostly-unreadable archive is not current");
    {
      const B = `${A}X`;                                  // its own archive: no state to disturb
      const bState = async () => (await store.readMirrorStates()).find((s2) => s2.archive === B);
      const bIds = async () => ((await db.execute(sql`SELECT id FROM osv_mirror_advisories WHERE archive = ${B} ORDER BY id`)) as any).rows.map((r: any) => r.id as string);
      const BP = `${B}:1`;
      const bRec = (id: string, pkg: string) => rec(id, "2026-10-01T00:00:00Z", pkg, "9", BP);
      const bCfg = (over: Record<string, unknown> = {}) => cfg({ explicitPrefixes: [BP], ...over });
      const T12 = new Date("2026-11-01T00:00:00Z");
      try {
        // A healthy first sync, so there is coverage for a later run to lose.
        const good = zipOf([bRec(`${B}-K1`, "alpha"), bRec(`${B}-K2`, "beta"), bRec(`${B}-K3`, "gamma")]);
        const n12a = net({ [`/${B}/all.zip`]: () => new Response(good, { headers: { "x-goog-hash": `md5=${md5(good)}` } }) });
        await run({ config: bCfg(), fetchFn: n12a.fetchFn, now: () => T12 });
        ok((await bIds()).length === 3, `three advisories are held  [${(await bIds()).length}]`);
        const held = await bState();

        // A later archive in which ONE record is damaged — the rest are fine.
        // The damaged one must not take K2 with it.
        const mixed = zipSync({
          [`${B}-K1.json`]: strToU8(JSON.stringify(bRec(`${B}-K1`, "alpha"))),
          [`${B}-K2.json`]: strToU8('{"id":"' + B + '-K2"'),            // truncated: not valid JSON
          // Parses, and still cannot be read: no `affected` at all. This is the
          // one that USED TO BE A DELETE — trimAdvisory answered null for it and
          // for a withdrawal alike, so the caller removed K3's real advisory and
          // counted it as a removal.
          [`${B}-K3.json`]: strToU8(JSON.stringify({ id: `${B}-K3`, modified: "2026-10-01T00:00:00Z", summary: "no affected key" })),
        });
        // The point here is the ARCHIVE path, so clear the watermark: with one
        // present the next run would go DELTA and never read a zip at all.
        const forceFull = async () => { await db.execute(sql`UPDATE osv_mirror_state SET watermark = NULL WHERE archive = ${B}`); };
        await forceFull();
        const n12b = net({ [`/${B}/all.zip`]: () => new Response(mixed, { headers: { "x-goog-hash": `md5=${md5(mixed)}` } }) });
        const r12b = await run({ config: bCfg(), fetchFn: n12b.fetchFn, now: () => new Date(T12.getTime() + 48 * 3_600_000) });
        const rep = r12b.archives.find((a) => a.archive === B);
        ok(rep?.outcome === "synced", `one bad record in three does not fail the archive  [${rep?.outcome}: ${rep?.detail ?? ""}]`);
        ok(rep?.skipped === 2, `…both unreadable records are COUNTED and reported, where only a log line used to be  [skipped ${rep?.skipped}]`);
        const idsAfterMixed = await bIds();
        ok(idsAfterMixed.includes(`${B}-K2`),
          `…the advisory whose entry would not PARSE is still held  [${idsAfterMixed.join(",")}]`);
        ok(idsAfterMixed.includes(`${B}-K3`),
          `…and so is the one whose entry parsed but could not be read — THIS is the record that used to be deleted, because trimAdvisory answered the same null for it as for a withdrawal  [${idsAfterMixed.join(",")}]`);
        ok((rep?.removed ?? 0) === 0, `…so nothing is reported as removed either  [removed ${rep?.removed}]`);

        // Now an archive that is mostly unreadable. It must FAIL: no synced_at,
        // and the previous data keeps answering with its previous age.
        const beforeBad = await bState();
        const entries: Record<string, Uint8Array> = {};
        for (let i = 0; i < 300; i++) entries[`${B}-bad${i}.json`] = strToU8("{not json");
        entries[`${B}-K1.json`] = strToU8(JSON.stringify(bRec(`${B}-K1`, "alpha")));
        // One record this run DOES store, so the failing run really has written
        // to the live tables — which is the whole reason the state's counts have
        // to be re-read rather than left describing the previous run.
        entries[`${B}-NEW.json`] = strToU8(JSON.stringify(bRec(`${B}-NEW`, "delta")));
        const rotten = zipSync(entries);
        await forceFull();
        const n12c = net({ [`/${B}/all.zip`]: () => new Response(rotten, { headers: { "x-goog-hash": `md5=${md5(rotten)}` } }) });
        const r12c = await run({ config: bCfg(), fetchFn: n12c.fetchFn, now: () => new Date(T12.getTime() + 96 * 3_600_000) });
        const rep2 = r12c.archives.find((a) => a.archive === B);
        ok(rep2?.outcome === "failed", `300 unreadable records in 301 fails the archive  [${rep2?.outcome}]`);
        ok(/could not be read/.test(rep2?.detail ?? ""), `…saying so  [${(rep2?.detail ?? "").slice(0, 150)}]`);
        const afterBad = await bState();
        ok(afterBad?.syncedAt?.toISOString() === beforeBad?.syncedAt?.toISOString(),
          `…and synced_at does NOT move, so the mirror does not claim to be current over data it could not read  [${afterBad?.syncedAt?.toISOString()}]`);
        ok(/could not be read/.test(afterBad?.lastError ?? ""), "…with the reason where the status screen reads it");
        ok((await bIds()).length >= 3, `…and the coverage it already had keeps answering  [${(await bIds()).length}]`);
        ok((await bIds()).includes(`${B}-NEW`),
          "…and the records it DID read before failing are stored: a full sync writes as it reads, which is exactly why the next assertion matters");
        ok(Number(beforeBad?.advisoryCount) !== Number(((((await db.execute(sql`SELECT count(*)::int AS n FROM osv_mirror_advisories WHERE archive = ${B}`)) as any).rows[0] ?? {}).n)),
          `…so the previous run's count is now WRONG about this database  [was ${beforeBad?.advisoryCount}]`);
        // The failed run still WROTE (a full sync ingests as it reads), so the
        // state's counts must describe the database, not the previous run.
        const realCount = (((await db.execute(sql`SELECT count(*)::int AS n FROM osv_mirror_advisories WHERE archive = ${B}`)) as any).rows[0] ?? {}).n;
        ok(Number(afterBad?.advisoryCount) === Number(realCount),
          `…and the count it reports is the count it holds, re-read after the failure  [state ${afterBad?.advisoryCount}, rows ${realCount}]`);
        void held;
      } finally {
        await db.execute(sql`DELETE FROM osv_mirror_advisories WHERE archive = ${B}`);
        await db.execute(sql`DELETE FROM osv_mirror_state WHERE archive = ${B}`);
      }
    }
  } finally {
    await cleanup();
  }
}

main().then(() => {
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log(failures.map((f) => `  - ${f}`).join("\n")); process.exit(1); }
  process.exit(0);
}).catch((e) => { console.error(e); process.exit(1); });
