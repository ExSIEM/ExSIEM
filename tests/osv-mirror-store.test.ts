/**
 * What the local OSV mirror keeps of an advisory, and that it keeps it exactly.
 *
 * WHAT IS PINNED. The mirror stores the distribution advisories OSV publishes so
 * that a scan can be answered without api.osv.dev. Everything downstream — the
 * version comparison, the fixed-in version on a finding, the CVE on it — reads
 * what trimAdvisory kept, so a record reduced wrongly gives wrong findings that
 * look like data:
 *
 *   1. REDUCTION (real records, trimmed from OSV's Debian, Ubuntu, Alpine and Rocky
 *      archives): only entries in a mirrored ecosystem survive ("Ubuntu:22.04"
 *      keeps "Ubuntu:22.04:LTS" and drops "Ubuntu:Pro:22.04:LTS"); ECOSYSTEM ranges
 *      are kept event for event; an entry's `versions` list is dropped when it has
 *      ranges (it is derived from them) and kept when it has none; a withdrawn
 *      record, a record with nothing in a mirrored ecosystem and malformed input
 *      all come back null — which the sync turns into "delete what is held";
 *   2. CVE IDS come from `upstream` and `related` as well as `aliases`, because a
 *      DEBIAN-CVE-… record names its CVE in `upstream` and nowhere else;
 *   3. BOUNDS: an event list, a `versions` list and the prose are capped;
 *   4. STORAGE (real database): upserts replace an advisory's entries rather than
 *      accumulating them, a delete takes its entries with it, a duplicate id in one
 *      batch resolves to the last, 45,000 entries cross the statement chunk
 *      boundary intact, `versions` is SQL NULL when absent, the entry read filters
 *      by package name and by ecosystem prefix, a partial state update keeps the
 *      fields it did not name, and pruning an archive to fewer prefixes gives the
 *      rows back and drops advisories left with no entry;
 *   5. ONE DDL: the migration, shared/schema.ts and ensureOsvMirrorSchema() declare
 *      the same columns, indexes and constraint, so db:push, a managed upgrade and a
 *      worker that restarts first all end at the same tables.
 *
 * Run: DATABASE_URL=… SESSION_SECRET=… FIELD_ENCRYPTION_KEY=… npx tsx tests/osv-mirror-store.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { sql } from "drizzle-orm";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const fixture = (name: string): any => JSON.parse(readFileSync(join(here, "fixtures", "osv-mirror", `${name}.json`), "utf8"));
const read = (rel: string): string => readFileSync(join(root, rel), "utf8");

async function main(): Promise<void> {
  const store = await import("../server/osvMirrorStore");
  const { trimAdvisory, cveIdsOf } = store;

  console.log("1. reduction of real records");
  {
    const debA = fixture("debian-a");
    const only12 = trimAdvisory(debA, ["Debian:12"], "Debian");
    ok(only12 !== null && only12.affected.length === 1 && only12.affected[0].ecosystem === "Debian:12", "a Debian:12 mirror keeps only the Debian:12 entry of a three-release advisory");
    ok(only12?.affected[0].packageName === "libxml-parser-perl", "the package is the source package the advisory names");
    ok(JSON.stringify(only12?.affected[0].ranges) === JSON.stringify([{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2.46-4+deb12u1" }] }]), "its range survives event for event");
    ok(only12?.affected[0].versions === null, "its derived `versions` list is dropped because it has ranges");
    const all = trimAdvisory(debA, ["Debian"], "Debian");
    ok(all?.affected.map((a) => a.ecosystem).join(",") === "Debian:12,Debian:13,Debian:14", "a bare Debian mirror keeps every release's entry");
    ok(JSON.stringify(only12?.cveIds) === JSON.stringify(["CVE-2006-10003"]), "the CVE comes from `upstream` (the record has no aliases)");
    ok(only12?.severity?.[0]?.type === "CVSS_V3" && /^CVSS:3\.1\//.test(only12?.severity?.[0]?.score ?? ""), "the CVSS vector is kept for severity");
    ok(trimAdvisory(debA, ["Ubuntu:22.04"], "Debian") === null, "a record with nothing in a mirrored ecosystem is null (so nothing is stored)");

    const ubuntu = fixture("ubuntu");
    const u22 = trimAdvisory(ubuntu, ["Ubuntu:22.04"], "Ubuntu");
    ok(u22?.affected.length === 1 && u22.affected[0].ecosystem === "Ubuntu:22.04:LTS" && u22.affected[0].packageName === "libsoup2.4", "Ubuntu:22.04 keeps the 22.04 LTS entry");
    ok(u22?.affected.every((a) => !a.ecosystem.includes("Pro")), "and none of the Pro entries");
    ok(JSON.stringify(u22?.affected[0].ranges) === JSON.stringify([{ type: "ECOSYSTEM", events: [{ introduced: "0" }] }]), "an open range (no fix published yet) stays open");
    const pro = trimAdvisory(ubuntu, ["Ubuntu:Pro:22.04"], "Ubuntu");
    ok(pro?.affected.length === 1 && pro.affected[0].packageName === "libsoup3", "naming the Pro stream keeps the Pro entry");
    const u24 = trimAdvisory(ubuntu, ["Ubuntu:24.04", "Ubuntu:26.04"], "Ubuntu");
    ok(u24?.affected.length === 4, "two releases mirrored together keep both releases' entries (libsoup2.4 and libsoup3 on each)");
    ok(u24?.severity?.some((s) => s.type === "Ubuntu") === true, "a distribution's own priority label rides along in severity");

    const alpine = trimAdvisory(fixture("alpine"), ["Alpine:v3.16"], "Alpine");
    ok(alpine?.affected.length === 1 && alpine.affected[0].packageName === "apache2" && alpine.affected[0].ranges[0].events[1].fixed === "2.4.55-r0", "an Alpine entry keeps its -r0 fixed version verbatim");
    const rocky = trimAdvisory(fixture("rocky"), ["Rocky Linux:8"], "Rocky Linux");
    ok(rocky?.affected.length === 2 && rocky.affected[0].ranges[0].events[1].fixed?.startsWith("1:0.1.15") === true, "an RPM entry keeps its epoch in the fixed version");
    ok(trimAdvisory(fixture("debian-withdrawn"), ["Debian"], "Debian") === null, "a withdrawn record is null even though its ecosystem is mirrored");
  }

  console.log("2. CVE ids");
  {
    const ids = cveIdsOf({ id: "RLSA-2024:0001", aliases: ["GHSA-aaaa-bbbb-cccc", "CVE-2019-3000"], upstream: ["cve-2021-22224"], related: ["CVE-2020-12345", "not-a-cve", 7] });
    ok(ids.join(",") === "CVE-2019-3000,CVE-2021-22224,CVE-2020-12345", "aliases, upstream and related are read, upper-cased, de-duplicated");
    ok(cveIdsOf({ id: "CVE-2023-4863" }).join(",") === "CVE-2023-4863", "a record whose own id is a CVE names it");
    ok(cveIdsOf({ id: "DEBIAN-CVE-2023-4863" }).length === 0, "DEBIAN-CVE-… is not itself a CVE id");
  }

  console.log("3. versions-only entries, other range types, bounds, malformed input");
  {
    const synthetic = {
      id: "TEST-ONLY-VERSIONS", modified: "2026-10-01T00:00:00Z",
      affected: [
        { package: { ecosystem: "Debian:12", name: "listed" }, versions: ["1.0-1", "1.0-2"] },
        { package: { ecosystem: "Debian:12", name: "git-only" }, ranges: [{ type: "GIT", events: [{ introduced: "0" }, { fixed: "abc123" }] }] },
        { package: { ecosystem: "Debian:12", name: "mixed" }, versions: ["9.9"], ranges: [{ type: "GIT", events: [{ introduced: "0" }] }, { type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "2.0-1" }, { bogus: "x" }, "junk"] }] },
        { package: { ecosystem: "Debian:12", name: "empty" }, ranges: [{ type: "ECOSYSTEM", events: [] }] },
      ],
    };
    const t = trimAdvisory(synthetic, ["Debian:12"], "Debian");
    ok(t?.affected.map((a) => a.packageName).join(",") === "listed,mixed", "an entry with only a GIT range, and one with an empty range, store nothing");
    ok(JSON.stringify(t?.affected[0].versions) === JSON.stringify(["1.0-1", "1.0-2"]) && t?.affected[0].ranges.length === 0, "an entry with no range keeps its explicit version list — there it IS the data");
    ok(t?.affected[1].ranges.length === 1 && JSON.stringify(t.affected[1].ranges[0].events) === JSON.stringify([{ introduced: "0" }, { fixed: "2.0-1" }]) && t.affected[1].versions === null, "a mixed entry keeps its ECOSYSTEM range, drops the GIT one, drops unrecognised events and the redundant list");

    const long = trimAdvisory({
      id: "TEST-BOUNDS", modified: "2026-10-01T00:00:00Z", details: "d".repeat(5000), summary: "s".repeat(5000),
      affected: [
        { package: { ecosystem: "Debian:12", name: "many-events" }, ranges: [{ type: "ECOSYSTEM", events: Array.from({ length: 3000 }, (_, i) => ({ introduced: String(i) })) }] },
        { package: { ecosystem: "Debian:12", name: "many-versions" }, versions: Array.from({ length: 30_000 }, (_, i) => `1.${i}`) },
      ],
    }, ["Debian:12"], "Debian");
    // OPS-11: truncating a range or a version list changes what the advisory
    // applies to, so an over-limit record is not stored at all (and is never a
    // delete — classifyAdvisory calls it malformed, which keeps the prior copy).
    ok(long === null, "a record over the event/version limits is refused, not stored truncated");
    const prose = trimAdvisory({
      id: "TEST-PROSE", modified: "2026-10-01T00:00:00Z", details: "d".repeat(5000), summary: "s".repeat(5000),
      affected: [{ package: { ecosystem: "Debian:12", name: "p" }, versions: ["1.0"] }],
    }, ["Debian:12"], "Debian");
    ok((prose?.details?.length ?? 0) === 500 && (prose?.summary?.length ?? 0) === 500, "prose is capped at 500 characters");

    ok(trimAdvisory(null, ["Debian"], "Debian") === null && trimAdvisory([], ["Debian"], "Debian") === null && trimAdvisory("x", ["Debian"], "Debian") === null, "non-objects are null");
    ok(trimAdvisory({ affected: [] }, ["Debian"], "Debian") === null && trimAdvisory({ id: 5, affected: [] }, ["Debian"], "Debian") === null, "a record with no usable id is null");
    ok(trimAdvisory({ id: "X", affected: "nope" }, ["Debian"], "Debian") === null, "affected that is not a list is null");
    const noDate = trimAdvisory({ id: "TEST-NODATE", affected: [{ package: { ecosystem: "Debian:12", name: "p" }, versions: ["1"] }] }, ["Debian"], "Debian");
    ok(noDate?.modified === "1970-01-01T00:00:00.000Z", "a record with no usable date is stored as the epoch rather than rejected");
  }

  console.log("4. storage against a real database");
  const S = `T${Date.now().toString(36)}`;
  const { db } = await import("../server/db");
  const advisoryIds = (n: number) => Array.from({ length: n }, (_, i) => `${S}-ADV-${i}`);
  const cleanup = async () => {
    await db.execute(sql`DELETE FROM osv_mirror_advisories WHERE id LIKE ${`${S}-%`}`);
    await db.execute(sql`DELETE FROM osv_mirror_state WHERE archive LIKE ${`${S}%`}`);
  };
  try {
    await store.ensureOsvMirrorSchema();
    const mk = (id: string, ecosystem: string, name: string, fixed: string | null, archive = `${S}Arch`): any => ({
      id, archive, modified: "2026-10-01T00:00:00.000Z", summary: `summary ${id}`, details: null, cveIds: ["CVE-2026-0001"],
      severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }], dbSeverity: "high",
      affected: [{ ecosystem, packageName: name, ranges: [{ type: "ECOSYSTEM", events: fixed ? [{ introduced: "0" }, { fixed }] : [{ introduced: "0" }] }], versions: null }],
    });
    const ARCH = `${S}Arch`;
    const [a0, a1, a2] = advisoryIds(3);

    const first = await store.applyAdvisoryBatch(ARCH, [mk(a0, "Debian:12", `${S}pkg`, "1.0-2"), mk(a1, "Debian:13", `${S}pkg`, "2.0-1")], []);
    ok(first.advisories === 2 && first.affected === 2, "a first batch stores its advisories and their entries");
    const rows1 = await store.readAffected([`${S}pkg`], "Debian:12");
    ok(rows1.length === 1 && rows1[0].advisoryId === a0, "the entry read filters by ecosystem: Debian:12 does not return the Debian:13 advisory's entry");
    const rows2 = await store.readAffected([`${S}pkg`], "Debian");
    ok(rows2.length === 2, "a family-wide ecosystem returns every release's entry");
    ok((await store.readAffected([`${S}other`], "Debian")).length === 0, "another package name returns nothing");
    ok((await store.readAffected([`${S}pkg`], "Debian:1")).length === 0, "Debian:1 is not a prefix of Debian:12 for the read either");
    const nullVersions: any = await db.execute(sql`SELECT count(*)::int AS n FROM osv_mirror_affected WHERE advisory_id = ${a0} AND versions IS NULL`);
    ok(nullVersions.rows[0].n === 1, "an absent `versions` list is SQL NULL, not the JSON value null");

    const again = await store.applyAdvisoryBatch(ARCH, [mk(a0, "Debian:12", `${S}renamed`, "1.0-9")], []);
    ok(again.advisories === 1, "re-applying an advisory replaces it");
    ok((await store.readAffected([`${S}pkg`], "Debian:12")).length === 0, "the entry for the old package name is gone — a changed record does not accumulate stale entries");
    const renamed = await store.readAffected([`${S}renamed`], "Debian:12");
    ok(renamed.length === 1 && JSON.stringify(renamed[0].ranges).includes("1.0-9"), "the new entry carries the new range");
    const adv = await store.readAdvisories([a0, a1]);
    ok(adv.length === 2 && adv.find((x) => x.id === a0)?.cveIds[0] === "CVE-2026-0001" && adv.find((x) => x.id === a0)?.dbSeverity === "high", "advisory rows come back with their CVE ids and severity label");

    const dup = await store.applyAdvisoryBatch(ARCH, [mk(a2, "Debian:12", `${S}dup`, "1"), mk(a2, "Debian:12", `${S}dup`, "2")], []);
    ok(dup.advisories === 1, "a duplicate id inside one batch resolves to one row");
    ok(JSON.stringify((await store.readAffected([`${S}dup`], "Debian"))[0]?.ranges).includes('"2"'), "and the last one wins");

    const del = await store.applyAdvisoryBatch(ARCH, [], [a1, `${S}never-existed`]);
    ok(del.deleted === 2, "deleting reports every id asked for");
    ok((await store.readAdvisories([a1])).length === 0 && (await store.readAffected([`${S}pkg`], "Debian:13")).length === 0, "a deleted advisory takes its entries with it (cascade)");

    // Statement chunking: 2 advisories × 25,000 entries is 50,000 rows through a 20,000-row statement.
    const bigEntry = (i: number) => ({ ecosystem: "Debian:12", packageName: `${S}bulk${i}`, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "1" }] }], versions: null });
    const big1 = { ...mk(`${S}-BIG-1`, "Debian:12", "x", "1"), affected: Array.from({ length: 25_000 }, (_, i) => bigEntry(i)) };
    const big2 = { ...mk(`${S}-BIG-2`, "Debian:12", "x", "1"), affected: Array.from({ length: 25_000 }, (_, i) => bigEntry(i + 25_000)) };
    const bulk = await store.applyAdvisoryBatch(ARCH, [big1, big2], []);
    const counted: any = await db.execute(sql`SELECT count(*)::int AS n FROM osv_mirror_affected WHERE advisory_id IN (${`${S}-BIG-1`}, ${`${S}-BIG-2`})`);
    ok(bulk.affected === 50_000 && counted.rows[0].n === 50_000, "50,000 entries in one batch all arrive, across the statement chunk boundary");
    await store.applyAdvisoryBatch(ARCH, [], [`${S}-BIG-1`, `${S}-BIG-2`]);

    // State: a field left out keeps its value.
    const arch = `${S}Arch`;
    await store.writeMirrorState(arch, { attemptedAt: new Date("2026-10-01T00:00:00Z"), prefixes: ["Debian:12"], mode: "full", advisoryCount: 5 });
    await store.writeMirrorState(arch, { syncedAt: new Date("2026-10-02T03:04:05Z"), lastError: "boom" });
    let st = (await store.readMirrorStates()).find((s) => s.archive === arch);
    ok(st?.syncedAt?.toISOString() === "2026-10-02T03:04:05.000Z" && st?.attemptedAt?.toISOString() === "2026-10-01T00:00:00.000Z", "a partial state update sets what it names and keeps the rest (dates round-trip as UTC)");
    ok(st?.prefixes.join(",") === "Debian:12" && st?.mode === "full" && st?.advisoryCount === 5 && st?.lastError === "boom", "prefixes, mode, counts and the error are kept");
    await store.writeMirrorState(arch, { lastError: null });
    st = (await store.readMirrorStates()).find((s) => s.archive === arch);
    ok(st?.lastError === null && st?.syncedAt !== null, "an explicit null clears a field without touching the others");

    // Pruning.
    await store.applyAdvisoryBatch(ARCH, [
      { ...mk(`${S}-P1`, "Debian:12", `${S}p`, "1"), affected: [
        { ecosystem: "Debian:12", packageName: `${S}p`, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }] }], versions: null },
        { ecosystem: "Debian:13", packageName: `${S}p`, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }] }], versions: null }] },
      mk(`${S}-P2`, "Debian:13", `${S}p`, "1"),
    ], []);
    const counts = await store.recountArchive(arch);
    ok(counts.advisories === 4 && counts.affected === 5, "recount reports the archive's advisories and entries (4 advisories, 5 entries)");
    const removedAdvisories = await store.pruneArchive(arch, ["Debian:12"]);
    ok(removedAdvisories === 1 && (await store.readAdvisories([`${S}-P2`])).length === 0, "pruning to Debian:12 removes the advisory left with no entry");
    ok((await store.readAffected([`${S}p`], "Debian:13")).length === 0 && (await store.readAffected([`${S}p`], "Debian:12")).length === 1, "and the Debian:13 entries, keeping the Debian:12 entry of the advisory that survives");

    console.log("4b. the same advisory id in two archives (real: OSV's SUSE and openSUSE buckets share 4,104 records)");
    {
      // Keyed by id alone, importing the second bucket replaced the first's copy of a shared record
      // and deleted its entries: on the real archives 27,576 SUSE entries vanished and the advisory
      // count came out 4,104 short of the two archives' sum.
      const X = `${S}ArcX`, Y = `${S}ArcY`, shared = `${S}-SHARED`;
      await store.applyAdvisoryBatch(X, [mk(shared, `${X}:1`, `${S}shpkg`, "1", X)], []);
      await store.applyAdvisoryBatch(Y, [mk(shared, `${Y}:1`, `${S}shpkg`, "2", Y)], []);
      const both: any = await db.execute(sql`SELECT archive FROM osv_mirror_advisories WHERE id = ${shared} ORDER BY archive`);
      ok(both.rows.map((r: any) => r.archive).join() === [X, Y].join(), `both archives keep their own copy of the record (${both.rows.map((r: any) => r.archive).join(", ")})`);
      const xe = await store.readAffected([`${S}shpkg`], X);
      const ye = await store.readAffected([`${S}shpkg`], Y);
      ok(xe.length === 1 && xe[0].archive === X && JSON.stringify(xe[0].ranges).includes('"1"'), "archive X still holds its own entry after Y was applied");
      ok(ye.length === 1 && ye[0].archive === Y && JSON.stringify(ye[0].ranges).includes('"2"'), "…and Y holds its own, with its own range");
      ok((await store.readAdvisories([shared])).length === 1, "a lookup by id reads the shared record once, not once per archive");

      await store.applyAdvisoryBatch(Y, [mk(shared, `${Y}:1`, `${S}shpkg`, "3", Y)], []);
      ok(JSON.stringify((await store.readAffected([`${S}shpkg`], X))[0]?.ranges).includes('"1"'), "re-applying Y's copy leaves X's untouched");
      const cx = await store.recountArchive(X), cy = await store.recountArchive(Y);
      ok(cx.advisories === 1 && cx.affected === 1 && cy.advisories === 1 && cy.affected === 1, `each archive counts only its own rows (X ${cx.advisories}/${cx.affected}, Y ${cy.advisories}/${cy.affected})`);

      await store.applyAdvisoryBatch(Y, [], [shared]);
      ok((await store.readAffected([`${S}shpkg`], X)).length === 1 && (await store.readAffected([`${S}shpkg`], Y)).length === 0, "deleting the record from Y does not delete X's copy");

      await store.applyAdvisoryBatch(Y, [mk(shared, `${Y}:1`, `${S}shpkg`, "4", Y)], []);
      const pruned = await store.pruneArchive(X, [`${S}Nothing`]);
      ok(pruned === 1 && (await store.readAffected([`${S}shpkg`], X)).length === 0 && (await store.readAffected([`${S}shpkg`], Y)).length === 1, "pruning X removes X's copy and leaves Y's");

      let refused = "";
      try { await store.applyAdvisoryBatch(X, [mk(`${S}-WRONG`, `${Y}:1`, "p", "1", Y)], []); } catch (e: any) { refused = String(e?.message ?? e); }
      ok(/belongs to archive/.test(refused), "a batch for one archive that carries another archive's advisory is refused, not stored under the wrong key");
      await db.execute(sql`DELETE FROM osv_mirror_advisories WHERE archive IN (${X}, ${Y})`);
    }
  } finally {
    await cleanup();
  }

  console.log("5. the lookups stay on the index");
  {
    const src = read("server/osvMirrorStore.ts");
    ok(!/IN \(SELECT jsonb_array_elements_text/.test(src), "no lookup compares against `IN (SELECT jsonb_array_elements_text…)` — measured on 1.1 million real entries it hash-joins a scan of the whole table (560 ms for one package)");
    ok(/package_name = ANY\(ARRAY\(SELECT jsonb_array_elements_text/.test(src), "the package lookup expands its names into an array first, which uses the (package_name, ecosystem) index (4 ms)");
    ok(/WHERE id = ANY\(ARRAY\(SELECT jsonb_array_elements_text/.test(src), "the advisory read does the same through the id index");
    ok(/DELETE FROM osv_mirror_advisories WHERE archive = \$\{archive\} AND id = ANY/.test(src), "the replace-delete is scoped to the archive being written — another archive's copy of the record is not its to delete");
  }

  console.log("6. one DDL in three places");
  {
    const migration = read("migrations/0038_osv_mirror.sql");
    const schema = read("shared/schema.ts");
    const ensure = read("server/osvMirrorStore.ts");
    const names = {
      indexes: ["osv_mirror_advisories_archive_modified_idx", "osv_mirror_advisories_id_idx", "osv_mirror_affected_pkg_idx", "osv_mirror_affected_advisory_idx"],
      fk: ["osv_mirror_affected_advisory_fk"],
      pk: ["osv_mirror_advisories_archive_id_pk"],
      columns: ["cve_ids", "db_severity", "advisory_id", "package_name", "ranges", "versions", "upstream_modified", "last_error", "synced_at", "attempted_at", "watermark", "advisory_count", "affected_count", "prefixes"],
    };
    for (const n of [...names.indexes, ...names.columns]) {
      ok(migration.includes(n) && schema.includes(n) && ensure.includes(n), `${n} is declared in the migration, schema.ts and ensureOsvMirrorSchema`);
    }
    ok(migration.includes(names.fk[0]) && ensure.includes(names.fk[0]) && schema.includes(names.fk[0]), "the foreign key (archive, advisory_id) carries one explicit constraint name in all three places");
    ok(migration.includes(names.pk[0]) && ensure.includes(names.pk[0]) && schema.includes(names.pk[0]), "the advisories' primary key is (archive, id) under one explicit name in all three places");
    // schema.ts lists the two columns in TABLE order (id, archive): drizzle-kit
    // reads a composite key back in table order, and any other order is a key it
    // drops and re-adds on every push — tests/composite-key-columns-in-table-order.test.ts.
    ok(/PRIMARY KEY \(archive, id\)/.test(migration) && /PRIMARY KEY \(archive, id\)/.test(ensure) && /columns: \[table\.id, table\.archive\]/.test(schema), "…and it is (archive, id) in each, never id alone");
    ok(/FOREIGN KEY \(archive, advisory_id\) REFERENCES osv_mirror_advisories\(archive, id\)/.test(migration) && /FOREIGN KEY \(archive, advisory_id\) REFERENCES osv_mirror_advisories\(archive, id\)/.test(ensure), "the entries reference the advisory by (archive, id)");
    ok(/pgTable\("osv_mirror_advisories"/.test(schema) && /pgTable\("osv_mirror_affected"/.test(schema) && /pgTable\("osv_mirror_state"/.test(schema), "schema.ts declares all three tables");
  }
}

main().then(() => {
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log(failures.map((f) => `  - ${f}`).join("\n")); process.exit(1); }
  process.exit(0);
}).catch((e) => { console.error(e); process.exit(1); });
