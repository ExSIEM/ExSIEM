/**
 * Export a tenant's cold tier as open, Hive-partitioned Parquet
 * (server/coldArchiveExport.ts; format reference docs/OPEN_ARCHIVE_FORMAT.md).
 *
 * Runs ON THE SERVER, with the server's environment (DATABASE_URL, and
 * EXSIEM_COLD_MASTER_KEY[_FILE] / _KEY_RING when the archive is encrypted):
 *
 *   sudo -u exsiem env $(cat /etc/exsiem/exsiem.env | xargs) \
 *     npx tsx tools/exsiem-archive-export.ts --tenant <id> --out /srv/export [--from 2026-01-01] [--to 2026-07-01]
 *
 * The output is PLAINTEXT log data. Put it where only the people it is for can
 * read it, and delete it when they are done.
 *
 * Exit codes: 0 every object exported · 2 written, but some objects could not be
 * read (listed in the manifest, complete: false) · 1 nothing written (bad
 * arguments or no database).
 */
process.env.EXSIEM_OFFLINE ||= "true";

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : undefined;
}
function day(v: string | undefined, name: string): Date | null {
  if (!v) return null;
  const d = new Date(/^\d{4}-\d{2}-\d{2}$/.test(v) ? `${v}T00:00:00Z` : v);
  if (Number.isNaN(d.getTime())) { console.error(`--${name} is not a date: ${v}`); process.exit(1); }
  return d;
}

async function main(): Promise<number> {
  if (process.argv.includes("--help") || process.argv.includes("-h")) {
    console.log("usage: exsiem-archive-export --tenant <id> --out <dir> [--from YYYY-MM-DD] [--to YYYY-MM-DD]");
    return 0;
  }
  const tenantId = arg("tenant"), outDir = arg("out");
  if (!tenantId || !outDir) { console.error("--tenant and --out are required (see --help)"); return 1; }
  const from = day(arg("from"), "from"), to = day(arg("to"), "to");
  const { exportOpenArchive } = await import("../server/coldArchiveExport");
  let m;
  try { m = await exportOpenArchive({ tenantId, outDir, from, to }); }
  catch (e: any) { console.error(`export refused: ${e?.message ?? e}`); return 1; }
  console.log(`exported ${m.rows} event(s) from ${m.objectsScanned} cold object(s) into ${m.files.length} file(s) under ${outDir}/exsiem_logs/tenant_id=${tenantId}/`);
  console.log(`manifest: ${outDir}/exsiem_logs/_manifest-${tenantId}.json`);
  console.log("This is PLAINTEXT log data: keep it where only the people it is for can read it.");
  if (m.rowsWithoutTimestamp) console.log(`${m.rowsWithoutTimestamp} row(s) had no timestamp and were not exported (counted in the manifest).`);
  if (!m.complete) {
    console.error(`INCOMPLETE: ${m.failed.length} object(s) could not be read:`);
    for (const f of m.failed.slice(0, 20)) console.error(`  ${f.sourceObject}: ${f.reason}`);
    return 2;
  }
  return 0;
}

main().then((code) => process.exit(code), (e) => { console.error(e?.stack ?? e); process.exit(1); });
