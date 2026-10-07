/**
 * Move the NVD product store between managers: the air-gapped path.
 *
 *   npx tsx tools/nvd-store.ts status
 *   npx tsx tools/nvd-store.ts export <directory>
 *   npx tsx tools/nvd-store.ts import <directory|file>
 *
 * A manager with a route to NVD fills its own store (nvd_product_cache) in the
 * background. One without cannot, so: run `export` on a connected manager to
 * write one JSON file per product, carry the directory across, and run `import`
 * against it here (from the install directory; in a container,
 * `docker compose exec <app service> npx tsx tools/nvd-store.ts import <directory>`).
 * Unlike the OSV archives there is no drop-in directory the scheduler watches: an
 * import is something an operator runs. Each file keeps the time NVD was read, so an
 * old export is reported as old rather than refreshed by the act of importing it.
 * The format and what an import refuses are in docs/CONFIGURATION.md ("The local NVD store").
 *
 * Reads DATABASE_URL (and the rest of .env) like the server does; run it from
 * the install directory.
 *
 * #StumpIndustriesLLC;)
 */
import { exportNvdProductDocs, getNvdStoreStatus, importNvdProductDocs } from "../server/nvdStore";

const [, , cmd, target] = process.argv;

function usage(): never {
  console.error("usage: tools/nvd-store.ts status | export <directory> | import <directory|file>");
  process.exit(2);
}

async function main(): Promise<void> {
  if (cmd === "status") {
    const s = await getNvdStoreStatus();
    // The curated map is about sixty products; a first-run listing of all of them is noise.
    console.log(JSON.stringify({ ...s.totals, enabled: s.enabled, offline: s.offline, ttlHours: s.ttlHours, error: s.error ?? null,
      missingFirst10: s.missing.slice(0, 10) }, null, 2));
    return;
  }
  if (cmd === "export") {
    if (!target) usage();
    const r = await exportNvdProductDocs(target);
    console.log(JSON.stringify({ dir: r.dir, written: r.written.length, missing: r.missing, failed: r.failed }, null, 2));
    if (r.failed.length > 0) process.exitCode = 1;
    return;
  }
  if (cmd === "import") {
    if (!target) usage();
    const r = await importNvdProductDocs(target);
    console.log(JSON.stringify({ files: r.files, imported: r.imported.length, skipped: r.skipped, rejected: r.rejected, error: r.error ?? null }, null, 2));
    if (r.rejected.length > 0 || r.error) process.exitCode = 1;
    return;
  }
  usage();
}

main().then(() => process.exit(process.exitCode ?? 0)).catch((e) => { console.error(e instanceof Error ? e.message : e); process.exit(1); });
