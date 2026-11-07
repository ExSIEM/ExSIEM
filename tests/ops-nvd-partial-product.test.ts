/** ExSIEM — release regression test. */
/**
 * OPS-17 — an NVD product document cut off by the page ceiling is not current,
 * complete data.
 *
 * The page walk stops after NVD_MAX_PAGES pages of 2,000. A product NVD reports
 * 10,001 CVEs for came back with 10,000, was cached and stored as a successful
 * network read, and the scan was not marked incomplete — so findings for the
 * newest CVEs (the ones past the ceiling) could be resolved as if the host had
 * been patched. A partial document must mark the scan incomplete and must not
 * replace a complete stored copy.
 *
 * Run: npx tsx tests/ops-nvd-partial-product.test.ts
 */
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.SESSION_SECRET ||= "x".repeat(32);
process.env.FIELD_ENCRYPTION_KEY ||= "x".repeat(64);
delete process.env.EXSIEM_OFFLINE;
delete process.env.NVD_MATCHING_ENABLED;

const nvd = await import("../server/nvdFeed");
const { createMemoryNvdStore } = await import("../server/nvdStore");

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };

const vuln = (n: number) => ({ cve: { id: `CVE-2020-${String(n).padStart(5, "0")}`, configurations: [], metrics: {} } });
const ceiling = nvd.NVD_MAX_CVES_PER_PRODUCT;
const overCeiling: any = async (url: string) => {
  const start = Number(new URL(url).searchParams.get("startIndex") ?? "0");
  const size = Number(new URL(url).searchParams.get("resultsPerPage") ?? "2000");
  const got = Array.from({ length: Math.max(0, Math.min(size, ceiling + 1 - start)) }, (_, i) => vuln(start + i));
  return { ok: true, status: 200, json: async () => ({ totalResults: ceiling + 1, resultsPerPage: size, startIndex: start, vulnerabilities: got }) };
};
const opts = (store?: any) => ({ now: () => 9_000_000_000, sleep: async () => {}, ...(store ? { store } : {}) });

console.log("\n── a product past the page ceiling makes the scan incomplete ──");
{
  process.env.NVD_STORE_ENABLED = "false";
  nvd.clearNvdCache();
  const r = await nvd.matchInstalledSoftware([{ name: "Google Chrome", version: "1.0" }], overCeiling, opts());
  ok(r.incomplete === true, `NVD reports ${ceiling + 1}, ${ceiling} were read → incomplete (got incomplete=${r.incomplete})`);
  ok(nvd.isPartialProductDoc({ totalResults: 3, vulnerabilities: [1, 2] }) && !nvd.isPartialProductDoc({ totalResults: 2, vulnerabilities: [1, 2] }),
    "isPartialProductDoc compares what is held with what NVD reported");
}

console.log("\n── a partial read never replaces a complete stored document ──");
{
  process.env.NVD_STORE_ENABLED = "true";
  process.env.NVD_STORE_TTL_HOURS = "1";
  nvd.clearNvdCache();
  const store = createMemoryNvdStore();
  const key = nvd.productKeyOf(nvd.cpeFor("Google Chrome")!);
  const complete = { totalResults: 1, vulnerabilities: [vuln(1)] };
  await store.put({ productKey: key, doc: complete, fetchedAt: 1, cveCount: 1, pages: 1, source: "network" } as any);
  const r = await nvd.matchInstalledSoftware([{ name: "Google Chrome", version: "1.0" }], overCeiling, opts(store));
  const held = await store.get(key);
  ok(held?.doc?.totalResults === 1 && held?.fetchedAt === 1, `the complete stored copy was kept (stored totalResults=${held?.doc?.totalResults})`);
  ok(r.incomplete === true, "…and the scan that read the partial document is still incomplete");
}

console.log(`\nOPS NVD partial product: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
