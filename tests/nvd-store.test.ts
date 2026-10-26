/**
 * The NVD data the software matcher reads survives a restart, and an unreachable
 * NVD no longer blinds it.
 *
 * server/nvdFeed.ts matched installed Windows and macOS software to CVEs through a
 * curated CPE map, reading every CVE for a product from NVD into an in-memory map.
 * Every restart emptied that map (a first scan of a large estate then re-read NVD at
 * 5 requests per 30 seconds), and when NVD was unreachable — or EXSIEM_OFFLINE=true —
 * there was nothing to match against and software findings were skipped.
 *
 * server/nvdStore.ts keeps a persistent copy of exactly the products in the curated
 * map. What is proven here, with no network:
 *   1. a fresh persisted row makes zero requests, and survives a restart;
 *   2. a read from NVD writes BOTH the memory copy and the persisted row;
 *   3. an old row plus a failed NVD is served, labelled "stale-store" with the time it
 *      was read — never as fresh — and NVD is asked again after the failure window;
 *   4. EXSIEM_OFFLINE=true never calls the network and still matches from the store;
 *   5. NVD_MATCHING_ENABLED=false serves nothing, from any source;
 *   6. the settings are bounded;
 *   7. the refresher skips fresh rows, goes oldest first, honours the per-run bound
 *      and NVD's pacing, is single-flight, stops when NVD is down, and never throws;
 *   8. the status page's numbers;
 *   9. the timer helper never overlaps, never throws, and is unref'd;
 *  10. an import refuses everything but a well-formed document for a product in the
 *      curated map, and an export imports back identically;
 *  11. a store that fails cannot fail a scan;
 *  12. the SQL, the migration and shared/schema.ts agree (by source);
 *  13. the same, against a real Postgres, when DATABASE_URL is set: a throwaway
 *      SCHEMA is created, pinned as the connection's only search_path and dropped,
 *      so the shared tables are never written to. (A throwaway DATABASE was tried
 *      first and needs CREATEDB, which the CI role does not have.)
 *
 * NOTHING HERE TALKS TO THE REAL NVD. Every NVD response is a fixture in NVD's 2.0
 * shape, so a real response's size, pagination and rate-limit behaviour are not
 * exercised by this file.
 *
 * Run:  npx tsx tests/nvd-store.test.ts
 *       DATABASE_URL=postgres://… npx tsx tests/nvd-store.test.ts   (adds section 13)
 *
 * #StumpIndustriesLLC;)
 */
// Section 13 needs the caller's database; everything before it must never touch one.
// An unreachable address makes a stray use of the default store fail loudly.
const LIVE_DATABASE_URL = process.env.DATABASE_URL;
process.env.DATABASE_URL = "postgresql://nvd:nvd@127.0.0.1:1/none";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
for (const k of ["EXSIEM_OFFLINE", "NVD_MATCHING_ENABLED", "NVD_API_KEY", "NVD_STORE_ENABLED", "NVD_STORE_TTL_HOURS", "NVD_STORE_REFRESH_MAX_PRODUCTS", "NVD_API_BASE_URL"]) delete process.env[k];

import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";
import {
  ALSO_FILED_UNDER, CPE_MAP, LINUX_APP_CPE, MSIX_PACKAGES, OS_PRODUCTS, PACKAGE_MANAGER_CPE, clearNvdCache, curatedProducts, fetchProductDetailed, matchInstalledSoftware, nvdEnabled, nvdMinRequestGapMs,
  productKeyOf, type NvdFetchLike,
} from "../server/nvdFeed";
import {
  createMemoryNvdStore, curatedProductKeys, ensureNvdProductCacheSchema, createDbNvdStore, exportFileName, exportNvdProductDocs,
  getNvdStoreStatus, importNvdProductDocs, isRowFresh, nvdStoreEnabled, nvdStoreRefreshMaxProducts, nvdStoreTtlMs, readStoredProduct,
  refreshNvdStore, startNvdStoreRefresher, validateNvdProductDoc, writeStoredProduct, NVD_PRODUCT_DOC_FORMAT,
  type NvdProductRow, type NvdProductStore,
} from "../server/nvdStore";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0; let failed = 0; const failures: string[] = [];
function ok(cond: unknown, msg: string): void { if (cond) passed++; else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); } }
function eq(actual: unknown, expected: unknown, msg: string): void {
  ok(JSON.stringify(actual) === JSON.stringify(expected), `${msg} (got ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)})`);
}
function section(name: string): void { console.log(`\n── ${name} ──`); }

// ── Fixtures ─────────────────────────────────────────────────────────────────

const HOUR = 3_600_000;
const T0 = Date.UTC(2026, 9, 7, 12, 0, 0);
const clock = { t: T0 };
const now = () => clock.t;
const sleeps: number[] = [];
/** Sleeping advances the clock, so pacing is measured in fake time and nothing really waits. */
const sleep = async (ms: number) => { sleeps.push(ms); clock.t += ms; };

const CHROME = CPE_MAP["google chrome"];
const FIREFOX = CPE_MAP["firefox"];
const SEVENZIP = CPE_MAP["7-zip"];
const CHROME_KEY = productKeyOf(CHROME);
const FIREFOX_KEY = productKeyOf(FIREFOX);

/** An NVD 2.0 response for one product, with one CVE affecting everything below `endEx`. */
function nvdDoc(key: string, entries: Array<{ id: string; score?: number; endEx?: string }>, totalResults?: number) {
  const [vendor, product] = key.split(":");
  return {
    totalResults: totalResults ?? entries.length,
    vulnerabilities: entries.map((e) => ({
      cve: {
        id: e.id,
        descriptions: [{ lang: "en", value: `${e.id} description` }],
        metrics: e.score == null ? {} : { cvssMetricV31: [{ cvssData: { baseScore: e.score } }] },
        configurations: [{ nodes: [{ cpeMatch: [{
          vulnerable: true,
          criteria: `cpe:2.3:a:${vendor}:${product}:*:*:*:*:*:*:*:*`,
          ...(e.endEx ? { versionEndExcluding: e.endEx } : {}),
        }] }] }],
      },
    })),
  };
}
const chromeDoc = () => nvdDoc(CHROME_KEY, [{ id: "CVE-2026-1000", score: 9.8, endEx: "118.0.5993.117" }]);

function rowFor(key: string, ageMs: number, extra: Partial<NvdProductRow> = {}): NvdProductRow {
  const doc = nvdDoc(key, [{ id: "CVE-2026-1000", score: 9.8, endEx: "999.0" }]);
  return { productKey: key, doc, fetchedAt: clock.t - ageMs, cveCount: doc.vulnerabilities.length, pages: 1, source: "network", ...extra };
}

/** The curated key a request URL is asking about. */
const keyFromUrl = (url: string): string => (new URL(url).searchParams.get("virtualMatchString") ?? "").split(":").slice(3).join(":");

interface Call { key: string; at: number; startIndex: number }
function networkFor(handler: (key: string, startIndex: number) => { ok: boolean; status?: number; body?: unknown } | "throw"): { fetchFn: NvdFetchLike; calls: Call[] } {
  const calls: Call[] = [];
  const fetchFn: NvdFetchLike = async (url) => {
    const key = keyFromUrl(url);
    const startIndex = Number(new URL(url).searchParams.get("startIndex") ?? "0");
    calls.push({ key, at: clock.t, startIndex });
    const r = handler(key, startIndex);
    if (r === "throw") throw new Error("connect ECONNREFUSED");
    return { ok: r.ok, status: r.status ?? (r.ok ? 200 : 503), json: async () => r.body ?? {} };
  };
  return { fetchFn, calls };
}
/** A network that has every product, one fresh CVE each. */
const healthyNetwork = () => networkFor((key) => ({ ok: true, body: nvdDoc(key, [{ id: "CVE-2026-2000", score: 7.5, endEx: "999.0" }]) }));
const deadNetwork = (status = 503) => networkFor(() => ({ ok: false, status }));
const forbiddenNetwork = () => networkFor(() => { throw new Error("the network must not be called"); });

/** A store that counts how it is used. */
function countingStore(inner: NvdProductStore = createMemoryNvdStore()) {
  const n = { gets: 0, puts: 0, metas: 0 };
  const store: NvdProductStore = {
    async get(k) { n.gets++; return inner.get(k); },
    async put(r) { n.puts++; return inner.put(r); },
    async meta() { n.metas++; return inner.meta(); },
  };
  return { store, n, inner };
}

const ENV_KEYS = ["EXSIEM_OFFLINE", "NVD_MATCHING_ENABLED", "NVD_API_KEY", "NVD_STORE_ENABLED", "NVD_STORE_TTL_HOURS", "NVD_STORE_REFRESH_MAX_PRODUCTS"];
/** A clean world: empty memory cache, the clock at T0, no setting changed. */
function reset(): void {
  clearNvdCache();
  clock.t = T0;
  sleeps.length = 0;
  for (const k of ENV_KEYS) delete process.env[k];
}

/** JSON with object keys sorted, for comparing documents that went through jsonb (which reorders keys). */
function canon(v: unknown): string {
  const sorted = (x: unknown): unknown => Array.isArray(x) ? x.map(sorted)
    : x !== null && typeof x === "object" ? Object.fromEntries(Object.entries(x as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b)).map(([k, val]) => [k, sorted(val)]))
    : x;
  return JSON.stringify(sorted(v));
}

const SW = [{ name: "Google Chrome", version: "118.0.5993.88" }];
const scan = (store: NvdProductStore, fetchFn: NvdFetchLike, software = SW) => matchInstalledSoftware(software, fetchFn, { now, sleep, store });

async function main() {
  section("1. a fresh persisted row makes zero requests");
  {
    reset();
    const { store, n } = countingStore();
    await store.put(rowFor(CHROME_KEY, 2 * HOUR, { doc: chromeDoc() }));
    n.puts = 0;
    const net = forbiddenNetwork();
    const read = await fetchProductDetailed(CHROME, net.fetchFn, now, sleep, store);
    eq(net.calls.length, 0, "a row inside the TTL makes no request");
    eq(read?.source, "store", "…and is labelled as coming from the store");
    eq(read?.asOf, T0 - 2 * HOUR, "…with the time the data was read, not the time it was loaded");
    eq(n.puts, 0, "…and the store is not rewritten");

    const again = await fetchProductDetailed(CHROME, net.fetchFn, now, sleep, store);
    eq(n.gets, 1, "the second read is answered from memory, not the store");
    eq(again?.source, "store", "…and is still labelled as the store's");

    clearNvdCache();
    const r = await scan(store, net.fetchFn);
    eq(net.calls.length, 0, "a scan after a restart (memory cleared) still makes no request");
    eq(r.source, "store", "…and reports where its data came from");
    eq(r.asOf, T0 - 2 * HOUR, "…and how old it is");
    eq(r.matches.map((m) => m.cveId), ["CVE-2026-1000"], "…and still matches the installed version against the stored document");
    eq(r.incomplete, false, "…as a complete scan");
    eq(r.productSources, [{ productKey: CHROME_KEY, source: "store", asOf: T0 - 2 * HOUR }], "…naming the product's source");

    // The memory copy must not outlive the store row's TTL: a row 23h old loaded now is stale in an hour.
    reset();
    const edge = countingStore();
    await edge.store.put(rowFor(CHROME_KEY, 23 * HOUR, { doc: chromeDoc() }));
    const live = healthyNetwork();
    await fetchProductDetailed(CHROME, live.fetchFn, now, sleep, edge.store);
    eq(live.calls.length, 0, "a 23h-old row is still served from the store");
    clock.t += 2 * HOUR;
    const after = await fetchProductDetailed(CHROME, live.fetchFn, now, sleep, edge.store);
    eq(live.calls.length, 1, "…and two hours later the memory copy has expired with it, so NVD is asked (not served for another 12h)");
    eq(after?.source, "network", "…and the answer is labelled as a network read");
  }

  section("2. a read from NVD writes memory AND the persisted row, and survives a restart");
  {
    reset();
    const { store, n, inner } = countingStore();
    const net = healthyNetwork();
    const read = await fetchProductDetailed(CHROME, net.fetchFn, now, sleep, store);
    eq(read?.source, "network", "an empty store goes to NVD");
    eq(read?.asOf, T0, "…and the data is as of now");
    eq(net.calls.length, 1, "…with one request for a one-page product");
    const row = await inner.get(CHROME_KEY);
    ok(row !== null, "…and the row was persisted");
    eq([row?.source, row?.cveCount, row?.pages, row?.fetchedAt], ["network", 1, 1, T0], "…as a network read with its count, page count and time");
    eq(n.puts, 1, "…by one write");

    await fetchProductDetailed(CHROME, net.fetchFn, now, sleep, store);
    eq(net.calls.length, 1, "memory answers the next read: still one request");

    clearNvdCache();
    clock.t += 3 * HOUR;
    const restarted = await fetchProductDetailed(CHROME, net.fetchFn, now, sleep, store);
    eq(net.calls.length, 1, "after a restart the persisted row answers: still one request");
    eq([restarted?.source, restarted?.asOf], ["store", T0], "…labelled as the store's, as of the original read");

    // A product NVD pages: the page count is recorded.
    reset();
    const paged = networkFor((key, start) => ({ ok: true, body: { ...nvdDoc(key, [{ id: start === 0 ? "CVE-2026-0001" : "CVE-2026-0002", endEx: "9" }], 2), resultsPerPage: 1, startIndex: start } }));
    const store2 = createMemoryNvdStore();
    await fetchProductDetailed(CHROME, paged.fetchFn, now, sleep, store2);
    eq(paged.calls.map((c) => c.startIndex), [0, 1], "a product with more CVEs than a page is read page by page");
    const row2 = await store2.get(CHROME_KEY);
    eq([row2?.pages, row2?.cveCount], [2, 2], "…and the persisted row records both");
  }

  section("3. an old row and a failed NVD is served stale, labelled, and never as fresh");
  {
    reset();
    const { store } = countingStore();
    await store.put(rowFor(CHROME_KEY, 48 * HOUR, { doc: chromeDoc() }));
    const net = deadNetwork();
    const read = await fetchProductDetailed(CHROME, net.fetchFn, now, sleep, store);
    eq(net.calls.length, 1, "past its TTL, NVD is asked first");
    eq(read?.source, "stale-store", "…and when NVD answers 503 the old row is served as stale-store");
    eq(read?.asOf, T0 - 48 * HOUR, "…with the time it was read, not the time it was served");

    const r = await scan(store, net.fetchFn);
    eq(r.source, "stale-store", "a scan built on it says so");
    eq(r.asOf, T0 - 48 * HOUR, "…and says how old the data is");
    eq(r.matches.map((m) => m.cveId), ["CVE-2026-1000"], "…and still matches from it");
    eq(r.incomplete, false, "…as a complete scan (a patched host still resolves)");
    ok(r.source !== "store" && r.source !== "network", "…and it is never reported as fresh");

    const calls = net.calls.length;
    const within = await fetchProductDetailed(CHROME, net.fetchFn, now, sleep, store);
    eq([within?.source, net.calls.length], ["stale-store", calls], "inside the failure window the stale answer is repeated without another request, still labelled stale");
    clock.t += 31 * 60 * 1000;
    await fetchProductDetailed(CHROME, net.fetchFn, now, sleep, store);
    eq(net.calls.length, calls + 1, "after the 30-minute failure window NVD is asked again");

    // A thrown fetch is a failure like a 503.
    reset();
    const thrower = networkFor(() => "throw");
    const t = await fetchProductDetailed(CHROME, thrower.fetchFn, now, sleep, store);
    eq(t?.source, "stale-store", "a network error serves the stale row too");

    // No row and no NVD: nothing, and incomplete.
    reset();
    const empty = createMemoryNvdStore();
    const none = await scan(empty, deadNetwork().fetchFn);
    eq([none.incomplete, none.matches.length, none.source, none.asOf], [true, 0, null, null], "no row and no NVD is an incomplete scan with no source — not a clean one");

    // The weakest source wins, and asOf is the oldest.
    reset();
    const mixed = countingStore();
    await mixed.store.put(rowFor(CHROME_KEY, 48 * HOUR, { doc: chromeDoc() }));
    const split = networkFor((key) => key === CHROME_KEY ? { ok: false, status: 503 } : { ok: true, body: nvdDoc(key, [{ id: "CVE-2026-3000", endEx: "999.0" }]) });
    const m = await scan(mixed.store, split.fetchFn, [{ name: "Google Chrome", version: "118.0.5993.88" }, { name: "Mozilla Firefox", version: "100.0" }]);
    eq(m.source, "stale-store", "one stale product makes the scan stale-store");
    eq(m.asOf, T0 - 48 * HOUR, "…and asOf is the OLDEST of the products used");
    eq(m.productSources.map((p) => [p.productKey, p.source]), [[CHROME_KEY, "stale-store"], [FIREFOX_KEY, "network"]], "…while each product keeps its own label");
    eq(m.incomplete, false, "…and both products were read");

    // Recovery: the network comes back and the row is refreshed.
    reset();
    const rec = countingStore();
    await rec.store.put(rowFor(CHROME_KEY, 48 * HOUR, { doc: chromeDoc() }));
    await fetchProductDetailed(CHROME, deadNetwork().fetchFn, now, sleep, rec.store);
    clock.t += 31 * 60 * 1000;
    const back = await fetchProductDetailed(CHROME, healthyNetwork().fetchFn, now, sleep, rec.store);
    eq(back?.source, "network", "when NVD recovers the read is a network read");
    eq((await rec.inner.get(CHROME_KEY))?.fetchedAt, clock.t, "…and the persisted row is renewed");
  }

  section("4. EXSIEM_OFFLINE=true never calls the network and still matches from the store");
  {
    reset();
    process.env.EXSIEM_OFFLINE = "true";
    const net = forbiddenNetwork();
    const { store } = countingStore();
    await store.put(rowFor(CHROME_KEY, HOUR, { doc: chromeDoc() }));
    await store.put(rowFor(FIREFOX_KEY, 100 * HOUR, { doc: nvdDoc(FIREFOX_KEY, [{ id: "CVE-2026-4000", endEx: "999.0" }]) }));
    ok(nvdEnabled(), "offline with the store on, matching is enabled");

    const fresh = await fetchProductDetailed(CHROME, net.fetchFn, now, sleep, store);
    eq([fresh?.source, net.calls.length], ["store", 0], "a fresh row is served from the store with no request");
    const old = await fetchProductDetailed(FIREFOX, net.fetchFn, now, sleep, store);
    eq([old?.source, old?.asOf, net.calls.length], ["stale-store", T0 - 100 * HOUR, 0], "an old row is served as stale-store with its own time, and still no request");
    const none = await fetchProductDetailed(SEVENZIP, net.fetchFn, now, sleep, store);
    eq([none, net.calls.length], [null, 0], "a product the store lacks is null, and still no request");

    const r = await scan(store, net.fetchFn, [{ name: "Google Chrome", version: "118.0.5993.88" }, { name: "Mozilla Firefox", version: "100.0" }]);
    eq(net.calls.length, 0, "a scan makes no request");
    eq(r.matches.map((m) => m.cveId).sort(), ["CVE-2026-1000", "CVE-2026-4000"], "…and matches from the store");
    eq([r.source, r.asOf, r.skipped, r.incomplete], ["stale-store", T0 - 100 * HOUR, false, false], "…labelled stale-store as of the oldest row, and not skipped");

    clearNvdCache();
    const nothing = await scan(createMemoryNvdStore(), net.fetchFn);
    eq([nothing.skipped, nothing.incomplete, nothing.matches.length, net.calls.length], [true, true, 0, 0], "offline with an empty store is skipped (not assessed), never a clean scan");

    const refreshed = await refreshNvdStore({ fetchFn: net.fetchFn, now, sleep, store });
    eq([refreshed.ran, refreshed.refreshed, net.calls.length], [false, 0, 0], "the refresher does not run offline");
    ok(/EXSIEM_OFFLINE/.test(refreshed.reason ?? ""), "…and says why");

    process.env.NVD_STORE_ENABLED = "false";
    clearNvdCache();
    const counted = countingStore();
    await counted.store.put(rowFor(CHROME_KEY, HOUR, { doc: chromeDoc() }));
    counted.n.gets = 0;
    ok(!nvdEnabled(), "offline with the store switched off, matching is off as it always was");
    const off = await scan(counted.store, net.fetchFn);
    eq([off.skipped, off.matches.length, counted.n.gets, net.calls.length], [true, 0, 0, 0], "…skipped, and the store is not read either");
  }

  section("5. NVD_MATCHING_ENABLED=false serves nothing, from any source");
  {
    reset();
    process.env.NVD_MATCHING_ENABLED = "false";
    const { store, n } = countingStore();
    await store.put(rowFor(CHROME_KEY, HOUR, { doc: chromeDoc() }));
    n.gets = 0;
    const net = healthyNetwork();
    ok(!nvdEnabled(), "matching is off");
    const r = await scan(store, net.fetchFn);
    eq([r.skipped, r.matches.length, r.source, n.gets, net.calls.length], [true, 0, null, 0, 0], "a scan is skipped: no match, no source, the store unread, the network untouched");
    process.env.EXSIEM_OFFLINE = "true";
    const off = await scan(store, net.fetchFn);
    eq([off.skipped, off.matches.length, n.gets], [true, 0, 0], "…and offline does not turn it back on");
    const ref = await refreshNvdStore({ fetchFn: net.fetchFn, now, sleep, store });
    eq([ref.ran, ref.refreshed, net.calls.length], [false, 0, 0], "…and the refresher does nothing");
    ok(/NVD_MATCHING_ENABLED/.test(ref.reason ?? ""), "…naming the switch");
  }

  section("6. the settings are bounded");
  {
    reset();
    const ttlHours = (v?: string) => { if (v === undefined) delete process.env.NVD_STORE_TTL_HOURS; else process.env.NVD_STORE_TTL_HOURS = v; return nvdStoreTtlMs() / HOUR; };
    eq(ttlHours(), 24, "NVD_STORE_TTL_HOURS defaults to 24");
    eq(ttlHours("12"), 12, "…reads a value");
    eq(ttlHours("0"), 1, "…floors at 1");
    eq(ttlHours("-5"), 1, "…floors a negative at 1");
    eq(ttlHours("100000"), 720, "…caps at 720");
    eq(ttlHours("soon"), 24, "…falls back to the default on junk");
    eq(ttlHours(""), 24, "…and when empty");
    const maxP = (v?: string) => { if (v === undefined) delete process.env.NVD_STORE_REFRESH_MAX_PRODUCTS; else process.env.NVD_STORE_REFRESH_MAX_PRODUCTS = v; return nvdStoreRefreshMaxProducts(); };
    eq(maxP(), 40, "NVD_STORE_REFRESH_MAX_PRODUCTS defaults to 40");
    eq(maxP("5"), 5, "…reads a value");
    eq(maxP("0"), 1, "…floors at 1");
    eq(maxP("99999"), 200, "…caps at 200");
    eq(maxP("lots"), 40, "…falls back on junk");
    delete process.env.NVD_STORE_TTL_HOURS; delete process.env.NVD_STORE_REFRESH_MAX_PRODUCTS;
    eq(nvdStoreEnabled(), true, "NVD_STORE_ENABLED defaults to on");
    process.env.NVD_STORE_ENABLED = "false";
    eq(nvdStoreEnabled(), false, "…and only the word false turns it off");
    delete process.env.NVD_STORE_ENABLED;

    ok(isRowFresh(T0 - HOUR, T0, 2 * HOUR), "a row younger than the TTL is fresh");
    ok(!isRowFresh(T0 - 2 * HOUR, T0, 2 * HOUR), "…and one exactly the TTL old is not");
    ok(!isRowFresh(T0 + HOUR, T0, 24 * HOUR), "a row stamped an hour in the future is a clock fault, not freshness");
    ok(isRowFresh(T0 + 60_000, T0, 24 * HOUR), "…but a minute of skew is tolerated");

    process.env.NVD_STORE_TTL_HOURS = "12";
    const { store } = countingStore();
    await store.put(rowFor(CHROME_KEY, 13 * HOUR, { doc: chromeDoc() }));
    const net = healthyNetwork();
    const r = await fetchProductDetailed(CHROME, net.fetchFn, now, sleep, store);
    eq([r?.source, net.calls.length], ["network", 1], "a row older than a shortened TTL goes back to NVD");
    delete process.env.NVD_STORE_TTL_HOURS;
  }

  section("7. the refresher");
  {
    const curated = curatedProducts();
    const keys = curated.map(productKeyOf);
    ok(curated.length > 40, `the curated map has more products (${curated.length}) than one default run reads`);
    eq(new Set(keys).size, keys.length, "…each listed once, though several display names share a product");

    // Skips fresh rows; goes never-fetched first, then oldest first.
    reset();
    const { store, inner } = countingStore();
    const subset = keys.slice(0, 6);
    await store.put(rowFor(subset[0], 2 * HOUR));    // fresh: left alone
    await store.put(rowFor(subset[1], 90 * HOUR));   // stale
    await store.put(rowFor(subset[2], 30 * HOUR));   // stale, newer than the one above
    await store.put(rowFor(subset[3], 10 * HOUR));   // fresh: left alone
    // subset[4] and subset[5] have no row
    const net = healthyNetwork();
    const report = await refreshNvdStore({ fetchFn: net.fetchFn, now, sleep, store, products: subset });
    eq(report.skipped, 2, "rows inside the TTL are skipped");
    eq(report.refreshed, 4, "…and the other four are read");
    eq(net.calls.map((c) => c.key), [...[subset[4], subset[5]].sort((a, b) => a.localeCompare(b)), subset[1], subset[2]],
      "…products with no row first, then the oldest row first");
    eq([report.failed, report.remaining, report.ran], [0, 0, true], "…nothing failed and nothing is left");
    const stamped = await Promise.all(net.calls.map(async (c) => (await inner.get(c.key))?.fetchedAt));
    eq(stamped, net.calls.map((_, i) => (i === 0 ? T0 : net.calls[i - 1].at)),
      "a refreshed row is stamped with the time its read began (before the pacing wait), never the time it finished");
    eq((await inner.get(subset[0]))?.fetchedAt, T0 - 2 * HOUR, "…and a skipped row is untouched");
    eq(report.oldestAsOf, T0 - 10 * HOUR, "oldestAsOf is the oldest row left across the products considered");

    // The per-run bound.
    reset();
    const bounded = countingStore();
    const net2 = healthyNetwork();
    const r3 = await refreshNvdStore({ fetchFn: net2.fetchFn, now, sleep, store: bounded.store, maxProducts: 3 });
    eq([r3.refreshed, net2.calls.length, r3.remaining], [3, 3, keys.length - 3], "maxProducts bounds a run, and the rest is reported as remaining");
    reset();
    const dflt = countingStore();
    const net3 = healthyNetwork();
    const r4 = await refreshNvdStore({ fetchFn: net3.fetchFn, now, sleep, store: dflt.store });
    eq([r4.refreshed, net3.calls.length, r4.remaining], [40, 40, keys.length - 40], "the default bound is 40 products per run");
    reset();
    process.env.NVD_STORE_REFRESH_MAX_PRODUCTS = "7";
    const envBound = countingStore();
    const net4 = healthyNetwork();
    const r5 = await refreshNvdStore({ fetchFn: net4.fetchFn, now, sleep, store: envBound.store });
    eq([r5.refreshed, net4.calls.length], [7, 7], "NVD_STORE_REFRESH_MAX_PRODUCTS sets it");
    delete process.env.NVD_STORE_REFRESH_MAX_PRODUCTS;

    // Pacing, in fake time, against the gap the scanner uses.
    reset();
    const paced = networkFor((key, start) => ({ ok: true, body: { ...nvdDoc(key, [{ id: `CVE-2026-${5000 + start}`, endEx: "9" }], 2), resultsPerPage: 1, startIndex: start } }));
    const pacedStore = createMemoryNvdStore();
    await refreshNvdStore({ fetchFn: paced.fetchFn, now, sleep, store: pacedStore, products: keys.slice(0, 3) });
    const gaps = paced.calls.slice(1).map((c, i) => c.at - paced.calls[i].at);
    eq(paced.calls.length, 6, "three two-page products are six requests: the page loop is reused");
    ok(gaps.length === 5 && gaps.every((g) => g >= nvdMinRequestGapMs()), `every request, pages included, waits the minimum gap (${nvdMinRequestGapMs()} ms) after the last: ${gaps.join(", ")}`);
    eq((await pacedStore.get(keys[0]))?.pages, 2, "…and the row records the pages");
    reset();
    process.env.NVD_API_KEY = "key";
    const keyed = healthyNetwork();
    await refreshNvdStore({ fetchFn: keyed.fetchFn, now, sleep, store: createMemoryNvdStore(), products: keys.slice(0, 3) });
    const keyedGaps = keyed.calls.slice(1).map((c, i) => c.at - keyed.calls[i].at);
    ok(keyedGaps.length === 2 && keyedGaps.every((g) => g >= 600 && g < 6000), `with an API key the gap is the shorter published one: ${keyedGaps.join(", ")}`);
    delete process.env.NVD_API_KEY;

    // A scan and the refresher share one request clock.
    reset();
    const shared = healthyNetwork();
    await fetchProductDetailed(CHROME, shared.fetchFn, now, sleep, createMemoryNvdStore());
    await refreshNvdStore({ fetchFn: shared.fetchFn, now, sleep, store: createMemoryNvdStore(), products: [FIREFOX_KEY] });
    ok(shared.calls[1].at - shared.calls[0].at >= nvdMinRequestGapMs(), "a refresh straight after a scan still waits NVD's gap: they share one request clock");

    // Single flight.
    reset();
    let release: () => void = () => undefined;
    const gate = new Promise<void>((r) => { release = r; });
    const slow: { calls: number } = { calls: 0 };
    const slowFetch: NvdFetchLike = async (url) => {
      slow.calls++;
      await gate;
      return { ok: true, status: 200, json: async () => nvdDoc(keyFromUrl(url), [{ id: "CVE-2026-6000", endEx: "9" }]) };
    };
    const sfStore = createMemoryNvdStore();
    const first = refreshNvdStore({ fetchFn: slowFetch, now, sleep, store: sfStore, products: [CHROME_KEY] });
    const second = refreshNvdStore({ fetchFn: slowFetch, now, sleep, store: sfStore, products: [CHROME_KEY] });
    ok(first === second, "a call made while a run is in progress is handed that run");
    release();
    const [a, b] = await Promise.all([first, second]);
    eq([slow.calls, a.refreshed, b === a], [1, 1, true], "…so the product is read once and both callers see the one report");
    const third = await refreshNvdStore({ fetchFn: healthyNetwork().fetchFn, now, sleep, store: sfStore, products: [CHROME_KEY] });
    eq(third.skipped, 1, "when the run ends the next call is a new run (the row it wrote is fresh)");

    // NVD down: stop after three in a row.
    reset();
    const down = deadNetwork(403);
    const dStore = countingStore();
    await dStore.store.put(rowFor(keys[0], 90 * HOUR));
    const dr = await refreshNvdStore({ fetchFn: down.fetchFn, now, sleep, store: dStore.store });
    eq([dr.failed, down.calls.length, dr.refreshed], [3, 3, 0], "when products fail three in a row the run stops instead of spending the whole bound on a dead NVD");
    eq(dr.remaining, keys.length - 3, "…and the rest are reported as remaining");
    eq((await dStore.inner.get(keys[0]))?.fetchedAt, T0 - 90 * HOUR, "…and a stale row survives a failed refresh untouched");

    // Never throws.
    reset();
    const brokenMeta: NvdProductStore = { ...createMemoryNvdStore(), async meta() { throw new Error("db is down"); } };
    const bm = await refreshNvdStore({ fetchFn: forbiddenNetwork().fetchFn, now, sleep, store: brokenMeta });
    eq([bm.ran, bm.refreshed], [false, 0], "a store that cannot be read is a report, not a throw");
    ok(/store unavailable/.test(bm.reason ?? ""), "…with the reason");
    reset();
    const brokenPut: NvdProductStore = { ...createMemoryNvdStore(), async put() { throw new Error("disk full"); } };
    const bp = await refreshNvdStore({ fetchFn: healthyNetwork().fetchFn, now, sleep, store: brokenPut, products: keys.slice(0, 2) });
    eq([bp.refreshed, bp.failed], [0, 2], "rows that could not be written count as failed, not refreshed");
    reset();
    const thrower = networkFor(() => "throw");
    const th = await refreshNvdStore({ fetchFn: thrower.fetchFn, now, sleep, store: createMemoryNvdStore(), products: keys.slice(0, 2) });
    eq([th.refreshed, th.failed], [0, 2], "a network error is a failure, not a throw");

    // Only the curated map.
    reset();
    const only = healthyNetwork();
    const oc = await refreshNvdStore({ fetchFn: only.fetchFn, now, sleep, store: createMemoryNvdStore(), products: ["evil:product", CHROME, { vendor: "evil", product: "other", label: "x" }] });
    eq(oc.ignored.sort(), ["evil:other", "evil:product"], "a product the curated map does not name is ignored");
    eq(only.calls.map((c) => c.key), [CHROME_KEY], "…and never requested");
  }

  section("8. the status page's numbers");
  {
    reset();
    const { store } = countingStore();
    const keys = curatedProducts().map(productKeyOf);
    await store.put(rowFor(keys[0], 2 * HOUR, { cveCount: 10 }));
    await store.put(rowFor(keys[1], 50 * HOUR, { cveCount: 5, source: "import" }));
    const s = await getNvdStoreStatus({ store, now });
    eq([s.enabled, s.ttlHours, s.refreshMaxProducts, s.offline], [true, 24, 40, false], "the settings in force are reported");
    eq(s.products.map((p) => [p.key, p.source, p.cveCount, p.ageHours, p.stale]), [[keys[1], "import", 5, 50, true], [keys[0], "network", 10, 2, false]], "each row carries key, source, count, age in hours and whether it is stale, oldest first");
    eq(s.products[0].fetchedAt, T0 - 50 * HOUR, "…and when it was read");
    eq(s.products[0].fetchedAtIso, new Date(T0 - 50 * HOUR).toISOString(), "…also as ISO text");
    eq(s.totals, { curated: keys.length, cached: 2, missing: keys.length - 2, stale: 1, cveCount: 15, oldestAsOf: T0 - 50 * HOUR, newestAsOf: T0 - 2 * HOUR }, "the totals add up");
    eq(s.missing.length, keys.length - 2, "…and the products with no row are listed");
    const bad = await getNvdStoreStatus({ store: { ...createMemoryNvdStore(), async meta() { throw new Error("db down"); } }, now });
    ok(typeof bad.error === "string" && bad.products.length === 0, "an unreadable store reports an error rather than an empty store, and does not throw");
  }

  section("9. the refresher timer never overlaps, never throws, and does not hold the process open");
  {
    const realSet = globalThis.setInterval; const realClear = globalThis.clearInterval;
    type Rec = { fn: () => void; ms: number; handle: NodeJS.Timeout; cleared: boolean };
    const recs: Rec[] = [];
    (globalThis as { setInterval: unknown }).setInterval = ((fn: () => void, ms: number) => {
      const handle = realSet(() => undefined, 3_600_000);   // a real handle so unref() is the real unref()
      recs.push({ fn, ms, handle, cleared: false });
      return handle;
    }) as typeof setInterval;
    (globalThis as { clearInterval: unknown }).clearInterval = ((h: NodeJS.Timeout) => { const r = recs.find((x) => x.handle === h); if (r) r.cleared = true; realClear(h); }) as typeof clearInterval;
    try {
      let runs = 0; let release: () => void = () => undefined; let mode: "hold" | "throw" | "ok" = "hold";
      const run = async () => { runs++; if (mode === "throw") throw new Error("boom"); if (mode === "hold") await new Promise<void>((r) => { release = r; }); };
      const stop = startNvdStoreRefresher(60_000, run);
      const rec = recs[recs.length - 1];
      eq(rec.ms, 60_000, "the interval is what was asked");
      eq(rec.handle.hasRef(), false, "the timer is unref'd, so it never keeps the process alive");

      rec.fn(); rec.fn(); rec.fn();
      eq(runs, 1, "ticks that arrive while a run is in progress are dropped, not queued");
      release(); await new Promise((r) => setImmediate(r));
      mode = "throw";
      rec.fn(); await new Promise((r) => setImmediate(r));
      eq(runs, 2, "the next tick after a run ends runs again");
      mode = "ok";
      rec.fn(); await new Promise((r) => setImmediate(r));
      eq(runs, 3, "…even after a run threw (nothing escaped the timer, and the guard was released)");
      stop();
      ok(rec.cleared, "stop() clears the timer");
      rec.fn(); await new Promise((r) => setImmediate(r));
      eq(runs, 3, "…and a tick that was already queued does nothing after stop");

      startNvdStoreRefresher(1, async () => undefined)();
      startNvdStoreRefresher(Number.POSITIVE_INFINITY, async () => undefined)();
      startNvdStoreRefresher(Number.NaN, async () => undefined)();
      startNvdStoreRefresher(10 ** 15, async () => undefined)();
      eq(recs.slice(-4).map((r) => r.ms), [1_000, 86_400_000, 86_400_000, 86_400_000], "the interval is clamped to 1 s .. 24 h (setInterval overflows past 2^31 and fires every millisecond)");
    } finally {
      globalThis.setInterval = realSet; globalThis.clearInterval = realClear;
      for (const r of recs) realClear(r.handle);
    }
  }

  section("10. an import accepts only what the matcher could have looked up itself");
  {
    const dir = mkdtempSync(join(tmpdir(), "nvd-store-test-"));
    try {
      const good = (key = CHROME_KEY, extra: Record<string, unknown> = {}) => ({
        productKey: key, fetchedAt: new Date(T0 - 5 * HOUR).toISOString(),
        doc: nvdDoc(key, [{ id: "CVE-2026-1000", score: 9.8, endEx: "118.0.5993.117" }]), ...extra,
      });
      const put = (name: string, body: unknown) => { const p = join(dir, name); writeFileSync(p, typeof body === "string" ? body : JSON.stringify(body)); return p; };
      const runImport = async (path: string, store: NvdProductStore, opts: { maxFileBytes?: number } = {}) => importNvdProductDocs(path, { store, now, ...opts });
      reset();

      const store = createMemoryNvdStore();
      const r1 = await runImport(put("ok.json", good()), store);
      eq([r1.imported, r1.rejected.length, r1.files], [[CHROME_KEY], 0, 1], "a well-formed document for a curated product is imported");
      const held = await store.get(CHROME_KEY);
      eq([held?.source, held?.fetchedAt, held?.cveCount, held?.pages], ["import", T0 - 5 * HOUR, 1, 1], "…as an import, keeping the time its source machine read it");
      process.env.EXSIEM_OFFLINE = "true";
      const served = await fetchProductDetailed(CHROME, forbiddenNetwork().fetchFn, now, sleep, store);
      eq([served?.source, served?.asOf], ["store", T0 - 5 * HOUR], "…and an offline manager then matches from it");
      delete process.env.EXSIEM_OFFLINE;

      reset();
      const ancient = createMemoryNvdStore();
      await runImport(put("old.json", good(CHROME_KEY, { fetchedAt: new Date(T0 - 90 * 24 * HOUR).toISOString() })), ancient);
      process.env.EXSIEM_OFFLINE = "true";
      const old = await fetchProductDetailed(CHROME, forbiddenNetwork().fetchFn, now, sleep, ancient);
      eq([old?.source, old?.asOf], ["stale-store", T0 - 90 * 24 * HOUR], "a months-old file is served as stale-store as of THAT time, not the import time");
      delete process.env.EXSIEM_OFFLINE;

      // Memory is dropped for what an import touched.
      reset();
      const fresh = createMemoryNvdStore();
      await fresh.put(rowFor(CHROME_KEY, 48 * HOUR, { doc: chromeDoc() }));
      await fetchProductDetailed(CHROME, deadNetwork().fetchFn, now, sleep, fresh);
      const before = await fetchProductDetailed(CHROME, forbiddenNetwork().fetchFn, now, sleep, fresh);
      eq(before?.source, "stale-store", "(a stale answer is held in memory)");
      await runImport(put("newer.json", good(CHROME_KEY, { fetchedAt: new Date(T0 - HOUR).toISOString() })), fresh);
      const after = await fetchProductDetailed(CHROME, forbiddenNetwork().fetchFn, now, sleep, fresh);
      eq([after?.source, after?.asOf], ["store", T0 - HOUR], "an import is seen on the next read, not after the memory copy expires");

      const rejects: Array<[string, unknown, RegExp]> = [
        ["a product outside the curated map", good("contoso:payroll"), /curated CPE map/],
        ["a curated vendor with an unmapped product", good("google:chrome_os"), /curated CPE map/],
        ["vulnerabilities that is not an array", good(CHROME_KEY, { doc: { totalResults: 1, vulnerabilities: { cve: {} } } }), /vulnerabilities must be an array/],
        ["a doc with no vulnerabilities", good(CHROME_KEY, { doc: { totalResults: 0 } }), /vulnerabilities must be an array/],
        ["a doc that is not an object", good(CHROME_KEY, { doc: [] }), /doc is missing/],
        ["a vulnerability with no cve.id", good(CHROME_KEY, { doc: { vulnerabilities: [{ cve: {} }] } }), /cve\.id/],
        ["a vulnerability with a malformed id", good(CHROME_KEY, { doc: { vulnerabilities: [{ cve: { id: "not-a-cve" } }] } }), /cve\.id/],
        ["a fetchedAt in the future", good(CHROME_KEY, { fetchedAt: new Date(T0 + 24 * HOUR).toISOString() }), /future/],
        ["a fetchedAt that is not a timestamp", good(CHROME_KEY, { fetchedAt: "yesterday" }), /ISO 8601/],
        ["a fetchedAt that is a number", good(CHROME_KEY, { fetchedAt: T0 }), /ISO 8601/],
        ["an unexpected top-level field", good(CHROME_KEY, { source: "network" }), /unexpected field "source"/],
        ["an unknown format", good(CHROME_KEY, { format: "exsiem-nvd-product/9" }), /unsupported format/],
        ["pages out of range", good(CHROME_KEY, { pages: 99 }), /pages must be/],
        ["a negative totalResults", good(CHROME_KEY, { doc: { totalResults: -1, vulnerabilities: [] } }), /totalResults/],
        ["no productKey", { fetchedAt: new Date(T0).toISOString(), doc: { vulnerabilities: [] } }, /productKey is missing/],
        ["an array at the top", [], /not a JSON object/],
      ];
      for (const [what, body, why] of rejects) {
        reset();
        const s = createMemoryNvdStore();
        const rep = await runImport(put("bad.json", body), s);
        eq([rep.imported.length, rep.rejected.length], [0, 1], `${what} is rejected`);
        ok(why.test(rep.rejected[0]?.reason ?? ""), `…with a reason that names the problem (${rep.rejected[0]?.reason})`);
        eq((await s.meta()).length, 0, "…and nothing is stored");
      }

      const secretFile = put("secret.json", "root:x:0:0:SECRET-FILE-CONTENT");
      const leak = await runImport(secretFile, createMemoryNvdStore());
      eq(leak.rejected[0]?.reason, "not valid JSON", "text that is not JSON is refused");
      ok(!JSON.stringify(leak).includes("SECRET-FILE-CONTENT"), "…and the report does not echo the file");

      const big = put("big.json", JSON.stringify(good(CHROME_KEY, { doc: { vulnerabilities: [], pad: "x".repeat(5000) } })));
      const bigStore = createMemoryNvdStore();
      const bigRep = await runImport(big, bigStore, { maxFileBytes: 1024 });
      eq([bigRep.imported.length, bigRep.rejected.length], [0, 1], "a file over the size cap is rejected");
      ok(/over the 1024-byte limit/.test(bigRep.rejected[0]?.reason ?? ""), "…by size, before it is read");
      const hugeCount = put("huge.json", { productKey: CHROME_KEY, fetchedAt: new Date(T0).toISOString(), doc: { vulnerabilities: Array.from({ length: 10_001 }, () => ({ cve: { id: "CVE-2026-0001" } })) } });
      const hc = await runImport(hugeCount, createMemoryNvdStore());
      ok(/10001 entries/.test(hc.rejected[0]?.reason ?? ""), "a document with more CVEs than a product can have is rejected");

      // Older than what is held is skipped.
      reset();
      const heldStore = createMemoryNvdStore();
      await heldStore.put(rowFor(CHROME_KEY, HOUR, { doc: chromeDoc() }));
      const sk = await runImport(put("older.json", good(CHROME_KEY, { fetchedAt: new Date(T0 - 48 * HOUR).toISOString() })), heldStore);
      eq([sk.imported.length, sk.skipped.length], [0, 1], "a copy older than the one held is skipped");
      eq((await heldStore.get(CHROME_KEY))?.source, "network", "…and the newer row is left as it was");

      // A directory: mixed good and bad, non-json ignored, symlinks named and not followed.
      reset();
      const sub = join(dir, "batch"); mkdirSync(sub);
      writeFileSync(join(sub, "chrome.json"), JSON.stringify(good(CHROME_KEY)));
      writeFileSync(join(sub, "firefox.json"), JSON.stringify(good(FIREFOX_KEY)));
      writeFileSync(join(sub, "bad.json"), JSON.stringify(good("contoso:payroll")));
      writeFileSync(join(sub, "notes.txt"), "ignored");
      let linked = true;
      try { symlinkSync(join(sub, "chrome.json"), join(sub, "link.json")); } catch { linked = false; }
      const dirStore = createMemoryNvdStore();
      const dr = await importNvdProductDocs(sub, { store: dirStore, now });
      eq(dr.imported.sort(), [CHROME_KEY, FIREFOX_KEY].sort(), "a directory imports every valid document in it");
      ok(dr.rejected.some((x) => x.file === "bad.json" && x.productKey === "contoso:payroll"), "…names the one it refused, and why");
      if (linked) ok(dr.rejected.some((x) => x.file === "link.json" && /symbolic/.test(x.reason)), "…and names a symbolic link instead of following it");
      eq(dr.files, linked ? 4 : 3, "…and counts only the .json files");

      const gone = await importNvdProductDocs(join(dir, "does-not-exist"), { store: dirStore, now });
      ok(typeof gone.error === "string" && gone.imported.length === 0, "a path that does not exist is a report with an error, not a throw");
      process.env.NVD_STORE_ENABLED = "false";
      const dis = await importNvdProductDocs(sub, { store: createMemoryNvdStore(), now });
      ok(/NVD_STORE_ENABLED/.test(dis.error ?? "") && dis.imported.length === 0, "with the store switched off nothing is imported");
      delete process.env.NVD_STORE_ENABLED;

      // The validator is the one the importer uses, and the curated set is the map's, not a copy:
      // the map's products, the other CPEs NVD files them under (Oracle Java's JDK beside its
      // JRE), the operating systems the scan matches (a Mac's macOS), the Homebrew and
      // MacPorts packages it matches, a Linux host's snaps and Flatpaks (a Firefox one as
      // firefox_esr too) and the Store apps it matches.
      const withAlso = (p: { vendor: string; product: string }) => [p, ...(ALSO_FILED_UNDER[`${p.vendor}:${p.product}`] ?? [])];
      const linuxApps = [...Object.values(LINUX_APP_CPE.snap), ...Object.values(LINUX_APP_CPE.flatpak)].flatMap((p) => (p.vendor === "mozilla" && p.product === "firefox" ? [p, CPE_MAP["firefox esr"]] : [p]));
      const lookedUp = [...Object.values(CPE_MAP).flatMap(withAlso), ...OS_PRODUCTS, ...Object.values(PACKAGE_MANAGER_CPE).flatMap(withAlso), ...linuxApps.flatMap(withAlso), ...MSIX_PACKAGES.map((m) => m.product).flatMap(withAlso)];
      eq([...curatedProductKeys()].sort(), [...new Set(lookedUp.map((p) => `${p.vendor}:${p.product}`))].sort(), "the accepted keys are exactly the CPE map's products, the CPEs they are also filed under, the matched operating systems and the package-manager, snap, Flatpak and Store products");
      const names = [...curatedProductKeys()].map(exportFileName);
      eq(new Set(names).size, names.length, "every curated product has its own export file name");
      ok(names.every((n) => /^[a-zA-Z0-9._+-]+\.json$/.test(n)), "…and none can escape the directory it is written to");
      eq(validateNvdProductDoc(good(), T0).ok, true, "the validator accepts the format the exporter writes");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }

  section("11. export, then import, gives the same store back");
  {
    const dir = mkdtempSync(join(tmpdir(), "nvd-store-test-"));
    try {
      reset();
      const keys = curatedProducts().map(productKeyOf);
      const a = createMemoryNvdStore();
      const docs: Record<string, NvdProductRow> = {};
      for (const [i, k] of keys.slice(0, 3).entries()) {
        const doc = nvdDoc(k, [{ id: `CVE-2026-${7000 + i}`, score: 5 + i, endEx: `${i + 2}.0` }, { id: `CVE-2026-${7100 + i}`, endEx: "9.9" }], 2 + i);
        docs[k] = { productKey: k, doc, fetchedAt: T0 - (i + 1) * 7 * HOUR, cveCount: 2, pages: i + 1, source: "network" };
        await a.put(docs[k]);
      }
      const out = join(dir, "export");
      const rep = await exportNvdProductDocs(out, { store: a });
      eq([rep.written.length, rep.missing.length, rep.failed.length], [3, keys.length - 3, 0], "an export writes one file per product the store holds and names the rest as missing");
      eq(readdirSync(out).sort(), rep.written.map((w) => w.file).sort(), "…and nothing else is left in the directory (no temporary files)");
      const sample = JSON.parse(readFileSync(join(out, rep.written[0].file), "utf8"));
      eq(Object.keys(sample).sort(), ["doc", "fetchedAt", "format", "pages", "productKey"], "each file has exactly the documented fields");
      eq(sample.format, NVD_PRODUCT_DOC_FORMAT, "…in the documented format");
      eq(statSync(join(out, rep.written[0].file)).mode & 0o777, 0o600, "…readable by the owner only");
      eq(statSync(out).mode & 0o777, 0o700, "…in a directory only the owner can enter");
      ok(rep.written.every((w) => validateNvdProductDoc(JSON.parse(readFileSync(join(out, w.file), "utf8")), T0).ok), "every exported file passes the importer's own validation");

      const b = createMemoryNvdStore();
      const imp = await importNvdProductDocs(out, { store: b, now });
      eq([imp.imported.length, imp.rejected.length, imp.skipped.length], [3, 0, 0], "the exported directory imports without a refusal");
      for (const k of Object.keys(docs)) {
        const got = await b.get(k);
        eq([got?.doc, got?.fetchedAt, got?.cveCount, got?.pages], [docs[k].doc, docs[k].fetchedAt, docs[k].cveCount, docs[k].pages], `${k} comes back identical: document, time read, count and pages`);
        eq(got?.source, "import", `…marked as imported`);
      }
      const again = await importNvdProductDocs(out, { store: b, now });
      eq([again.imported.length, again.skipped.length], [0, 3], "importing the same export again changes nothing");

      const blocked = join(dir, "a-file");
      writeFileSync(blocked, "x");
      const fail = await exportNvdProductDocs(join(blocked, "inside"), { store: a });
      ok(fail.failed.length >= 1 && fail.written.length === 0, "an export that cannot create its directory reports it and does not throw");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }

  section("12. a store that fails cannot fail a scan");
  {
    reset();
    const broken: NvdProductStore = { async get() { throw new Error("connection terminated"); }, async put() { throw new Error("connection terminated"); }, async meta() { throw new Error("connection terminated"); } };
    ok((await readStoredProduct(CHROME_KEY, broken)) === null, "a read that throws is a miss");
    ok((await writeStoredProduct(rowFor(CHROME_KEY, 0), broken)) === false, "a write that throws is a false");
    const net = healthyNetwork();
    const r = await matchInstalledSoftware([{ name: "Google Chrome", version: "1.0" }], net.fetchFn, { now, sleep, store: broken });
    eq([r.source, r.incomplete, r.matches.length], ["network", false, 1], "the scan goes to NVD and matches, as if there were no store");
  }

  section("12b. the SQL, the migration and shared/schema.ts agree");
  {
    const store = stripComments(readFileSync(join(ROOT, "server/nvdStore.ts"), "utf8"));
    const feed = stripComments(readFileSync(join(ROOT, "server/nvdFeed.ts"), "utf8"));
    const scanner = stripComments(readFileSync(join(ROOT, "server/vulnScanner.ts"), "utf8"));
    const migration = readFileSync(join(ROOT, "migrations/0039_nvd_product_cache.sql"), "utf8");
    const schema = stripComments(readFileSync(join(ROOT, "shared/schema.ts"), "utf8"));
    const norm = (s: string) => s.replace(/\s+/g, " ").trim();

    const ddlOf = (text: string) => text.match(/CREATE TABLE IF NOT EXISTS nvd_product_cache \(([\s\S]*?)\)\s*(?:`|;)/)?.[1] ?? "";
    const columnsOf = (ddl: string) => norm(ddl).split(/,\s*/).map((c) => c.trim()).filter(Boolean);
    const migrationCols = columnsOf(ddlOf(migration.replace(/^--.*$/gm, "")));
    const ensureBody = store.slice(store.indexOf("export function ensureNvdProductCacheSchema"), store.indexOf("interface DbRow"));
    const ensureCols = columnsOf(ddlOf(ensureBody));
    eq(migrationCols, ["product_key text PRIMARY KEY", "doc jsonb NOT NULL", "fetched_at timestamp NOT NULL", "cve_count integer NOT NULL", "pages integer NOT NULL", "source text NOT NULL"], "the migration declares the specified columns");
    eq(ensureCols.map(norm), migrationCols.map(norm), "ensureNvdProductCacheSchema() declares the same columns, in the same order, as the migration");
    ok(/withStartupDdlLock\(/.test(ensureBody) && /IF NOT EXISTS/.test(ensureBody), "…under the startup DDL lock, with IF NOT EXISTS");
    ok(/\.catch\(\(err\) => \{\s*schemaReady = null;/.test(ensureBody), "…and a failed attempt is retried by the next caller rather than cached");
    ok(!/CONCURRENTLY/i.test(migration) && !/tenant_id/i.test(migration.replace(/^--.*$/gm, "")), "the migration builds nothing concurrently and the table is global (no tenant_id)");
    ok(/CREATE TABLE IF NOT EXISTS/.test(migration), "the migration is re-runnable");

    const tableBody = schema.match(/pgTable\("nvd_product_cache", \{([\s\S]*?)\}\);/)?.[1] ?? "";
    eq(norm(tableBody).split(/,\s*/).map((c) => c.trim()).filter(Boolean).map((c) => c.replace(/^\w+: /, "")),
      ['text("product_key").primaryKey()', 'jsonb("doc").notNull()', 'timestamp("fetched_at").notNull()', 'integer("cve_count").notNull()', 'integer("pages").notNull()', 'text("source").notNull()'],
      "shared/schema.ts declares the same six columns with the same names, types and nullability");
    ok(!/tenant_id|tenantId/.test(tableBody), "…and no tenant column");

    ok(/ON CONFLICT \(product_key\) DO UPDATE SET/.test(store) && /WHERE nvd_product_cache\.fetched_at <= EXCLUDED\.fetched_at/.test(store), "the write is an upsert that never replaces a row with an older one");
    ok(/to_timestamp\(\$\{row\.fetchedAt\}::float8 \/ 1000\.0\) AT TIME ZONE 'UTC'/.test(store) && /extract\(epoch FROM fetched_at\) \* 1000/.test(store), "fetched_at is written and read as UTC, so nodes in different time zones agree");
    ok(/\$\{JSON\.stringify\(row\.doc\)\}::jsonb/.test(store), "the document is bound as a parameter and cast to jsonb, never spliced into the statement");
    ok(!/\$\{sql\.raw|sql\.raw\(/.test(store), "no statement in the store is built from raw text");

    const detailed = feed.slice(feed.indexOf("export async function fetchProductDetailed"), feed.indexOf("export async function fetchProduct("));
    ok(detailed.indexOf("readStoredProduct(") !== -1 && detailed.indexOf("readStoredProduct(") < detailed.indexOf("fetchProductFromNetwork("), "nvdFeed reads the store before it asks NVD");
    ok(/if \(!nvdOffline\(\)\) \{\s*const net = await fetchProductFromNetwork\(/.test(detailed), "…and the only network call is behind the offline check");
    ok(detailed.indexOf("writeStoredProduct(") > detailed.indexOf("fetchProductFromNetwork("), "…and writes the row after a read");
    ok(/source: "stale-store"/.test(detailed) && /source: "store"/.test(detailed) && /source: "network"/.test(detailed), "…and labels each of the three sources");
    ok(/dataNote/.test(scanner) && /NVD data is STALE/.test(scanner) && /scan\.source === "stale-store"/.test(scanner), "the software scan says in its log when it matched against stale data");

    for (const doc of ["docs/CONFIGURATION.md", ".env.example"]) {
      const text = readFileSync(join(ROOT, doc), "utf8");
      for (const v of ["NVD_STORE_ENABLED", "NVD_STORE_TTL_HOURS", "NVD_STORE_REFRESH_MAX_PRODUCTS"]) ok(text.includes(v), `${doc} documents ${v}`);
    }
    ok(/nvd_product_cache/.test(readFileSync(join(ROOT, "README.md"), "utf8")), "README points at the local store where it describes NVD matching");
  }

  await liveDatabaseHalf();

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  NVD store: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
  console.log("\n✅ the NVD data is kept across restarts, served labelled when NVD is unreachable, and never presented stale as fresh");
  process.exit(0);
}

// ── 13. A real Postgres ──────────────────────────────────────────────────────

async function liveDatabaseHalf(): Promise<void> {
  section("13. against a real Postgres (a throwaway database)");
  if (!LIVE_DATABASE_URL) {
    const inCi = process.env.CI === "true" || process.env.GITHUB_ACTIONS === "true";
    // CI has a database. Its absence there is a broken job, so the run ends non-zero rather than
    // reporting a pass for SQL that never ran (tests/db-gates-fail-closed.test.ts reads this).
    if (inCi) {
      console.log("  ✗ FAIL: section 13 needs a database and CI provided none. Exiting non-zero rather than reporting a pass for a verification that never ran.");
      process.exit(1);
    }
    console.log("  ⚠️  DATABASE_URL not set — the SQL (upsert, jsonb, UTC timestamps, the DDL) was NOT run against a database here; only pinned by source above.");
    return;
  }
  const { default: pg } = await import("pg");
  const scratch = `nvd_store_gate_${randomBytes(4).toString("hex")}`;
  // The connection's ONLY schema is the scratch one: unqualified names in the store's SQL land there,
  // and nothing it does can reach the public nvd_product_cache of the database the job provides.
  const scratchUrl = new URL(LIVE_DATABASE_URL); scratchUrl.searchParams.set("options", `-c search_path=${scratch}`);
  const admin = new pg.Client({ connectionString: LIVE_DATABASE_URL });
  try { await admin.connect(); }
  catch (e) {
    const inCi = process.env.CI === "true" || process.env.GITHUB_ACTIONS === "true";
    console.log(`  ⚠️  could not reach Postgres at DATABASE_URL (${(e as Error).message}) — section 13 NOT VERIFIED${inCi ? " (CI is supposed to provide one)" : ""}`);
    if (inCi) { failed++; failures.push("section 13 could not reach the database CI provides"); }
    return;
  }
  let pool: { end(): Promise<void> } | null = null;
  try {
    await admin.query(`CREATE SCHEMA ${scratch}`);
    process.env.DATABASE_URL = scratchUrl.toString();
    reset();
    const dbMod = await import("../server/db");
    pool = dbMod.pool;
    const which = await dbMod.pool.query("SELECT current_schema() AS s");
    eq(which.rows[0].s, scratch, "the live half runs in its own throwaway schema");
    if (which.rows[0].s !== scratch) return;
    const cols = async () => (await dbMod.pool.query(
      `SELECT column_name, data_type, is_nullable FROM information_schema.columns WHERE table_name = 'nvd_product_cache' AND table_schema = current_schema() ORDER BY ordinal_position`)).rows;
    const pkName = async () => (await dbMod.pool.query(
      `SELECT conname FROM pg_constraint WHERE conrelid = 'nvd_product_cache'::regclass AND contype = 'p'`)).rows.map((r: { conname: string }) => r.conname);

    await ensureNvdProductCacheSchema();
    const fromEnsure = await cols(); const pkEnsure = await pkName();
    eq(fromEnsure.map((c: { column_name: string }) => c.column_name), ["product_key", "doc", "fetched_at", "cve_count", "pages", "source"], "ensureNvdProductCacheSchema() creates the table on an empty database");
    await dbMod.pool.query("DROP TABLE nvd_product_cache");
    await dbMod.pool.query(readFileSync(join(ROOT, "migrations/0039_nvd_product_cache.sql"), "utf8"));
    eq(await cols(), fromEnsure, "the migration file produces the same columns, types and nullability");
    eq([await pkName(), pkEnsure], [["nvd_product_cache_pkey"], ["nvd_product_cache_pkey"]], "…and the same primary key constraint name, which is the name drizzle expects");
    await dbMod.pool.query(readFileSync(join(ROOT, "migrations/0039_nvd_product_cache.sql"), "utf8"));
    eq((await cols()).length, 6, "…and the migration can be applied twice");
    await ensureNvdProductCacheSchema();

    const db = createDbNvdStore();
    const doc = nvdDoc(CHROME_KEY, [{ id: "CVE-2026-1000", score: 9.8, endEx: "118.0.5993.117" }]);
    doc.vulnerabilities[0].cve.descriptions[0].value = "unicode ✓ \"quoted\" \\ backslash";
    const row: NvdProductRow = { productKey: CHROME_KEY, doc, fetchedAt: T0 + 123, cveCount: 1, pages: 1, source: "network" };
    await db.put(row);
    const got = await db.get(CHROME_KEY);
    eq([canon(got?.doc), got?.fetchedAt, got?.cveCount, got?.pages, got?.source], [canon(row.doc), row.fetchedAt, 1, 1, "network"],
      "a row round-trips through Postgres: document (up to jsonb's key order), millisecond time, counts and source");
    const wall = await dbMod.pool.query(`SELECT fetched_at::text AS t FROM nvd_product_cache WHERE product_key = $1`, [CHROME_KEY]);
    eq(wall.rows[0].t, "2026-10-07 12:00:00.123", "fetched_at is stored as UTC wall time");
    await db.put({ ...row, fetchedAt: T0 - HOUR, cveCount: 99 });
    eq((await db.get(CHROME_KEY))?.cveCount, 1, "an older write does not replace a newer row");
    await db.put({ ...row, fetchedAt: T0 + HOUR, cveCount: 7, source: "import" });
    eq([(await db.get(CHROME_KEY))?.cveCount, (await db.get(CHROME_KEY))?.source], [7, "import"], "a newer write does");
    const meta = await db.meta();
    eq([meta.length, "doc" in meta[0]], [1, false], "meta lists rows without their documents");
    eq(await db.get("nobody:home"), null, "a product with no row is null");

    // The whole path through nvdFeed with the DEFAULT store: persist, restart, serve, go stale.
    reset();
    const net = healthyNetwork();
    const first = await fetchProductDetailed(FIREFOX, net.fetchFn, now, sleep);
    eq([first?.source, net.calls.length], ["network", 1], "through the default store: a first read goes to NVD");
    eq((await readStoredProduct(FIREFOX_KEY))?.cveCount, 1, "…and the row is in the database");
    clearNvdCache(); clock.t += 2 * HOUR;
    const second = await fetchProductDetailed(FIREFOX, forbiddenNetwork().fetchFn, now, sleep);
    eq([second?.source, second?.asOf], ["store", T0], "after a restart the database answers with no request, as of the original read");
    clearNvdCache(); clock.t += 30 * HOUR;
    const third = await fetchProductDetailed(FIREFOX, deadNetwork().fetchFn, now, sleep);
    eq([third?.source, third?.asOf], ["stale-store", T0], "past the TTL with NVD down, the database row is served as stale-store");
    const stat = await getNvdStoreStatus({ now });
    eq([stat.totals.cached, stat.products.find((p) => p.key === FIREFOX_KEY)?.stale], [2, true], "the status page reads the same rows");

    // The table disappearing under a running process is a miss, not a failed scan.
    reset();
    await dbMod.pool.query("ALTER TABLE nvd_product_cache RENAME TO nvd_product_cache_away");
    const lost = await matchInstalledSoftware([{ name: "Google Chrome", version: "118.0.5993.88" }], healthyNetwork().fetchFn, { now, sleep });
    eq([lost.source, lost.incomplete, lost.matches.length], ["network", false, 1], "with the table gone the scan still completes from NVD");
    await dbMod.pool.query("ALTER TABLE nvd_product_cache_away RENAME TO nvd_product_cache");
  } catch (e) {
    failed++; failures.push(`section 13 crashed: ${(e as Error).stack ?? e}`);
    console.log(`  ❌ section 13 crashed: ${(e as Error).stack ?? e}`);
  } finally {
    try { await pool?.end(); } catch { /* the scratch schema is dropped with CASCADE below */ }
    try { await admin.query(`DROP SCHEMA IF EXISTS ${scratch} CASCADE`); } catch (e) { console.log(`  (could not drop ${scratch}: ${(e as Error).message})`); }
    await admin.end().catch(() => undefined);
  }
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
