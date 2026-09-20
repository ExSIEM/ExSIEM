/**
 * Threat-intel feeds must actually be FETCHED — and must never report health
 * they did not earn. Feed API keys must be encrypted at rest.
 *
 * `pollFeed` never fetched anything. It re-correlated IOCs that were ALREADY in
 * the database and then wrote back:
 *
 *     status: "active",  iocCount: <count of PRE-EXISTING IOCs>,  lastError: null
 *     return { ingested: normalized.length, ... }   // ← also the pre-existing count
 *
 * with a comment conceding it: "In production with network enabled, this would
 * fetch the actual feed URL. For now, we process any data that's already been
 * imported." So a configured feed reported healthy, freshly-ingested intelligence
 * while not one byte was ever fetched from its URL. An operator who added the
 * abuse.ch feeds saw "active — N indicators ingested" and reasonably believed
 * they had live threat intel. They had none.
 *
 * Corroborating evidence that this was unfinished rather than intended: the three
 * parsers in this module — `parseSTIXBundle`, `parseAbuseCHCSV`, `parseOTXPulse`
 * — were DEAD CODE, called from nowhere in the repo, and the per-feed `apiKey`
 * was stored but never sent in any request.
 *
 * Separately, that `apiKey` was the only integration credential in the codebase
 * stored in PLAINTEXT. Every sibling goes through `encryptField` (AES-256-GCM):
 * `edr_collectors.client_secret`/`api_token`, `data_export_hec.token`,
 * `data_export_webhooks.secret`, the cloud-poller creds, the MaxMind key, and all
 * object-storage keys. This is a DB/backup/replica at-rest exposure — the HTTP
 * responses do mask the value.
 *
 * Behavioural: a real local HTTP server stands in for the feed, against a real
 * Postgres. Requires DATABASE_URL for the live half; the unit half runs without.
 *
 * The wire check reads `Auth-Key`, the header abuse.ch authenticates with and
 * the one feedAuthHeaders sends for that feed type. The first version of this
 * test captured only `Authorization` and expected `Bearer <key>` — the header
 * the implementation had deliberately stopped sending to abuse.ch, because a
 * Bearer token there is indistinguishable from no key at all — so the gate
 * failed against a correct implementation (2.1313.0 audit, L-04).
 *
 * Usage: DATABASE_URL=... npx tsx tests/threat-intel-feed-fetch.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { createServer, type Server } from "http";
import type { AddressInfo } from "net";
import { requireDisposableDatabase } from "./_destructive-guard";
import { requireLiveDb } from "./_require-live-db";

process.env.SESSION_SECRET = process.env.SESSION_SECRET || "K7x2mNp9vRt4wZs6yBc8dFg1hJl3nQ5aE0uY";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "c".repeat(64);
// The module reads EXSIEM_OFFLINE at call time; the offline case is exercised
// explicitly below, so make sure we do not start in offline mode.
delete process.env.EXSIEM_OFFLINE;

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Decided BEFORE the hub is imported: server/db.ts refuses to load without a
// DATABASE_URL and the hub imports it, so without this the unit half could not
// run either. With no database the placeholder lets the import graph load —
// nothing below connects unless `live` — and the live half is reported NOT
// VERIFIED (locally) or fails (in CI), never silently green.
const live = requireLiveDb("the threat-intel feed fetch exercise");
if (!live) process.env.DATABASE_URL = "postgres://ci:ci@localhost:5432/ci_import_only";

const hub = await import("../server/threatIntelHub");
const { parseFeedBody, feedAuthHeaders } = hub as any;

console.log("\n=== the dead parsers are wired to a dispatcher ===");
const src = readFileSync(join(root, "server", "threatIntelHub.ts"), "utf8");
for (const fn of ["parseSTIXBundle", "parseAbuseCHCSV", "parseOTXPulse"]) {
  // Definition + at least one call site.
  ok((src.match(new RegExp(`\\b${fn}\\(`, "g")) || []).length >= 2, `${fn} is now actually called`);
}
ok(/const body = await \(deps\.fetchBody \?\? fetchFeedBody\)\(feed\);/.test(src), "pollFeed fetches the feed URL");
ok(/const parsed = parseFeedBody\(feed, body\);/.test(src), "…and parses what it fetched");
ok(!/this would fetch the actual feed URL/.test(src), "the 'would fetch' placeholder comment is gone");

console.log("\n=== parseFeedBody dispatches by feed type ===");
{
  const csv = "# comment\n1.2.3.4,2026-01-01,Dridex\n5.6.7.8,2026-01-02,Emotet\n";
  const r = parseFeedBody({ type: "abusech", url: "https://feodotracker.abuse.ch/ipblocklist.txt", name: "Feodo" }, csv);
  ok(r.length === 2 && r[0].value === "1.2.3.4" && r[0].type === "ip", "abuse.ch CSV → 2 IP indicators");
}
{
  const bundle = JSON.stringify({ type: "bundle", objects: [
    { type: "indicator", pattern: "[ipv4-addr:value = '9.9.9.9']", name: "bad ip" },
    { type: "indicator", pattern: "[domain-name:value = 'evil.example']", name: "bad domain" },
  ]});
  const r = parseFeedBody({ type: "taxii", url: "https://x.example/taxii", name: "T" }, bundle);
  ok(r.length >= 1, `STIX bundle → ${r.length} indicator(s) via parseSTIXBundle`);
}
{
  const otx = JSON.stringify({ results: [{ name: "p", tags: ["apt"], indicators: [
    { indicator: "7.7.7.7", created: "2026-01-01T00:00:00Z" },
    { indicator: "bad.example", created: "2026-01-01T00:00:00Z" },
  ]}]});
  const r = parseFeedBody({ type: "otx", url: "https://otx.alienvault.com/api/v1/pulses/subscribed", name: "OTX" }, otx);
  ok(r.length === 2 && r.some((i: any) => i.value === "7.7.7.7"), "OTX pulses → 2 indicators via parseOTXPulse");
}
{
  const r = parseFeedBody({ type: "json", url: "https://x.example/j", name: "J" },
    JSON.stringify(["1.1.1.1", { value: "other.example" }, { indicator: "not an ioc at all" }]));
  ok(r.length === 2, "generic JSON → strings and {value|indicator} objects, unparseable entries dropped");
}
ok(parseFeedBody({ type: "json", url: "https://x/j", name: "J" }, "") .length === 0, "an empty body yields no indicators");
ok(parseFeedBody({ type: "json", url: "https://x/j", name: "J" }, "{not json").length === 0,
  "a JSON feed serving non-JSON yields NOTHING — no CSV fallback, so an HTML error page cannot become bogus IP indicators");
ok(parseFeedBody({ type: "json", url: "https://x/j", name: "J" }, "<html><body>502 Bad Gateway</body></html>").length === 0,
  "an HTML error page on a JSON feed produces zero indicators");
ok(parseFeedBody({ type: "abusech", url: "https://feodotracker.abuse.ch/ipblocklist.txt", name: "Feodo" },
     "<html><body>502 Bad Gateway</body></html>").length === 0,
  "…and even on a CSV feed, unclassifiable garbage is filtered out rather than typed as an IP");

console.log("\n=== the API key is actually SENT, shaped per provider ===");
ok(feedAuthHeaders("otx", "K")["X-OTX-API-KEY"] === "K", "OTX uses X-OTX-API-KEY");
ok(feedAuthHeaders("misp", "K")["Authorization"] === "K", "MISP takes the raw key in Authorization");
ok(feedAuthHeaders("abusech", "K")["Auth-Key"] === "K" && feedAuthHeaders("abusech", "K")["Authorization"] === undefined,
  "abuse.ch takes Auth-Key and no Authorization header — a Bearer token there is indistinguishable from no key at all");
ok(feedAuthHeaders("taxii", "K")["Authorization"] === "Bearer K", "everything else uses Bearer");
ok(feedAuthHeaders("taxii", undefined)["Authorization"] === undefined, "no key → no Authorization header");

// Gated through requireLiveDb (decided above, before the import) rather than a
// bare DATABASE_URL check: CI has a database, so a missing one there is a
// broken job, not a reason to report a pass for a live exercise that never
// ran. The previous form ended the run with `process.exit(failed > 0 ? 1 : 0)`,
// which tests/db-gates-fail-closed could not see — it looked only for a
// literal exit(0).
if (!live) {
  console.log(`\n${passed} passed, ${failed} failed (unit half only — the live half was NOT VERIFIED)`);
  process.exit(failed > 0 ? 1 : 0);
}

const { db } = await import("../server/db");
const { sql } = await import("drizzle-orm");
const { isEncrypted, decryptField } = await import("../server/security");

// ── A real feed server ───────────────────────────────────────────────────────
let seenAuth: string | undefined;
let seenAuthKey: string | undefined;
let hits = 0;
const server: Server = createServer((req, res) => {
  hits++;
  seenAuth = req.headers["authorization"] as string | undefined;
  seenAuthKey = req.headers["auth-key"] as string | undefined;
  if (req.url === "/empty") { res.writeHead(200, { "content-type": "text/csv" }); res.end("# nothing\n"); return; }
  if (req.url === "/boom") { res.writeHead(500); res.end("nope"); return; }
  res.writeHead(200, { "content-type": "text/csv" });
  res.end("# Feodo\n203.0.113.10,2026-01-01,Dridex\n203.0.113.11,2026-01-02,Emotet\n198.51.100.5,2026-01-03,Qakbot\n");
});
await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
const port = (server.address() as AddressInfo).port;
const FEED_URL = `http://127.0.0.1:${port}/feed`;

// The real fetchFeedBody re-applies the SSRF guard, which (correctly) refuses a
// loopback URL — verified directly further down. To exercise the fetch → parse →
// ingest → status path end to end against a REAL HTTP server, drive it through the
// module's injectable seam, whose fetcher performs a genuine request.
const liveFetch = async (f: any): Promise<string> => {
  const res = await fetch(f.url, { headers: (hub as any).feedAuthHeaders(f.type, f.apiKey) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.text();
};
const DEPS = { fetchBody: liveFetch };

requireDisposableDatabase("threat-intel-feed-fetch", "threat_intel_feeds, ioc_entries");
await db.execute(sql`DROP TABLE IF EXISTS threat_intel_feeds, ioc_entries CASCADE`);
await db.execute(sql`CREATE TABLE ioc_entries (
  id varchar PRIMARY KEY DEFAULT gen_random_uuid()::text,
  type text NOT NULL, value text NOT NULL, confidence integer DEFAULT 50,
  source text NOT NULL, tags text[] DEFAULT '{}', description text,
  first_seen timestamptz DEFAULT now(), last_seen timestamptz DEFAULT now(),
  threat_level text DEFAULT 'medium', is_active boolean DEFAULT true,
  misp_event_id varchar, misp_uuid varchar, tlp text DEFAULT 'white',
  detection_count integer DEFAULT 0, false_positive_count integer DEFAULT 0,
  tenant_id varchar, created_by varchar, created_at timestamptz DEFAULT now(), updated_at timestamptz DEFAULT now())`);
await db.execute(sql`CREATE UNIQUE INDEX ioc_entries_tenant_type_value_unique ON ioc_entries (tenant_id, type, value)`);
await db.execute(sql`CREATE TABLE threat_intel_feeds (
  id varchar PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id varchar, name text, type text, url text, api_key text,
  is_enabled boolean DEFAULT true, poll_interval_minutes integer DEFAULT 60,
  last_poll_at timestamptz, ioc_count integer DEFAULT 0, status text, last_error text,
  created_at timestamptz DEFAULT now(), updated_at timestamptz DEFAULT now())`);
await db.execute(sql`CREATE TABLE IF NOT EXISTS security_logs (
  id varchar PRIMARY KEY DEFAULT gen_random_uuid()::text, tenant_id varchar,
  source text, source_ip text, destination_ip text, message text,
  timestamp timestamptz DEFAULT now())`);

const T = "tenant-ti";
const feedRow = async (id: string) => {
  const r: any = await db.execute(sql`SELECT status, ioc_count, last_error, api_key FROM threat_intel_feeds WHERE id = ${id}`);
  return (r.rows ?? r)[0];
};
const mkFeed = async (url: string, apiKey: string | null) => {
  const r: any = await db.execute(sql`
    INSERT INTO threat_intel_feeds (tenant_id, name, type, url, api_key, is_enabled, poll_interval_minutes, status)
    VALUES (${T}, 'Feodo', 'abusech', ${url}, ${apiKey}, true, 60, 'active') RETURNING id`);
  return String((r.rows ?? r)[0].id);
};

console.log("\n=== live: a poll actually fetches, ingests, and counts NEW indicators ===");
{
  const id = await mkFeed(FEED_URL, null);
  const before = hits;
  const res = await hub.pollFeed({ id, name: "Feodo", type: "abusech", url: FEED_URL, isEnabled: true,
    pollIntervalMinutes: 60, iocCount: 0, status: "active" } as any, T, DEPS);
  ok(hits === before + 1, "the feed URL was actually requested (was: never fetched)");
  ok(res.ingested === 3, `3 NEW indicators ingested (got ${res.ingested})`);
  const c: any = await db.execute(sql`SELECT count(*)::int AS n FROM ioc_entries WHERE tenant_id = ${T}`);
  ok(Number((c.rows ?? c)[0].n) === 3, "…and they are in ioc_entries");
  const row = await feedRow(id);
  ok(row.status === "active" && row.last_error === null, "the feed is marked active only after a real successful fetch");
  ok(Number(row.ioc_count) === 3, "ioc_count reflects what the FEED carried, not what the table already held");

  // A second poll of the same content must ingest ZERO new indicators — the old
  // code would have reported 3 "ingested" every single cycle, forever.
  const res2 = await hub.pollFeed({ id, name: "Feodo", type: "abusech", url: FEED_URL, isEnabled: true,
    pollIntervalMinutes: 60, iocCount: 0, status: "active" } as any, T, DEPS);
  ok(res2.ingested === 0, `a re-poll of identical content ingests 0 new (got ${res2.ingested})`);
  const c2: any = await db.execute(sql`SELECT count(*)::int AS n FROM ioc_entries WHERE tenant_id = ${T}`);
  ok(Number((c2.rows ?? c2)[0].n) === 3, "…and creates no duplicate rows");
}

console.log("\n=== live: an unhealthy feed is NOT reported healthy ===");
{
  const id = await mkFeed(`http://127.0.0.1:${port}/boom`, null);
  const r = await hub.pollFeed({ id, name: "Broken", type: "abusech", url: `http://127.0.0.1:${port}/boom`,
    isEnabled: true, pollIntervalMinutes: 60, iocCount: 0, status: "active" } as any, T, DEPS);
  const row = await feedRow(id);
  ok(r.ingested === 0 && row.status === "error", "an HTTP 500 marks the feed error, not active");
  ok(/HTTP 500/.test(String(row.last_error)), `…and records why: ${row.last_error}`);
}
{
  const id = await mkFeed(`http://127.0.0.1:${port}/empty`, null);
  await hub.pollFeed({ id, name: "Empty", type: "abusech", url: `http://127.0.0.1:${port}/empty`,
    isEnabled: true, pollIntervalMinutes: 60, iocCount: 0, status: "active" } as any, T, DEPS);
  const row = await feedRow(id);
  ok(row.status === "error" && /parsed 0 indicators/.test(String(row.last_error)),
    "a reachable feed that parses to nothing is error, not active");
}
{
  // SSRF guard is re-applied at FETCH time, not only at registration.
  const id = await mkFeed("http://169.254.169.254/latest/meta-data/", null);
  const before = hits;
  await hub.pollFeed({ id, name: "Metadata", type: "json", url: "http://169.254.169.254/latest/meta-data/",
    isEnabled: true, pollIntervalMinutes: 60, iocCount: 0, status: "active" } as any, T);
  const row = await feedRow(id);
  ok(hits === before, "a link-local/metadata feed URL is never requested");
  ok(row.status === "error" && /not allowed/.test(String(row.last_error)),
    "…and is rejected by the SSRF guard at poll time, even though it is already in the table");
}

console.log("\n=== live: offline installs report honestly instead of 'active' ===");
{
  const id = await mkFeed(FEED_URL, null);
  process.env.EXSIEM_OFFLINE = "true";
  const before = hits;
  const r = await hub.pollFeed({ id, name: "Feodo", type: "abusech", url: FEED_URL, isEnabled: true,
    pollIntervalMinutes: 60, iocCount: 0, status: "active" } as any, T);
  delete process.env.EXSIEM_OFFLINE;
  const row = await feedRow(id);
  ok(hits === before, "EXSIEM_OFFLINE=true makes no outbound request");
  ok(r.ingested === 0 && row.status === "error" && /EXSIEM_OFFLINE/.test(String(row.last_error)),
    "…and the feed says why rather than claiming to be active");
}

console.log("\n=== live: the API key is encrypted at rest and sent on the wire ===");
{
  const KEY = "tif_live_secret_key_9f2b";
  // addFeed applies the SSRF guard at registration, so register with a real
  // public feed URL (never polled here) to exercise the write path.
  const feed = await hub.addFeed(T, { name: "Keyed", type: "abusech",
    url: "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", apiKey: KEY,
    isEnabled: true, pollIntervalMinutes: 60 } as any);
  const raw: any = await db.execute(sql`SELECT api_key FROM threat_intel_feeds WHERE id = ${feed.id}`);
  const stored = String((raw.rows ?? raw)[0].api_key);
  ok(!stored.includes(KEY), "the plaintext key is NOT in the stored column");
  ok(isEncrypted(stored), "the stored value is AES-256-GCM ciphertext");
  ok(decryptField(stored) === KEY, "…and round-trips back to the original key");
  ok(feed.apiKey === KEY, "the returned feed object still exposes the usable key to the caller");

  // The key must actually reach the wire — it never left the database before —
  // and in the header abuse.ch reads. This is an abusech feed, so that is
  // Auth-Key, and there must be no Authorization: Bearer beside it.
  seenAuth = undefined;
  seenAuthKey = undefined;
  await hub.pollFeed({ ...feed, url: FEED_URL } as any, T, DEPS);
  ok(seenAuthKey === KEY, `the key is sent on the wire as Auth-Key, the header abuse.ch authenticates with (got ${seenAuthKey})`);
  ok(seenAuth === undefined, `…and not as Authorization: Bearer, which abuse.ch ignores (got ${seenAuth})`);
}

console.log("\n=== live: a legacy PLAINTEXT key is migrated in place on read ===");
{
  const LEGACY = "legacy_plaintext_key_4c1a";
  const id = await mkFeed(FEED_URL, LEGACY);
  const beforeRow = await feedRow(id);
  ok(String(beforeRow.api_key) === LEGACY, "seeded a legacy plaintext row (as an upgraded install would have)");
  const feeds = await hub.getFeeds(T);
  const afterRow = await feedRow(id);
  ok(isEncrypted(String(afterRow.api_key)), "getFeeds encrypted the legacy key in place");
  ok(decryptField(String(afterRow.api_key)) === LEGACY, "…without changing its value");
  ok(feeds.some((f: any) => f.apiKey === LEGACY), "…and the decrypted key is still returned to callers");
}

server.close();
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
