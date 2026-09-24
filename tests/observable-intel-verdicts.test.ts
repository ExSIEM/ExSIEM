/**
 * A case's observables carry a threat-intel verdict, and the verdict knows
 * the tenant's own feeds.
 *
 * WHAT THIS REPRODUCES, TWO HALVES.
 *
 *  1. server/iocEnrichmentService.ts answers "is this indicator known bad?"
 *     from VirusTotal and AbuseIPDB when keys are configured and from a
 *     local heuristic (scan activity in this tenant's logs) when they are
 *     not. It never consulted ioc_entries — the indicators the tenant's OWN
 *     threat-intel feeds ingested, the reason those feeds exist. So an
 *     address on a subscribed feed was reported clean by the enrichment
 *     route on any install without external keys, and merely "as the feed
 *     says" on the rest.
 *
 *  2. The Observables panel on a case or offense listed every address, hash
 *     and domain as a chip that pivots to Log Search, and said nothing about
 *     whether any of them was known bad. The question sat one page away.
 *
 * WHAT IT IS NOW. Enrichment matches the tenant's active ioc_entries first
 * and merges the hit into the verdict — malicious for medium and above,
 * confidence by threat level, the feed named as a source, the feed's tags
 * kept — under either branch. The panel posts its observables once through
 * POST /api/ioc/enrich/batch (client/src/lib/observableIntel.ts builds the
 * body: the kinds the service understands, deduplicated, capped at the
 * route's fifty) and marks a malicious chip "known bad · N sources" with the
 * sources in its tooltip, "checking…" while a verdict is pending.
 *
 * HOW IT IS CHECKED. Sections 1-2 drive the REAL batch route over HTTP with
 * the body the panel builds, against seeded feed rows: this tenant's feed
 * hit is malicious and names the feed; another tenant's identical indicator
 * does not leak; an unknown indicator is not malicious; an inactive feed row
 * is not a hit; a private address keeps its private tag. Section 3 pins the
 * panel to the helper and the helper's shape.
 *
 * Run: DATABASE_URL=… npx tsx tests/observable-intel-verdicts.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID, randomInt } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripComments } from "./_strip-comments";
import { intelBatchBody, verdictBadge, INTEL_BATCH_URL, INTEL_MAX } from "../client/src/lib/observableIntel";
import { extractObservables } from "../client/src/lib/observables";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real route against a real database.");
  process.exit(1);
}
if (process.env.VIRUSTOTAL_API_KEY || process.env.ABUSEIPDB_API_KEY) {
  console.error("VIRUSTOTAL_API_KEY / ABUSEIPDB_API_KEY must be unset — this gate proves the feed match on the no-keys branch.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;

const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const tenantB = randomUUID();
const analystA = randomUUID();
// Unique per run: enrichment caches per (tenant, indicator) in-process for an hour.
const badIp = `203.0.113.${randomInt(1, 254)}`;
const foreignIp = `198.51.100.${randomInt(1, 254)}`;
const inactiveIp = `192.0.2.${randomInt(1, 254)}`;
const unknownIp = `100.64.${randomInt(1, 254)}.${randomInt(1, 254)}`;
const badDomain = `c2-${S}.example.net`;

async function cleanup() {
  try {
    await pool.query(`DELETE FROM ioc_entries WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM users WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM tenants WHERE id IN ($1,$2)`, [tenantA, tenantB]);
  } catch { /* best effort */ }
}

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `intel-A-${S}`, `a-${S}@example.test`, tenantB, `intel-B-${S}`, `b-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA]);
    const ioc = (tenant: string, type: string, value: string, level: string, source: string, active = true, tags: string[] = []) =>
      pool.query(
        `INSERT INTO ioc_entries (id, tenant_id, type, value, threat_level, source, is_active, tags, confidence)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,80)`,
        [randomUUID(), tenant, type, value, level, source, active, tags]);
    await ioc(tenantA, "IP", badIp, "critical", `Feed Alpha ${S}`, true, ["c2", "botnet"]);
    await ioc(tenantA, "Domain", badDomain, "high", `Feed Alpha ${S}`);
    await ioc(tenantA, "IP", inactiveIp, "critical", `Feed Alpha ${S}`, false);
    await ioc(tenantB, "IP", foreignIp, "critical", `Feed Bravo ${S}`);

    SESSION = { nativeUserId: analystA, loginAt: Date.now() };
    const post = async (body: unknown) => {
      const res = await fetch(`http://127.0.0.1:${port}${INTEL_BATCH_URL}`, {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
      });
      const text = await res.text();
      let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    };

    console.log("\n=== 1. the body the panel builds, driven through the real batch route ===");
    const observables = extractObservables(
      `Beaconing to ${badIp} and ${badDomain}; also ${foreignIp}, ${inactiveIp}, ${unknownIp}, 10.0.0.5, ${badIp} again, owner@corp.example, CVE-2024-3094`);
    const body = intelBatchBody(observables);
    {
      ok(body.indicators.includes(badIp) && body.indicators.includes(badDomain), "the body carries the record's addresses and domains");
      ok(!body.indicators.some((v) => v.includes("@")) && !body.indicators.some((v) => /^CVE-/i.test(v)),
        "…and not the kinds the service cannot judge (mailboxes, CVEs)");
      ok(body.indicators.filter((v) => v === badIp).length === 1, "…each once, however often the record repeats it");
      const r = await post(body);
      ok(r.status === 200 && r.body && typeof r.body === "object", `POST ${INTEL_BATCH_URL} answers  [${r.status}]`);
      const v = r.body as Record<string, any>;
      ok(v[badIp]?.malicious === true, `this tenant's feed hit is malicious  [${JSON.stringify(v[badIp])?.slice(0, 120)}]`);
      ok(Array.isArray(v[badIp]?.sources) && v[badIp].sources.some((s: string) => s.includes(`Feed Alpha ${S}`)),
        "…and names the feed as a source");
      ok((v[badIp]?.tags ?? []).includes("c2") && (v[badIp]?.tags ?? []).includes("critical"), "…keeping the feed's tags and its threat level");
      ok((v[badIp]?.confidence ?? 0) >= 90, `…with confidence from the threat level  [${v[badIp]?.confidence}]`);
      ok(v[badDomain]?.malicious === true, "a domain on the feed is a hit too");
      ok(v[foreignIp]?.malicious !== true && !(v[foreignIp]?.sources ?? []).some((s: string) => s.includes("Feed Bravo")),
        "another tenant's indicator does NOT leak — not malicious here, feed not named");
      ok(v[inactiveIp]?.malicious !== true, "an inactive feed row is not a hit");
      ok(v[unknownIp]?.malicious !== true, "an indicator on no feed is not malicious");
      ok((v["10.0.0.5"]?.tags ?? []).some((t: string) => /private/.test(t)), "a private address keeps its private tag");
    }

    console.log("\n=== 2. the helper's other rules ===");
    {
      const many = Array.from({ length: INTEL_MAX + 20 }, (_, i) => ({ kind: "ip" as const, label: "IP", value: `203.0.113.${(i % 200) + 1}` }));
      ok(intelBatchBody(many as any).indicators.length <= INTEL_MAX, `the body is capped at the route's ${INTEL_MAX}`);
      ok(intelBatchBody([]).indicators.length === 0, "a record with nothing to judge sends nothing");
      ok(verdictBadge(null) === null && verdictBadge(undefined) === null, "no verdict, no badge");
      ok(verdictBadge({ pending: true, malicious: false, sources: [] } as any)?.tone === "pending", "a pending verdict is 'checking…'");
      const bad = verdictBadge({ malicious: true, sources: ["Feed Alpha", "VirusTotal"], confidence: 95, tags: ["c2"] } as any);
      ok(bad?.tone === "bad" && /known bad/.test(bad.text) && /2 sources/.test(bad.text), `a malicious verdict is 'known bad · N sources'  [${bad?.text}]`);
      ok(verdictBadge({ malicious: false, sources: ["Local Heuristic"], confidence: 0, tags: [] } as any) === null, "a clean verdict adds nothing to the chip");
    }

    console.log("\n=== 3. the panel and the service are bound to that contract ===");
    {
      const comp = stripComments(read("client/src/components/ObservablePivots.tsx"));
      ok(/apiJson<[^>]+>\(INTEL_BATCH_URL, "POST", intelBatchBody\(observables\)\)/.test(comp), "the panel posts the body the helper builds to the route this gate drove");
      ok(/enabled: intelBody\.indicators\.length > 0/.test(comp), "…only when there is something to judge");
      ok(/data-testid=\{`observable-verdict-\$\{o\.kind\}`\}/.test(comp), "a chip carries its verdict badge");
      ok(/const verdict = verdicts\?\.\[o\.value\] \?\? null;\s*const badge = verdictBadge\(verdict\);/.test(comp), "…from the verdict for that value");
      ok(/refetchInterval: \(q\) => \(hasPending\(q\.state\.data\) \? 4000 : false\)/.test(comp), "…and asks again while any verdict is pending");
      const svc = stripComments(read("server/iocEnrichmentService.ts"));
      ok(/async function localFeedMatch\(/.test(svc) && /FROM ioc_entries/.test(svc) && /is_active = true/.test(svc) && /tenant_id = \$\{tenantId\}/.test(svc),
        "enrichment consults the tenant's ACTIVE feed rows, tenant-scoped");
      ok(/const feed = tenantId \? await localFeedMatch\(indicator, tenantId\) : null;\s*if \(type === 'ip' && isPrivateIp\(indicator\) && !feed\) \{/.test(svc),
        "…for every indicator with a tenant, BEFORE the private-address shortcut — a feed that lists an internal host is a verdict");
      ok(/if \(feed\) \{\s*merged\.malicious = merged\.malicious \|\| feed\.malicious;/.test(svc), "…and a feed hit is OR-ed into the verdict, under either branch");
      const readme = read("README.md");
      ok(/known bad/.test(readme) && /Observables/.test(readme), "README says so");
    }
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  observable-intel-verdicts: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
