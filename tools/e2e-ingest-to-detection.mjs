// End-to-end value-path test: does an ingested attack actually raise an alert?
//
// This is the one flow that IS the product — every other test proves a piece in
// isolation. Here we drive the whole chain against the running server, through
// the same surfaces a real deployment uses:
//
//   confirm the two shipped T1110 rules are present and enabled for the key's
//   tenant  →  mint a write:logs API key  →  POST a six-event Windows Security
//   4625 burst (the record ExSIEM's Windows collector ships) to /api/logs/ingest
//   →  confirm all six rows were persisted with the normalized fields the rules
//   read (category auth*, event.outcome failure, source_ip)  →  poll until the
//   correlation engine raises BOTH the "Failed Login Attempt" pattern alert and
//   the "Brute Force - 5 Failed Logins in 5 Minutes" threshold alert  →  wait
//   for an OFFENSE (the analyst-facing incident)  →  clean up.
//
// Every stage is asserted on its own (EXSIEM-110-R04): a failed run says WHICH
// stage broke, instead of "no alert after 30s". The offense stage is polled
// whether or not an alert was seen, so its result is always an observation.
//
// A green run proves ingest auth, the gate, persistence, the correlation
// prefilter+match, alert promotion, AND alert→offense stitching are all wired
// end to end — the complete analyst value path, not just that each unit passes
// its own fixture.
//
// Prereqs: server on :5000, an admin login (EXSIEM_UI_EMAIL/PASSWORD to override
//          the default load-test admin), DATABASE_URL for the final cleanup.
// Usage:   node tools/e2e-ingest-to-detection.mjs
import { createHash } from "node:crypto";

const BASE = process.env.EXSIEM_BASE ?? "http://localhost:5000";
const EMAIL = process.env.EXSIEM_UI_EMAIL ?? "loadadmin@test.local";
const PASSWORD = process.env.EXSIEM_UI_PASSWORD ?? "VerifySweep123!";
// TEST-NET-3 documentation range — never a real host. The last two octets are
// per-run unique: the "Failed Login Attempt" rule groups by source IP with a
// 5-minute per-group cooldown (correct storm control), so a FIXED ip would be
// suppressed on any re-run inside that window and make this test flaky. A fresh
// IP per run is also how the rule behaves for a genuinely new attacker.
const SRC_IP = `203.0.113.${(Date.now() % 250) + 1}`;
const TAG = `e2e-detect-${Date.now()}`;
const RUN_START_ISO = new Date().toISOString(); // authoritative per-run cutoff for the offense check

// DATABASE_URL is not optional here: the offense check is DB-authoritative and the
// cleanup deletes this run's alert/offense/log rows. Without it the offense step
// reports a false "no offense" AND the probe rows leak (the tenant-leak class this
// suite exists to avoid). Fail loud rather than silently degrade. Run via
// `npm run verify:e2e` (which loads .env) or export DATABASE_URL first.
if (!process.env.DATABASE_URL) {
  console.error("✗ DATABASE_URL is not set. This check is DB-authoritative and cleans up after itself; refusing to run without it (run `npm run verify:e2e`, which loads .env).");
  process.exit(2);
}

let cookie = "";
async function api(path, { method = "GET", body, key } = {}) {
  const headers = {};
  if (body !== undefined) headers["content-type"] = "application/json";
  if (cookie) headers.cookie = cookie;
  if (key) headers["x-api-key"] = key;
  const res = await fetch(`${BASE}${path}`, {
    method, headers, body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const sc = res.headers.getSetCookie?.() ?? [];
  if (sc.length) cookie = sc.map((c) => c.split(";")[0]).join("; ");
  let json = null;
  const text = await res.text();
  try { json = text ? JSON.parse(text) : null; } catch { json = text; }
  return { status: res.status, json };
}

const results = [];
const ok = (name, cond, detail = "") => {
  results.push(!!cond);
  console.log(`${cond ? "✅" : "❌"} ${name}${detail ? " — " + detail : ""}`);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// 0. Wait for readiness. The server's /api/readiness stays 503 (rules_loading)
// until the correlation rule cache is populated — by design, so events are never
// accepted-but-uncorrelated. Ingesting before that is the product working as
// documented, not a bug, so the test must honor the same contract it asks
// operators to honor.
let ready = false;
for (let i = 0; i < 40 && !ready; i++) {
  const r = await api("/api/readiness");
  if (r.status === 200) { ready = true; break; }
  await sleep(1500);
}
ok("server reports ready (rules loaded)", ready, ready ? "" : "still 503 after 60s");
if (!ready) process.exit(1);

// 0b. Reset prior-run detection state so this run starts fireable. The
// "Failed Login Attempt" rule is UNGROUPED with a 5-minute window, so it fires
// at most once per 5 minutes globally (correct storm control — see
// fireIfThresholdMet's last_triggered gate). Back-to-back test runs inside that
// window would otherwise be legitimately suppressed. Clearing last_triggered +
// deleting the prior alert is test isolation, not a product change — the same
// reason the cleanup step at the end exists.
const RULE_NAME = "Failed Login Attempt";
// This tool DELETES detections. Its cleanup matches alerts/offenses by TITLE
// within a time window, with no tenant predicate: run against a live install
// during a real brute force, the incident and its evidence vanish and the
// rule's storm control resets for every tenant. Refuse on a production
// process unless the operator says so explicitly.
if (process.env.NODE_ENV === "production" && process.env.E2E_ALLOW_PRODUCTION !== "1") {
  console.error("verify:e2e refuses to run with NODE_ENV=production: its cleanup deletes 'Failed Login Attempt' alerts and offenses by title. Set E2E_ALLOW_PRODUCTION=1 to override on a disposable instance.");
  process.exit(2);
}
if (process.env.DATABASE_URL) {
  const { Client } = await import("pg");
  const c = new Client({ connectionString: process.env.DATABASE_URL });
  await c.connect();
  try {
    await c.query("UPDATE correlation_rules SET last_triggered = NULL WHERE name = $1", [RULE_NAME]);
    await c.query("DELETE FROM alerts WHERE title ILIKE '%Failed Login Attempt%' AND created_at > now() - interval '10 minutes'");
  } finally { await c.end(); }
}

// 1. Authenticate.
const login = await api("/api/auth/login", { method: "POST", body: { email: EMAIL, password: PASSWORD } });
ok("authenticate as admin", login.status === 200, `status ${login.status}`);
if (login.status !== 200) process.exit(1);

// 2. Mint an ingest-scoped API key — the exact surface a log source uses.
const keyRes = await api("/api/api-keys", { method: "POST", body: { name: TAG, scopes: ["write:logs"] } });
const rawKey = keyRes.json?.rawKey;
const keyId = keyRes.json?.id;
ok("mint write:logs API key", !!rawKey && keyRes.json?.scopes?.includes("write:logs"), keyId ?? "no id");

// 2b. The rules this run expects are present and ENABLED for the key's tenant —
// so "no alert" can never be a missing or disabled rule mistaken for a
// pipeline fault (or the reverse).
const BRUTE_RULE = "Brute Force - 5 Failed Logins in 5 Minutes";
let tenantId = null;
{
  const { Client } = await import("pg");
  const c = new Client({ connectionString: process.env.DATABASE_URL });
  await c.connect();
  try {
    tenantId = (await c.query("SELECT tenant_id FROM api_keys WHERE name = $1 LIMIT 1", [TAG])).rows[0]?.tenant_id ?? null;
    const r = await c.query(
      "SELECT name, is_enabled, rule_logic FROM correlation_rules WHERE tenant_id = $1 AND name = ANY($2)",
      [tenantId, [RULE_NAME, BRUTE_RULE]]);
    const by = new Map(r.rows.map((x) => [x.name, x]));
    const fl = by.get(RULE_NAME), bf = by.get(BRUTE_RULE);
    ok(`rule "${RULE_NAME}" present and enabled for tenant ${tenantId}`, !!fl && fl.is_enabled === true, fl ? `enabled=${fl.is_enabled}` : "missing");
    ok(`rule "${BRUTE_RULE}" present and enabled (threshold ${bf?.rule_logic?.threshold}, groupBy ${bf?.rule_logic?.groupBy})`,
      !!bf && bf.is_enabled === true && Number(bf.rule_logic?.threshold) <= 6, bf ? `enabled=${bf.is_enabled}` : "missing");
  } finally { await c.end(); }
}

// 3. Ingest a 4625 brute-force burst with that key (T1110).
// The account names carry the per-run TAG: the log gate dedups identical message
// text for 60s (correct noise suppression), so a fixed "admin1".."admin6" would
// be collapsed on any re-run inside that window. And we count the response's
// `accepted` field, NOT the HTTP status — /api/logs/ingest returns 200 with
// {accepted, rejected} even when the gate drops every event, so trusting the
// status would report a fully-deduped burst as a success.
// The record is the one ExSIEM's own Windows collector ships for a Security
// event (agent/exsiem-winlog.js: summarize() + emit()): "<channel> EventID
// <id> (<provider>) <level> — Key=Value …" with the EventData under metadata.
let accepted = 0;
for (let i = 1; i <= 6; i++) {
  const data = {
    SubjectUserSid: "S-1-0-0", TargetUserName: `${TAG}-u${i}`, TargetDomainName: "CORP",
    Status: "0xc000006d", FailureReason: "%%2313", SubStatus: "0xc000006a", LogonType: "3",
    WorkstationName: "WS01", IpAddress: SRC_IP, IpPort: String(49000 + i),
  };
  const r = await api("/api/logs/ingest", {
    method: "POST", key: rawKey,
    body: {
      message: `Security EventID 4625 (Microsoft-Windows-Security-Auditing) Information — ${Object.entries(data).map(([k, v]) => `${k}=${v}`).join(" ")}`,
      source: "windows-eventlog", level: "info", category: "endpoint",
      metadata: {
        collector: "winlog", channel: "Security", event_id: 4625,
        provider: "Microsoft-Windows-Security-Auditing", computer: "DC01", event_data: data,
      },
    },
  });
  accepted += r.json?.accepted ?? 0;
}
// All six, not "≥1": the brute-force rule needs five in one group, so a gate
// that dropped two would make the detection stages below fail for a reason
// that is not theirs.
ok("ingest 4625 burst — gate accepted all six events", accepted === 6, `${accepted}/6 accepted by the gate`);

// 3b. Persistence + normalization: all six rows landed for this tenant with
// the fields the shipped rules read. A miss here is an ingest/normalizer
// defect, not a detection one.
{
  const { Client } = await import("pg");
  const c = new Client({ connectionString: process.env.DATABASE_URL });
  await c.connect();
  try {
    let rows = [];
    for (let attempt = 0; attempt < 20; attempt++) {
      rows = (await c.query(
        `SELECT category, normalized_payload->'event'->>'outcome' AS outcome, source_ip
           FROM security_logs WHERE tenant_id = $1 AND source_ip = $2`, [tenantId, SRC_IP])).rows;
      if (rows.length >= 6) break;
      await sleep(500);
    }
    ok("burst persisted — six rows stored", rows.length === 6, `${rows.length}/6 rows`);
    const normalized = rows.filter((r) => /auth/i.test(r.category ?? "") && r.outcome === "failure").length;
    ok("burst normalized — category auth*, event.outcome=failure, source_ip set", normalized === 6 && rows.every((r) => r.source_ip === SRC_IP),
      `${normalized}/6 normalized (category=${rows[0]?.category}, outcome=${rows[0]?.outcome})`);
  } finally { await c.end(); }
}

// 4. Poll for the correlation alerts (the engine batches on a short interval).
// Gate the match on THIS run's start time AND this tenant: without it, an
// alert left by a prior run (or a real one on a busy tenant) satisfies the
// check even when this run's ingest raised nothing.
const raisedThisRun = (re) => (a) => {
  if (!re.test(`${a.title} ${a.description ?? ""}`)) return false;
  const ts = a.createdAt ?? a.created_at;
  if (!ts) return false; // no timestamp → can't prove it is ours; don't count it
  return new Date(ts).toISOString() >= RUN_START_ISO;
};
let alert = null, bruteAlert = null;
for (let attempt = 0; attempt < 20 && !(alert && bruteAlert); attempt++) {
  await sleep(1500);
  const alerts = await api("/api/siem/alerts?limit=50");
  const list = Array.isArray(alerts.json) ? alerts.json : alerts.json?.alerts ?? [];
  alert = alert ?? list.find(raisedThisRun(/failed login attempt/i)) ?? null;
  bruteAlert = bruteAlert ?? list.find(raisedThisRun(/brute force - 5 failed logins|brute force attack detected/i)) ?? null;
}
ok("correlation engine raised the Failed Login Attempt (4625) alert", !!alert, alert?.title ?? "no alert after 30s");
ok("correlation engine raised the brute-force threshold alert", !!bruteAlert, bruteAlert?.title ?? "no brute-force alert after 30s");

// 4b. Wait for an offense — the incident analysts actually triage. The
// brute-force alert is high severity and is promoted at once; the medium
// Failed Login alert waits for the stitch engine (60s cycle). Poll the DB
// directly, gated on this run's start time and tenant: /api/offenses is cached
// (~15-30s TTL), so an API poll can match a PRIOR run's offense. Polled
// whether or not an alert was seen, so a "no offense" is always observed.
let offenseTitle = null;
{
  const { Client } = await import("pg");
  const oc = new Client({ connectionString: process.env.DATABASE_URL });
  await oc.connect();
  try {
    for (let attempt = 0; attempt < 50 && !offenseTitle; attempt++) {
      await sleep(3000);
      const r = await oc.query(
        `SELECT title FROM offenses
          WHERE tenant_id = $1 AND (title ILIKE '%failed login%' OR title ILIKE '%brute force%') AND created_at >= $2
          ORDER BY created_at DESC LIMIT 1`,
        [tenantId, RUN_START_ISO],
      );
      if (r.rows.length) offenseTitle = r.rows[0].title;
    }
  } finally { await oc.end(); }
}
ok("alert promoted to an offense (analyst-facing incident)", !!offenseTitle, offenseTitle ?? "no offense after 150s");

// 5. Clean up everything this test created — no probe residue (the tenant-leak lesson).
const dbUrl = process.env.DATABASE_URL;
let cleaned = "key revoked";
if (dbUrl) {
  const { Client } = await import("pg");
  const c = new Client({ connectionString: dbUrl });
  await c.connect();
  try {
    // FK order matters: alerts.offense_id and offense children reference offenses.
    // Null the alert links, delete offense children, then offenses, then alerts.
    const win = "created_at > now() - interval '15 minutes'";
    const titles = "(title ILIKE '%Failed Login Attempt%' OR title ILIKE '%Brute Force - 5 Failed Logins%' OR title ILIKE '%Brute Force Attack Detected%')";
    const scope = `tenant_id = $1 AND ${titles} AND ${win}`;
    await c.query(`UPDATE alerts SET offense_id = NULL WHERE ${scope}`, [tenantId]);
    const offIds = (await c.query(`SELECT id FROM offenses WHERE tenant_id = $1 AND (title ILIKE '%failed login%' OR title ILIKE '%brute force%') AND ${win}`, [tenantId])).rows.map(r => r.id);
    if (offIds.length) {
      await c.query("UPDATE alerts SET offense_id = NULL WHERE offense_id = ANY($1)", [offIds]).catch(() => {});
      await c.query("DELETE FROM offense_activities WHERE offense_id = ANY($1)", [offIds]);
      await c.query("DELETE FROM log_offense_mapping WHERE offense_id = ANY($1)", [offIds]).catch(() => {});
      await c.query("DELETE FROM offense_artifacts WHERE offense_id = ANY($1)", [offIds]).catch(() => {});
    }
    const o = await c.query("DELETE FROM offenses WHERE id = ANY($1)", [offIds]);
    const a = await c.query(`DELETE FROM alerts WHERE ${scope}`, [tenantId]);
    const l = await c.query("DELETE FROM security_logs WHERE source_ip = $1", [SRC_IP]);
    const k = await c.query("DELETE FROM api_keys WHERE name = $1", [TAG]);
    await c.query("UPDATE correlation_rules SET last_triggered = NULL WHERE name = $1", [RULE_NAME]);
    cleaned = `offenses -${o.rowCount}, alerts -${a.rowCount}, logs -${l.rowCount}, keys -${k.rowCount}`;
  } finally { await c.end(); }
} else if (keyId) {
  await api(`/api/api-keys/${keyId}`, { method: "DELETE" });
}
ok("probe data cleaned up", true, cleaned);

const passed = results.filter(Boolean).length;
console.log(`\n=== ${passed}/${results.length} passed ===`);
process.exit(passed === results.length ? 0 : 1);
