// End-to-end value-path test: does an ingested attack actually raise an alert?
//
// This is the one flow that IS the product — every other test proves a piece in
// isolation. Here we drive the whole chain against the running server, through
// the same surfaces a real deployment uses:
//
//   mint a write:logs API key  →  POST a Windows 4625 brute-force burst to
//   /api/logs/ingest with that key  →  poll until the correlation engine raises
//   the "Failed Login Attempt" (T1110) alert  →  wait for the alert-stitching
//   engine to promote it into an OFFENSE (the analyst-facing incident)  →
//   clean up (events, alert, offense, key).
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

// 3. Ingest a 4625 brute-force burst with that key (T1110).
// The account names carry the per-run TAG: the log gate dedups identical message
// text for 60s (correct noise suppression), so a fixed "admin1".."admin6" would
// be collapsed on any re-run inside that window. And we count the response's
// `accepted` field, NOT the HTTP status — /api/logs/ingest returns 200 with
// {accepted, rejected} even when the gate drops every event, so trusting the
// status would report a fully-deduped burst as a success.
let accepted = 0;
for (let i = 1; i <= 6; i++) {
  const r = await api("/api/logs/ingest", {
    method: "POST", key: rawKey,
    body: {
      message: `4625 An account failed to log on. Account Name: ${TAG}-u${i} Source Network Address: ${SRC_IP} Logon Type: 3 Failure Reason: Unknown user name or bad password`,
      source: "DC01", source_ip: SRC_IP, severity: "warning",
    },
  });
  accepted += r.json?.accepted ?? 0;
}
ok("ingest 4625 burst — gate accepted the events", accepted >= 1, `${accepted}/6 accepted by the gate`);

// 4. Poll for the correlation alert (the engine batches on a short interval).
// Gate the match on THIS run's start time: without it, a failed-login alert left
// by a prior run (or a real one on a busy tenant) satisfies the check even when
// this run's ingest raised nothing — the offense step is already run-gated, so
// the ungated alert check produced a false "alert ✅ / offense ❌" split that read
// like a promotion regression when the truth was that no alert fired at all.
const raisedThisRun = (a) => {
  if (!/failed login|4625|brute/i.test(`${a.title} ${a.description}`)) return false;
  const ts = a.createdAt ?? a.created_at;
  if (!ts) return false; // no timestamp → can't prove it is ours; don't count it
  return new Date(ts).toISOString() >= RUN_START_ISO;
};
let alert = null;
for (let attempt = 0; attempt < 20 && !alert; attempt++) {
  await sleep(1500);
  const alerts = await api("/api/siem/alerts?limit=25");
  const list = Array.isArray(alerts.json) ? alerts.json : alerts.json?.alerts ?? [];
  alert = list.find(raisedThisRun);
}
ok("correlation engine raised the brute-force detection", !!alert, alert?.title ?? "no alert after 30s");

// 4b. Wait for the alert-stitching engine (60s cycle) to promote the alert into
// an offense — the incident analysts actually triage. A lone medium alert is
// promoted by the stitch engine (immediate promotion is reserved for
// critical/high); observed ~30s. Poll the DB directly, gated on this run's start
// time: /api/offenses is cached (~15-30s TTL), so an API poll can match a PRIOR
// run's offense and pass on the wrong row — masking a real regression and
// leaving this run's offense for a later cleanup. The DB is authoritative and
// the created_at cutoff makes the check strictly per-run.
let offenseTitle = null;
if (alert && process.env.DATABASE_URL) {
  const { Client } = await import("pg");
  const oc = new Client({ connectionString: process.env.DATABASE_URL });
  await oc.connect();
  try {
    // The stitch engine runs on a 60s cycle (STITCH_CYCLE_MS), so a medium alert
    // raised just after a cycle waits ~60s for the next one, plus promotion work.
    // Poll for ~150s (two-and-a-half cycles) so worst-case cycle alignment is
    // covered — a 90s window intermittently expired ~5s before the offense landed
    // and reported a false "no offense" on a promotion that then completed.
    for (let attempt = 0; attempt < 50 && !offenseTitle; attempt++) {
      await sleep(3000);
      const r = await oc.query(
        "SELECT title FROM offenses WHERE title ILIKE '%failed login%' AND created_at >= $1 ORDER BY created_at DESC LIMIT 1",
        [RUN_START_ISO],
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
    await c.query(`UPDATE alerts SET offense_id = NULL WHERE title ILIKE '%Failed Login Attempt%' AND ${win}`);
    const offIds = (await c.query(`SELECT id FROM offenses WHERE title ILIKE '%failed login%' AND ${win}`)).rows.map(r => r.id);
    if (offIds.length) {
      await c.query("DELETE FROM offense_activities WHERE offense_id = ANY($1)", [offIds]);
      await c.query("DELETE FROM log_offense_mapping WHERE offense_id = ANY($1)", [offIds]).catch(() => {});
      await c.query("DELETE FROM offense_artifacts WHERE offense_id = ANY($1)", [offIds]).catch(() => {});
    }
    const o = await c.query(`DELETE FROM offenses WHERE title ILIKE '%failed login%' AND ${win}`);
    const a = await c.query(`DELETE FROM alerts WHERE title ILIKE '%Failed Login Attempt%' AND ${win}`);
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
