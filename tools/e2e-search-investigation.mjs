// End-to-end investigation path: can an analyst FIND an ingested event?
//
// Detection (tools/e2e-ingest-to-detection.mjs) proves the AUTOMATIC path —
// ingest raises an alert/offense on its own. This proves the MANUAL path an
// analyst uses to investigate: ingest a uniquely-tagged event, then find it
// through the real search API (/api/logs/ai-search, which the log-search UI
// posts to), and confirm the returned row is the one we ingested.
//
// A green run proves ingest auth + persistence + search indexing + tenant-scoped
// retrieval are wired end to end — the failure modes here (indexing lag, the gate
// rewriting the message, tenant scoping dropping the row) are invisible to unit
// tests. Self-cleaning: the tagged event and the key are deleted afterwards.
//
// Prereqs: server on :5000, an admin login (EXSIEM_UI_EMAIL/PASSWORD override),
//          DATABASE_URL for the authoritative check + cleanup.
// Usage:   node tools/e2e-search-investigation.mjs

const BASE = process.env.EXSIEM_BASE ?? "http://localhost:5000";
const EMAIL = process.env.EXSIEM_UI_EMAIL ?? "loadadmin@test.local";
const PASSWORD = process.env.EXSIEM_UI_PASSWORD ?? "VerifySweep123!";
// A high-entropy marker that appears in NO other log, so a hit is unambiguously
// ours and cleanup can target it exactly.
const MARKER = `exsiemprobe${Date.now().toString(36)}${Math.floor((Date.now() * 7) % 1e6)}`;
const TAG = `e2e-search-${Date.now()}`;

// DATABASE_URL is not optional: the persistence check is DB-authoritative and the
// cleanup deletes the marked security_logs rows. Without it the persist step
// reports a false "not in DB" AND the ingested rows leak. Fail loud rather than
// silently degrade. Run via `npm run verify:search` (which loads .env) or export
// DATABASE_URL first.
if (!process.env.DATABASE_URL) {
  console.error("✗ DATABASE_URL is not set. This check is DB-authoritative and cleans up after itself; refusing to run without it (run `npm run verify:search`, which loads .env).");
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
    redirect: "follow",
  });
  const sc = res.headers.getSetCookie?.() ?? [];
  if (sc.length) cookie = sc.map((c) => c.split(";")[0]).join("; ");
  let json = null;
  const text = await res.text();
  try { json = text ? JSON.parse(text) : null; } catch { json = text; }
  return { status: res.status, json };
}
const results = [];
const ok = (name, cond, detail = "") => { results.push(!!cond); console.log(`${cond ? "✅" : "❌"} ${name}${detail ? " — " + detail : ""}`); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// 1. Authenticate.
const login = await api("/api/auth/login", { method: "POST", body: { email: EMAIL, password: PASSWORD } });
ok("authenticate as admin", login.status === 200, `status ${login.status}`);
if (login.status !== 200) process.exit(1);

// 2. Mint an ingest key and ingest one uniquely-marked event.
const keyRes = await api("/api/api-keys", { method: "POST", body: { name: TAG, scopes: ["write:logs"] } });
const rawKey = keyRes.json?.rawKey;
ok("mint write:logs API key", !!rawKey, keyRes.json?.id ?? "no id");

const ing = await api("/api/logs/ingest", {
  method: "POST", key: rawKey,
  body: { message: `suspicious login anomaly marker ${MARKER} from an unrecognized workstation`, source: "custom-app", severity: "warning" },
});
ok("ingest the marked event (gate accepted)", (ing.json?.accepted ?? 0) >= 1, `accepted ${ing.json?.accepted ?? 0}`);

// 3. Authoritative persistence check (DB), so a search miss is unambiguously a
// search-path fault, not a lost write.
let persisted = false;
if (process.env.DATABASE_URL) {
  const { Client } = await import("pg");
  const c = new Client({ connectionString: process.env.DATABASE_URL });
  await c.connect();
  try {
    // Poll for ~30s, matching the search window below rather than being stricter
    // than it: a single low-priority event is written to security_logs on the
    // batch writer's cadence, and a 10s ceiling intermittently expired before the
    // row landed — reporting a "lost write" that the search step then found.
    for (let i = 0; i < 30 && !persisted; i++) {
      await sleep(1000);
      const r = await c.query("SELECT 1 FROM security_logs WHERE message LIKE $1 LIMIT 1", [`%${MARKER}%`]);
      persisted = r.rows.length > 0;
    }
  } finally { await c.end(); }
}
ok("event persisted to security_logs", persisted, persisted ? "" : "not in DB after 30s");

// 4. Find it through the analyst search API (what the log-search UI posts to).
let found = null;
for (let attempt = 0; attempt < 15 && !found; attempt++) {
  const s = await api("/api/logs/ai-search", { method: "POST", body: { query: MARKER } });
  const rows = s.json?.logs ?? s.json?.rows ?? [];
  found = Array.isArray(rows) ? rows.find((r) => (r.message ?? "").includes(MARKER)) : null;
  if (!found) await sleep(2000);
}
ok("search API returns the ingested event", !!found, found ? `matched in "${(found.message ?? "").slice(0, 50)}…"` : "not found after 30s");

// 5. Clean up — no residue.
let cleaned = "key revoked";
if (process.env.DATABASE_URL) {
  const { Client } = await import("pg");
  const c = new Client({ connectionString: process.env.DATABASE_URL });
  await c.connect();
  try {
    const l = await c.query("DELETE FROM security_logs WHERE message LIKE $1", [`%${MARKER}%`]);
    const k = await c.query("DELETE FROM api_keys WHERE name = $1", [TAG]);
    cleaned = `logs -${l.rowCount}, keys -${k.rowCount}`;
  } finally { await c.end(); }
}
ok("probe data cleaned up", true, cleaned);

const passed = results.filter(Boolean).length;
console.log(`\n=== ${passed}/${results.length} passed ===`);
process.exit(passed === results.length ? 0 : 1);
