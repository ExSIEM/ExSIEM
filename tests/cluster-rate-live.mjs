/**
 * LIVE cluster verification — run against a real multi-worker ExSIEM.
 *
 * Everything the unit gate proves about fleet aggregation and cluster rate
 * limiting is proven against models and source invariants; none of it exercises
 * a real cluster.fork() IPC chain. This does. It found nothing on first run —
 * but it is the only artifact that CAN find a wiring mistake (an unstarted
 * timer, an unregistered message type, a worker that never reports), every one
 * of which would silently restore per-worker behaviour while all 1,500+ static
 * assertions stayed green.
 *
 * What it asserts, against a server started with CLUSTER_WORKERS >= 2,
 * NODE_ENV=production and METRICS_ENABLED=true:
 *
 *   1. /metrics reports the NODE on every scrape: exsiem_cluster_workers
 *      matches the expected worker count no matter which worker answers, and
 *      no series ever renders NaN.
 *   2. A per-key API rate limit is enforced by the FLEET. A fresh key's first
 *      burst is bounded by workers x limit (the documented cold-start); after
 *      one sync round-trip the fleet total gates everything — the phase-2
 *      burst must be rejected almost entirely. Per-worker enforcement would
 *      admit another ~limit per worker here, which is exactly the 8x bug.
 *   3. A key with NO limit is never throttled by accident.
 *
 * First verified live 2026-08-01 on a 3-worker production-mode cluster:
 * phase 1 admitted 60/60 (cold start, bound 90), phase 2 admitted 0/60.
 *
 * Usage: node tests/cluster-rate-live.mjs <base-url> <workers> [email] [password]
 *   e.g. node tests/cluster-rate-live.mjs http://127.0.0.1:5230 3
 *
 * Not part of the unit CI job — it needs a booted multi-worker server and a
 * database. Refuses to conclude anything when workers < 2.
 *
 * #StumpIndustriesLLC;)
 */
import http from 'http';

const BASE = process.argv[2] || 'http://127.0.0.1:5230';
const EXPECT_WORKERS = parseInt(process.argv[3] || '0', 10);
const EMAIL = process.argv[4] || 'firstuser@local.test';
const PASS = process.argv[5] || 'FirstUser1234!';

let pass = 0, fail = 0; const fails = [];
const ok = (c, m) => { if (c) { pass++; console.log(`  ✓ ${m}`); } else { fail++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

// Fresh connection per request, so the kernel spreads them across workers —
// keep-alive would pin everything to one worker and prove nothing.
function req(method, path, { headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const r = http.request(BASE + path, { method, headers: { ...headers, Connection: 'close' } }, (res) => {
      let d = ''; res.on('data', (c) => d += c); res.on('end', () => resolve({ status: res.statusCode, body: d, headers: res.headers }));
    });
    r.on('error', reject); r.setTimeout(10000, () => r.destroy(new Error('timeout')));
    if (body) r.write(body); r.end();
  });
}

console.log(`\nlive cluster check against ${BASE} (expecting ${EXPECT_WORKERS || '>=2'} workers)\n`);

console.log('=== /metrics is node-wide from every worker ===');
{
  const seen = new Set(); let nan = 0;
  for (let i = 0; i < 6; i++) {
    const m = await req('GET', '/metrics');
    if (m.status !== 200) { ok(false, `/metrics is enabled (got ${m.status}; start with METRICS_ENABLED=true)`); break; }
    const w = m.body.match(/^exsiem_cluster_workers (\d+)$/m);
    seen.add(w ? w[1] : 'missing');
    if (/\bNaN\b|undefined/.test(m.body)) nan++;
  }
  if (seen.size > 0) {
    const workers = parseInt([...seen][0], 10);
    ok(seen.size === 1, `every scrape agrees on the worker count (${[...seen].join(', ')})`);
    if (EXPECT_WORKERS > 0) ok(workers === EXPECT_WORKERS, `…and it is ${EXPECT_WORKERS} (got ${workers})`);
    ok(nan === 0, 'no scrape rendered NaN/undefined in any series');
    if (workers < 2) {
      console.log(`\n  ⊘ only ${workers} worker(s) reporting — the fleet-enforcement phases below need >= 2.`);
      console.log('    Start the server with CLUSTER_WORKERS=3 NODE_ENV=production to run them.\n');
      report(); process.exit(fail ? 1 : 0);
    }
  }
}

console.log('\n=== a per-key limit is enforced by the fleet, not per worker ===');
const login = await req('POST', '/api/auth/login', { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: EMAIL, password: PASS }) });
if (login.status !== 200) { ok(false, `login as ${EMAIL} (got ${login.status})`); report(); process.exit(1); }
const cookie = (login.headers['set-cookie'] || [''])[0].split(';')[0];

const LIMIT = 30;
const mk = await req('POST', '/api/api-keys', {
  headers: { 'Content-Type': 'application/json', cookie },
  body: JSON.stringify({ name: `rate-live-${Date.now()}`, rateLimitPerMin: LIMIT }),
});
const key = JSON.parse(mk.body || '{}');
ok(mk.status === 201 && !!key.rawKey, `created a key with rateLimitPerMin=${LIMIT}`);

async function burst(n) {
  const rs = await Promise.all(Array.from({ length: n }, () =>
    req('GET', '/api/agent-version', { headers: { 'x-api-key': key.rawKey } }).catch(() => ({ status: 0 }))));
  const out = { ok: 0, limited: 0, other: 0 };
  for (const r of rs) { if (r.status === 429) out.limited++; else if (r.status > 0 && r.status < 400) out.ok++; else out.other++; }
  return out;
}

{
  const metricsWorkers = EXPECT_WORKERS || 8;
  const p1 = await burst(60);
  // Cold start: a brand-new key has no cluster history, so each worker admits
  // against the full limit until the first snapshot. Bounded, and documented in
  // clusterRateLimiter.ts — but it must never exceed workers x limit.
  ok(p1.ok + p1.limited === 60 && p1.other === 0, `phase 1: all 60 requests answered (${JSON.stringify(p1)})`);
  ok(p1.ok <= metricsWorkers * LIMIT, `phase 1 admits at most workers x limit (${p1.ok} <= ${metricsWorkers * LIMIT})`);

  await new Promise((r) => setTimeout(r, 3500)); // > two sync round-trips

  const p2 = await burst(60);
  // THE assertion. The fleet has spent >= LIMIT this window; a cluster-enforced
  // limiter rejects nearly everything, while per-worker enforcement would admit
  // up to another LIMIT on every worker whose private counter is still short.
  ok(p2.ok <= 5, `phase 2 after sync: fleet total gates every worker (${p2.ok}/60 admitted — per-worker would admit ~${LIMIT} more)`);
  ok(p2.limited >= 55, `…as explicit 429s (${p2.limited})`);
}

console.log('\n=== a key with no limit is never throttled by accident ===');
{
  const mk2 = await req('POST', '/api/api-keys', {
    headers: { 'Content-Type': 'application/json', cookie },
    body: JSON.stringify({ name: `rate-live-nolimit-${Date.now()}` }),
  });
  const key2 = JSON.parse(mk2.body || '{}');
  const rs = await Promise.all(Array.from({ length: 80 }, () =>
    req('GET', '/api/agent-version', { headers: { 'x-api-key': key2.rawKey } }).catch(() => ({ status: 0 }))));
  const limited = rs.filter((r) => r.status === 429).length;
  ok(limited === 0, `80 rapid requests on an unlimited key: zero 429s (${limited})`);
}

function report() {
  console.log(`\n${pass} passed, ${fail} failed`);
  if (fail) console.log('\nFailures:\n  - ' + fails.join('\n  - '));
}
report();
process.exit(fail ? 1 : 0);
