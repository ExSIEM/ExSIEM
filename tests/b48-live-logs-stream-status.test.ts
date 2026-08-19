/**
 * B48-UI-P1-03 — a Live Logs stream that cannot deliver must SAY so.
 *
 * The Build 48 audit watched a green "LIVE" badge sit over a permanently empty
 * pane in two configurations that structurally cannot deliver:
 *   • the superadmin "all tenants" aggregate view (publishes are keyed by a
 *     real tenant id, so a null-tenant emitter receives nothing), and
 *   • SYSLOG_FAST_LANE deployments, where the batch writer skips live-log
 *     publication entirely.
 * Both now announce themselves with an explicit `status` SSE event at connect
 * time, and a real single-tenant stream announces `live:true`.
 *
 * Also pins the selector-validation invariant added to the tenant middleware:
 * a `?tenantId` that is not a UUID/slug is a 400, not a silently-dead stream.
 *
 * Run: npx tsx tests/b48-live-logs-stream-status.test.ts   (no DB needed)
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));

// A minimal SSE response double: capture everything written to the stream.
function fakeRes() {
  const writes: string[] = [];
  const headers: Record<string, string> = {};
  return {
    writes,
    headers,
    setHeader(k: string, v: string) { headers[k] = v; },
    flushHeaders() {},
    write(chunk: string) { writes.push(chunk); return true; },
    end() {},
    status() { return this; },
    json() { return this; },
    on() {},
    once() {},
    get writableLength() { return 0; },
  } as any;
}

function statusEvents(res: any): any[] {
  const out: any[] = [];
  for (const w of res.writes as string[]) {
    const m = /event: status\ndata: (.*)\n\n/.exec(w);
    if (m) { try { out.push(JSON.parse(m[1])); } catch {} }
  }
  return out;
}

async function main() {
  const bus = await import("../server/liveLogBus");

  // ── 1. Aggregate "all tenants" view announces not-live ──────────────────────
  {
    const res = fakeRes();
    const un = bus.subscribeLiveLogs(null as any, res, {}, undefined);
    const st = statusEvents(res);
    ok(st.length === 1 && st[0].live === false, "all-tenants stream announces a not-live status event");
    ok(st[0]?.reason === "all_tenants", "…with reason all_tenants");
    ok(typeof st[0]?.message === "string" && st[0].message.length > 0, "…and an operator-facing message");
    if (typeof un === "function") un();
  }

  // ── 2. FAST_LANE deployment announces not-live for a real tenant ────────────
  {
    const prev = process.env.SYSLOG_FAST_LANE;
    process.env.SYSLOG_FAST_LANE = "true";
    const res = fakeRes();
    const un = bus.subscribeLiveLogs("audit-tenant-b", res, {}, undefined);
    const st = statusEvents(res);
    ok(st.length === 1 && st[0].live === false, "a FAST_LANE stream announces not-live even for a specific tenant");
    ok(st[0]?.reason === "fast_lane", "…with reason fast_lane");
    if (typeof un === "function") un();
    if (prev === undefined) delete process.env.SYSLOG_FAST_LANE; else process.env.SYSLOG_FAST_LANE = prev;
  }

  // ── 3. A real single-tenant stream announces live ──────────────────────────
  {
    const prev = process.env.SYSLOG_FAST_LANE;
    delete process.env.SYSLOG_FAST_LANE;
    const res = fakeRes();
    const un = bus.subscribeLiveLogs("audit-tenant-b", res, {}, undefined);
    const st = statusEvents(res);
    ok(st.length === 1 && st[0].live === true, "a normal single-tenant stream announces live:true");
    ok(res.headers["Content-Type"] === "text/event-stream", "…and sets the SSE content type");
    if (typeof un === "function") un();
    if (prev !== undefined) process.env.SYSLOG_FAST_LANE = prev;
  }

  // ── 4. Selector validation in the tenant middleware ────────────────────────
  {
    const sec = readFileSync(join(here, "..", "server", "security.ts"), "utf8");
    const code = sec.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
    ok(/if \(sel && !\/\^\[A-Za-z0-9\]\[A-Za-z0-9_-\]\{0,63\}\$\/\.test\(sel\)\) \{[\s\S]{0,120}?res\.status\(400\)/.test(code),
      "an out-of-alphabet ?tenantId selector is rejected 400 before it becomes req.tenantId");
  }

  // ── 5. Client renders the not-live notice instead of a bare LIVE badge ─────
  {
    const page = readFileSync(join(here, "..", "client", "src", "pages", "live-logs.tsx"), "utf8");
    ok(/addEventListener\("status"/.test(page), "the page listens for the server's status event");
    ok(/setStreamNotice/.test(page), "…and records a stream notice from it");
    ok(/isConnected && !streamNotice &&[\s\S]{0,200}?LIVE/.test(page),
      "the green LIVE badge is shown only when the stream can actually deliver");
    ok(/data-testid="live-stream-notice"/.test(page), "…and a visible banner carries the server's explanation");
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
  console.log("ALL PASS");
}

main().catch((err) => { console.error(err); process.exit(1); });
