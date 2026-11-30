/**
 * Static enforcement: no tenant-blind browser request may reach a tenant-scoped
 * API (Build 50 continued audit, the B50-UI-004…016 family).
 *
 * The audit's finding was not a set of unrelated page bugs — it was one
 * architectural split. ExSIEM's shared transport (`apiRequest`, `apiJson`,
 * `apiUpload`, `apiDownload`, and the default TanStack query function) attaches
 * `X-Selected-Tenant` and drops the cache on a workspace switch. A raw
 * `fetch()`, a `FormData` POST, or a `window.location.href` download does not.
 * The server then resolves the caller's OWN tenant, and the operator gets:
 *
 *   - a false-empty dashboard, alert cluster, or UEBA timeline (their data is
 *     there; they are being shown the default tenant's absence of it);
 *   - an upload or CSV import silently persisted into the default tenant;
 *   - an executive report, forensic export, or MITRE coverage CSV describing
 *     the WRONG organization, downloaded under a success toast.
 *
 * None of those fail loudly, which is why a static gate is the control: a
 * reviewer cannot see a missing header, but this test can.
 *
 * The rule: any client call to `/api/...` must either go through the shared
 * transport, carry `tenantHeaders()` explicitly, or hit an endpoint on the
 * allowlist below (authentication routes, which precede tenant selection).
 *
 * Run: npx tsx tests/client-tenant-transport.test.ts
 */
import { readFileSync, readdirSync, statSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join, relative } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");
const clientSrc = join(root, "client", "src");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap(f => {
    const p = join(dir, f);
    if (statSync(p).isDirectory()) return walk(p);
    return /\.tsx?$/.test(p) ? [p] : [];
  });
}

const files = walk(clientSrc).filter(f => !f.endsWith(join("lib", "queryClient.ts")));

/**
 * Endpoints that legitimately precede or stand outside tenant selection.
 * Authentication happens BEFORE a workspace exists, so these must not be forced
 * through the tenant transport. Keep this list minimal and specific — a new
 * entry is a claim that the endpoint's response cannot depend on req.tenantId.
 */
const TENANT_FREE_ENDPOINTS = [
  "/api/auth/login",
  "/api/auth/logout",
  "/api/auth/register",
  "/api/auth/mfa-login-verify",
  // Passkeys: login/options + login/verify run BEFORE any session exists, so
  // there is no tenant to select; register/options, register/verify and the
  // credential DELETE are session-scoped and the server derives the tenant from
  // the session user, never from a header (server/passkeys.ts).
  "/api/auth/passkeys/login/options",
  "/api/auth/passkeys/login/verify",
  "/api/auth/passkeys/register/options",
  "/api/auth/passkeys/register/verify",
  "/api/auth/passkeys/${id}",
  // The login page's "Sign in with …" buttons. Read BEFORE any session exists;
  // the server picks the organisation from the address (or ?tenant=), never from
  // req.tenantId, and the answer carries no credential (toPublicSsoProvider).
  "/api/auth/sso/providers",
  "/api/login",
];

function isTenantFree(url: string): boolean {
  return TENANT_FREE_ENDPOINTS.some(e => url === e || url.startsWith(e + "?"));
}

// ── 1. Raw fetch() to an /api path must carry tenant context ────────────────
console.log("raw fetch() calls to tenant-scoped APIs:");
{
  const offenders: string[] = [];
  for (const f of files) {
    const src = readFileSync(f, "utf8");
    for (const m of src.matchAll(/(?<![\w.])fetch\(\s*[`"']([^`"']*)/g)) {
      const url = m.group?.[1] ?? m[1];
      if (!url.startsWith("/api")) continue;
      if (isTenantFree(url)) continue;
      // The call text window covers the options object that follows.
      const seg = src.slice(m.index!, m.index! + 500);
      if (/tenantHeaders\s*\(/.test(seg)) continue;
      const line = src.slice(0, m.index!).split("\n").length;
      offenders.push(`${relative(root, f)}:${line} → ${url}`);
    }
  }
  ok(offenders.length === 0,
    `every raw fetch() to /api carries tenantHeaders() or is an auth endpoint${offenders.length ? ` — offenders: ${offenders.join("; ")}` : ""}`);
}

// ── 2. Downloads must not be browser navigations ────────────────────────────
// window.location/window.open cannot attach an application header, so a
// tenant-scoped export performed this way silently downloads the caller's own
// tenant's data (B50-UI-014). Use apiDownload, which fetches through the
// tenant-aware transport and hands the Blob to the browser.
console.log("\ntenant-scoped downloads:");
{
  const offenders: string[] = [];
  for (const f of files) {
    const src = readFileSync(f, "utf8");
    const re = /(?:window\.location\.href\s*=\s*|window\.location\.assign\(\s*|window\.open\(\s*)[`"']([^`"']*)/g;
    for (const m of src.matchAll(re)) {
      const url = m[1];
      if (!url.startsWith("/api")) continue;
      if (isTenantFree(url)) continue;
      const line = src.slice(0, m.index!).split("\n").length;
      offenders.push(`${relative(root, f)}:${line} → ${url}`);
    }
  }
  ok(offenders.length === 0,
    `no tenant-scoped API is downloaded via browser navigation${offenders.length ? ` — offenders: ${offenders.join("; ")} (use apiDownload)` : ""}`);
}

// ── 3. Multipart uploads go through the central helper ──────────────────────
// A FormData body cannot go through apiRequest (it would be JSON-stringified),
// which is exactly why these call sites were hand-rolled and drifted. apiUpload
// preserves the multipart framing AND attaches the tenant from one place.
console.log("\nmultipart uploads:");
{
  const offenders: string[] = [];
  for (const f of files) {
    const src = readFileSync(f, "utf8");
    for (const m of src.matchAll(/(?<![\w.])fetch\(\s*[`"']?([^`"',)]*)/g)) {
      const seg = src.slice(m.index!, m.index! + 500);
      if (!/body:\s*formData/i.test(seg)) continue;
      const line = src.slice(0, m.index!).split("\n").length;
      offenders.push(`${relative(root, f)}:${line}`);
    }
  }
  ok(offenders.length === 0,
    `no raw fetch() sends a FormData body${offenders.length ? ` — offenders: ${offenders.join("; ")} (use apiUpload)` : ""}`);
}

// ── 4. The central helpers exist and actually attach the tenant ─────────────
console.log("\ncentral transport helpers:");
{
  const qc = readFileSync(join(clientSrc, "lib", "queryClient.ts"), "utf8");
  ok(/export async function apiUpload/.test(qc), "apiUpload exists for multipart bodies");
  ok(/export async function apiDownload/.test(qc), "apiDownload exists for tenant-scoped file downloads");

  // Each helper must reach the tenant header, directly or via tenantHeaders().
  for (const fn of ["apiUpload", "apiDownload"]) {
    const start = qc.indexOf(`export async function ${fn}`);
    const body = qc.slice(start, start + 1600);
    ok(/tenantHeaders\s*\(/.test(body), `${fn} attaches the selected-tenant header`);
    ok(/credentials:\s*"include"/.test(body), `${fn} sends credentials`);
  }
  // apiUpload must NOT set Content-Type: the browser has to generate the
  // multipart boundary, and a manual value corrupts the request body.
  const upStart = qc.indexOf("export async function apiUpload");
  const upBody = qc.slice(upStart, upStart + 1600);
  ok(!/["']Content-Type["']\s*:/.test(upBody),
    "apiUpload does not set Content-Type (the browser must supply the multipart boundary)");

  // A workspace switch must DROP cached data, not merely mark it stale —
  // cache keys are request URLs and carry no tenant identity.
  ok(/export function setSelectedTenant[\s\S]{0,1800}?queryClient\.removeQueries\(\{ predicate: \(q\) => String\(q\.queryKey\[0\] \?\? ""\) !== "\/api\/auth\/user" \}\)/.test(qc),
    "switching workspace drops the query cache (no cross-tenant cache reuse) — only the user-scoped auth identity survives");
}

// ── 4. EventSource is a transport too, and it cannot send headers ───────────
// The three sections above police fetch/upload/download. SSE was never covered,
// and it is the one transport that PHYSICALLY cannot carry X-Selected-Tenant:
// `new EventSource(url)` takes a URL and nothing else. The server resolves a
// superadmin request with no selector to the DEFAULT tenant, so a bare stream
// path silently serves Default's data while the shell says another tenant is
// selected — the Threat World Map rendered one customer's live attacks under
// another customer's name (B54-UX-003). Live Logs had already solved this with
// an open-coded `?tenantId`; the map had not, which is exactly what an
// open-coded fix buys you. Every stream client must now either go through
// tenantStreamUrl() or be declared global below, with a reason.
console.log("\nEventSource stream clients:");
{
  /**
   * Streams that carry no tenant-scoped data. A new entry is a claim that the
   * stream's CONTENT cannot depend on req.tenantId, and that it is admin-gated
   * — both were verified against the route handler before being listed here.
   */
  const GLOBAL_STREAMS: Array<{ path: string; why: string }> = [
    { path: "/api/stream/ingest-metrics",
      why: "process/cluster ingest counters (batchLogWriter + getClusterStats), not per-tenant; isAuthenticated + requireAdmin" },
    { path: "/api/system/update/stream",
      why: "self-update build output; gated isAuthenticated + requireSuperAdmin in updateService.ts" },
  ];

  const offenders: string[] = [];
  let streams = 0;
  for (const f of files) {
    const src = readFileSync(f, "utf8");
    for (const m of src.matchAll(/new EventSource\(\s*([^)]*)\)/g)) {
      streams++;
      const arg = m[1];
      // Routed through the shared helper — correct by construction.
      if (/tenantStreamUrl\s*\(/.test(arg)) continue;
      // A declared global stream, named literally at the call site.
      const literal = /[`"']([^`"']*)[`"']/.exec(arg)?.[1] ?? "";
      if (GLOBAL_STREAMS.some(g => literal === g.path)) continue;
      // The URL may legitimately come from a local builder — Live Logs composes
      // level/category/search filters in a useMemo. Follow ONE level of
      // indirection: resolve the referenced local symbol and check what it
      // returns. Deeper than one level is not worth chasing statically; a
      // reviewer would lose the thread there too, and the offender list below
      // says exactly what to look at.
      const ref = /^\s*([A-Za-z_$][\w$]*)\s*\(?\s*\)?\s*$/.exec(arg)?.[1];
      if (ref) {
        const defIdx = src.search(new RegExp(`(?:const|let|function)\\s+${ref}\\b`));
        if (defIdx >= 0 && /tenantStreamUrl\s*\(/.test(src.slice(defIdx, defIdx + 2000))) continue;
      }
      offenders.push(`${relative(root, f)}: new EventSource(${arg.trim().slice(0, 80)})`);
    }
  }
  ok(streams > 0, `found ${streams} EventSource client(s) to check`);
  ok(offenders.length === 0,
    "every EventSource either uses tenantStreamUrl() or is a declared global stream");
  for (const o of offenders) console.log(`      ${o}`);

  // The helper itself must produce a selector the server will honour.
  const qc = readFileSync(join(clientSrc, "lib", "queryClient.ts"), "utf8");
  const start = qc.indexOf("export function tenantStreamUrl");
  ok(start >= 0, "tenantStreamUrl exists");
  const body = qc.slice(start, start + 600);
  ok(/getSelectedTenant\(\)/.test(body), "tenantStreamUrl reads the selected tenant");
  ok(/encodeURIComponent/.test(body), "tenantStreamUrl encodes the selector");
  // A stream URL that already carries filters must not have its query string
  // broken by the selector — Live Logs appends level/category/search first.
  ok(/includes\("\?"\)\s*\?\s*"&"\s*:\s*"\?"/.test(body),
    "tenantStreamUrl appends correctly to a path that already has a query string");
  // No selection means "my own tenant" — it must NOT invent one.
  ok(/if \(!sel\) return path;/.test(body),
    "tenantStreamUrl leaves the path alone when no tenant is selected");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
