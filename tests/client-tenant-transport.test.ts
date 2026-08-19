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
  ok(/export function setSelectedTenant[\s\S]{0,1500}?queryClient\.clear\(\)/.test(qc),
    "switching workspace clears the query cache (no cross-tenant cache reuse)");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
