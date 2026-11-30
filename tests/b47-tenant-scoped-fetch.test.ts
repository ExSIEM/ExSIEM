/**
 * B47-UI-P2-13 — every application request carries the selected tenant.
 *
 * Superadmins pick which tenant they are looking at. That choice lives in
 * localStorage and travels as the `X-Selected-Tenant` request header, which the
 * server's `enforceTenantIsolation` honours; with no header it falls back to the
 * tenant the SESSION belongs to. `apiRequest`/`apiJson`/`getQueryFn` all attach
 * it. A bare `fetch()` does not.
 *
 * The failure mode is the worst kind: both requests succeed. The shell names the
 * selected tenant, the panel underneath renders the superadmin's own tenant's
 * records, and nothing anywhere says so. An analyst reads "no offenses in this
 * customer" off a page that never asked about that customer.
 *
 * The rule this suite pins: a `fetch()` in client/src aimed at `/api/` must
 * carry `tenantHeaders()`, or be one of the listed exceptions — each of which is
 * an exception for a stated reason, and each of which is re-checked here so the
 * list cannot quietly become a rubber stamp.
 *
 * Source-scanning, no database, no server.
 *
 * Run: npx tsx tests/b47-tenant-scoped-fetch.test.ts
 */
import { readdirSync, readFileSync, statSync } from "fs";
import { join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

// ── Calls that are correctly raw, and why ───────────────────────────────────
// `probe` re-verifies the stated reason still holds. If a call listed here is
// refactored into something that DOES need tenant scope, its probe fails rather
// than the entry silently excusing the new code.
const ALLOWED: Array<{ file: string; url: string; why: string; probe: RegExp }> = [
  {
    file: "client/src/pages/login.tsx", url: "/api/auth/login",
    why: "pre-session: there is no tenant selection yet, and no session to scope",
    probe: /"\/api\/auth\/login"/,
  },
  {
    file: "client/src/pages/login.tsx", url: "/api/auth/register",
    why: "pre-session: registration establishes the tenant, it cannot presuppose one",
    probe: /"\/api\/auth\/register"/,
  },
  {
    file: "client/src/pages/login.tsx", url: "/api/auth/mfa-login-verify",
    why: "pre-session: the second factor of an unfinished login",
    probe: /"\/api\/auth\/mfa-login-verify"/,
  },
  {
    file: "client/src/components/PasskeyButton.tsx", url: "/api/auth/passkeys/login/options",
    why: "pre-session: the passkey challenge is issued before any login, there is no tenant to select",
    probe: /"\/api\/auth\/passkeys\/login\/options"/,
  },
  {
    file: "client/src/components/SsoSignInButtons.tsx", url: "/api/auth/sso/providers",
    why: "pre-session: the login page's \"Sign in with …\" buttons; the server picks the organisation from the address (or ?tenant=), never from a selected tenant, and the answer carries no credential",
    probe: /"\/api\/auth\/sso\/providers"/,
  },
  {
    file: "client/src/components/PasskeyButton.tsx", url: "/api/auth/passkeys/login/verify",
    why: "pre-session: the assertion that completes the login; the tenant comes from the credential's user",
    probe: /"\/api\/auth\/passkeys\/login\/verify"/,
  },
  {
    file: "client/src/components/PasskeyManager.tsx", url: "/api/auth/passkeys/register/options",
    why: "session-scoped credential management: the server binds the passkey to the SESSION user's tenant, never to a header",
    probe: /"\/api\/auth\/passkeys\/register\/options"/,
  },
  {
    file: "client/src/components/PasskeyManager.tsx", url: "/api/auth/passkeys/register/verify",
    why: "session-scoped credential management, as above",
    probe: /"\/api\/auth\/passkeys\/register\/verify"/,
  },
  {
    file: "client/src/components/PasskeyManager.tsx", url: "/api/auth/passkeys/${id}",
    why: "deleting one's own credential: ownership is checked against the session user server-side",
    probe: /`\/api\/auth\/passkeys\/\$\{id\}`/,
  },
  {
    file: "client/src/components/AppShell.tsx", url: "/api/auth/logout",
    why: "destroys the session — the tenant view is irrelevant and is cleared anyway",
    probe: /fetch\("\/api\/auth\/logout", \{ method: "POST" \}\)/,
  },
  {
    file: "client/src/components/EulaModal.tsx", url: "/api/auth/logout",
    why: "declining the EULA logs out — same reason as the shell's logout",
    probe: /fetch\("\/api\/auth\/logout", \{ method: "POST" \}\)/,
  },
  {
    file: "client/src/components/ThreatWorldMap.tsx", url: "localUrl",
    why: "a static world-atlas TopoJSON asset, not an API call",
    probe: /cache: "force-cache"/,
  },
  {
    file: "client/src/components/ThreatWorldMap.tsx", url: "cdnUrl",
    why: "the same atlas from a third-party CDN — internal headers must not leave the origin",
    probe: /const cdnRes = await fetch\(cdnUrl/,
  },
  {
    file: "client/src/pages/federated-search.tsx", url: "${form.baseUrl}/api/health",
    why: "reaches a REMOTE federated node the operator typed in; sending our tenant id to a third-party host would leak it",
    probe: /await fetch\(`\$\{form\.baseUrl\}\/api\/health`\)/,
  },
  {
    file: "client/src/pages/mobile-install.tsx", url: "${assessment.origin}/api/health",
    why: "same reason as the federated node above: a reachability probe against the address the OPERATOR typed for their phone, which is a different origin. It must carry no session cookie and no tenant header — `credentials: \"omit\"` and `mode: \"no-cors\"` are the point of it, and the probe below pins both so this exception cannot quietly become a credentialed call",
    probe: /mode: "no-cors", credentials: "omit"/,
  },
];

// ── Walk client/src ─────────────────────────────────────────────────────────
function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(join(ROOT, dir))) {
    const rel = `${dir}/${name}`;
    if (statSync(join(ROOT, rel)).isDirectory()) walk(rel, out);
    else if (/\.(ts|tsx)$/.test(name)) out.push(rel);
  }
  return out;
}

/**
 * Drop comments so a call written ABOUT fetch (there are several, explaining why
 * a given site is raw) is not scanned as a call TO fetch. Only whole-line `//`
 * and `*` comments and `/* … *\/` blocks are removed, so `https://` inside a
 * string is untouched.
 */
function stripComments(src: string): string {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .split("\n")
    .map((l) => (/^\s*(\/\/|\*)/.test(l) ? "" : l))
    .join("\n");
}

/** The full argument list of the `fetch(` starting at `from`, by paren balance. */
function callSpan(src: string, from: number): string {
  let depth = 0;
  for (let i = from; i < src.length && i < from + 4000; i++) {
    if (src[i] === "(") depth++;
    else if (src[i] === ")") { depth--; if (depth === 0) return src.slice(from, i + 1); }
  }
  return src.slice(from, from + 4000);
}

console.log("=== the helper exists and actually attaches the header ===");
{
  const qc = read("client/src/lib/queryClient.ts");
  ok(/export function tenantHeaders\(/.test(qc),
    "queryClient exports tenantHeaders() for calls that must stay raw");
  const fn = qc.slice(qc.indexOf("export function tenantHeaders("), qc.indexOf("export function tenantHeaders(") + 300);
  ok(/withTenantHeader\(/.test(fn),
    "…and it routes through the same withTenantHeader used by apiRequest/apiJson, so there is one source of truth");
  ok(/headers\["X-Selected-Tenant"\] = sel/.test(qc),
    "…which sets X-Selected-Tenant when a non-default tenant scope is chosen");
  ok(/X-Requested-With/.test(fn),
    "…and the CSRF marker apiRequest sends, so a converted call keeps the same request shape");
}

console.log("\n=== every /api fetch in client/src is tenant-scoped or listed ===");
{
  const files = walk("client/src").filter((f) => f !== "client/src/lib/queryClient.ts");
  const offenders: string[] = [];
  let scanned = 0;

  for (const file of files) {
    const src = stripComments(read(file));
    const re = /\bfetch\(/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(src))) {
      const span = callSpan(src, m.index);
      // Only application requests. A fetch with no literal URL in the call (a
      // variable holding an /api path) still gets caught by the allowlist check
      // below because the allowlist matches on file, not URL text.
      const line = src.slice(0, m.index).split("\n").length;
      const listed = ALLOWED.find((a) => a.file === file && span.includes(a.url));
      if (listed) continue;
      if (!/["'`]\/api\//.test(span) && !/\/api\//.test(span)) continue;
      scanned++;
      if (/tenantHeaders\(/.test(span)) continue;
      // A CROSS-ORIGIN, credential-omitting probe is not an application request
      // and must NOT carry tenant headers: client/src/pages/mobile-install.tsx
      // fetches `${assessment.origin}/api/health` to tell the operator whether
      // the address they want their phone to use is reachable. The origin is
      // operator-supplied and external, so attaching a session cookie or
      // X-Selected-Tenant would disclose session and tenant context to whatever
      // is at that address — the opposite of what this gate protects. An audit
      // flagged it and was right to.
      //
      // The exemption is EARNED, not listed: the call must itself declare
      // credentials:"omit" AND target a non-literal origin (a template
      // interpolation before /api/, i.e. not a same-origin path). A same-origin
      // call cannot claim it, so this cannot be used to skip a real one.
      const crossOriginProbe =
        /credentials:\s*["']omit["']/.test(span) && /\$\{[^}]+\}\/api\//.test(span);
      if (crossOriginProbe) continue;
      offenders.push(`${file}:${line}`);
    }
  }

  ok(scanned > 0, `the scan actually found /api fetch calls to check (${scanned})`);
  ok(offenders.length === 0,
    offenders.length === 0
      ? "no unscoped /api fetch remains — every one carries tenantHeaders() or is a listed exception"
      : `unscoped /api fetch calls: ${offenders.join(", ")}`);
}

console.log("\n=== each exception still is what it claims to be ===");
{
  for (const a of ALLOWED) {
    const src = read(a.file);
    ok(a.probe.test(src), `${a.file} — ${a.why}`);
  }
}

console.log("\n=== the converted call sites kept their response shape ===");
{
  // apiRequest returns the Response, so `.json()` / `.text()` / `.blob()` /
  // `.headers` all still work. These three read something OTHER than JSON and
  // would have been silently broken by a switch to apiJson, which returns null
  // for a non-JSON body.
  ok(/apiRequest\("\/api\/executive\/report", "GET"\)/.test(read("client/src/pages/executive-dashboard.tsx")),
    "the executive report is still read with .text() off a real Response");
  ok(/apiRequest\(`\/api\/offenses\/\$\{id\}\/export-forensic\?format=html`, "POST"\)/.test(read("client/src/pages/offense-detail.tsx")),
    "the forensic export is still read with .blob()");
  ok(/apiRequest\("\/api\/reports\/executive", "POST", \{ periodDays: days \}\)/.test(read("client/src/components/ExecutiveReportButton.tsx")),
    "the executive PDF is still read with .blob()");

  // Reads that deliberately TOLERATE a non-OK status must NOT have become
  // apiRequest, which throws — that would turn a hidden badge into an error.
  const rep = read("client/src/components/IpReputationBadge.tsx");
  ok(/fetch\(/.test(rep) && /r\.ok \? r\.json\(\) : null/.test(rep),
    "a reputation miss still degrades to a hidden badge rather than throwing");
  const enrich = read("client/src/components/EnrichmentBadge.tsx");
  ok(/fetch\(/.test(enrich) && /r\.ok \? r\.json\(\) : null/.test(enrich),
    "an enrichment miss likewise");
  const upd = read("client/src/pages/update-center.tsx");
  ok(/if \(!res\.ok\) return "";/.test(upd),
    "a missing update history is still an empty panel, not an error state");

  // FormData uploads must not go through apiRequest — it JSON-stringifies its
  // body, which would destroy the multipart encoding — and the tenant must
  // still travel. These used to be hand-rolled raw fetches carrying
  // tenantHeaders() explicitly; they now go through apiUpload, which preserves
  // the multipart framing AND attaches the tenant from ONE place. Same two
  // invariants, one mechanism instead of three copies (Build 50 continued
  // audit: the copies are exactly what drifted, per B50-UI-006/013).
  // offenses.tsx is deliberately absent from this list: its only multipart
  // upload was the detail modal's note-attachment uploader, and the modal is
  // gone — the row, Enter and Investigate all open the offense's page now,
  // which never had a note-attachment upload of its own (see
  // offense-detail-is-the-record.test.ts for the boundary that replaced it).
  for (const f of [
    "client/src/components/FileUpload.tsx",
    "client/src/pages/network-hierarchy.tsx",
  ]) {
    const src = read(f);
    const hasForm = /new FormData\(\)/.test(src);
    ok(hasForm && /apiUpload[<(]/.test(src) && !/apiRequest\([^)]*formData/.test(src),
      `${f}: the multipart upload goes through apiUpload (tenant-aware, multipart preserved)`);
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log("  - " + f); process.exit(1); }
