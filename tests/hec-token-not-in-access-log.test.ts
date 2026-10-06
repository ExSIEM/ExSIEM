/**
 * A Splunk HEC credential passed as a URL query parameter must never land in
 * an nginx access log (MEDIUM #11, 2.1366.0 review).
 *
 * server/hecReceiver.ts accepts a credential via `Authorization:` or
 * `X-Api-Key`, OR via `?token=` for devices that cannot set a custom header
 * (HEC_PATH_PREFIXES = ["/services/collector", "/api/hec"]). Both nginx
 * configs ExSIEM ships logged the verbatim request line — `$request`, which
 * includes the query string — for every path, so a device authenticating
 * with `?token=` wrote its live ingest credential into the proxy's own
 * access log in plaintext.
 *
 * Fix:
 *  - deploy/nginx.conf: a dedicated `hec` log_format that logs $uri (the
 *    path only, no query string) in place of $request, applied via
 *    `access_log ... hec;` on new location blocks for both HEC prefixes.
 *  - install.sh's two native-install heredoc templates have no log_format of
 *    their own to swap — that directive only lives in the http{} block
 *    nginx's system package owns, which install.sh does not manage —
 *    so `access_log off;` on the same two paths instead.
 *
 * tests/nginx-proxy-hardening.test.ts already renders install.sh's whole
 * heredoc — these new blocks included — through a real `nginx -t` when
 * nginx is on PATH, so "these blocks don't break nginx's syntax" is covered
 * there. This gate checks the property that one doesn't: that HEC traffic
 * specifically is never logged with its query string intact, and that no
 * pre-existing regex location shadows the new blocks ahead of them.
 *
 * Run: npx tsx tests/hec-token-not-in-access-log.test.ts
 */
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, "..");
let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const compose = readFileSync(join(ROOT, "deploy/nginx.conf"), "utf8");
const install = readFileSync(join(ROOT, "install.sh"), "utf8");

// Slices out `header { ... }` by matching braces from the first `{` after
// `header`'s first occurrence — tolerant of whatever nginx directives the
// block contains, unlike a one-shot regex over the whole thing.
function block(src: string, header: string): string {
  const idx = src.indexOf(header);
  if (idx === -1) return "";
  const openIdx = src.indexOf("{", idx);
  if (openIdx === -1) return "";
  let depth = 0, i = openIdx;
  for (; i < src.length; i++) {
    if (src[i] === "{") depth++;
    else if (src[i] === "}") { depth--; if (depth === 0) { i++; break; } }
  }
  return src.slice(idx, i);
}

console.log("\n=== deploy/nginx.conf (Compose stack) ===");

ok(/log_format\s+hec\s+'\$remote_addr/.test(compose), "a dedicated `hec` log_format is defined");
ok(/log_format\s+hec\b[\s\S]{0,400}?"\$request_method \$uri \$server_protocol"/.test(compose),
  "the `hec` format logs $request_method/$uri/$server_protocol, never the raw $request (which carries the query string)");
ok(!/log_format\s+hec\b[\s\S]{0,400}?"\$request"/.test(compose),
  "the `hec` format string never contains the raw $request token");

for (const path of ["/services/collector", "/api/hec/"]) {
  const b = block(compose, `location ${path} {`);
  ok(b.length > 0, `location ${path} { ... } exists`);
  ok(/access_log\s+\S+\s+hec;/.test(b), `location ${path}: access_log uses the hec format`);
  ok(!/access_log\s+\S+\s+(main|security);/.test(b), `location ${path}: does not fall back to the main/security format (which logs $request)`);
  ok(/proxy_pass\s+http:\/\/exsiem_backend;/.test(b), `location ${path}: proxies to the backend`);
}

// nginx matches the LONGEST matching plain-prefix location when no regex
// location matches first. If an existing regex location under /api/ also
// matched a HEC path, IT would decide that request's access_log, not these
// new prefix locations. Pull every such regex straight from the file and
// confirm none of them also matches a HEC path.
const regexLocations = [...compose.matchAll(/location\s+~\s+(\^\/api\/\S+?)\s*\{/g)].map(m => m[1]);
ok(regexLocations.length >= 3, `found ExSIEM's existing regex locations under /api/ to check against [found ${regexLocations.length}]`);
for (const path of ["/services/collector", "/api/hec/event", "/api/hec/services/collector"]) {
  for (const src of regexLocations) {
    ok(!new RegExp(src).test(path), `existing regex location "${src}" does not also match ${path}`);
  }
}

console.log("\n=== install.sh (native-install nginx templates) ===");
const templates = [...install.matchAll(/cat > "\$NGINX_AVAILABLE\/exsiem" <<NGINX\n([\s\S]*?)\nNGINX\n/g)].map(m => m[1]);
ok(templates.length === 2, `install.sh writes two nginx templates (TLS and plain) [found ${templates.length}]`);
for (const [i, t] of templates.entries()) {
  const label = i === 0 ? "TLS template" : "plain template";
  for (const path of ["/services/collector", "/api/hec/"]) {
    const b = block(t, `location ${path} {`);
    ok(b.length > 0, `${label}: location ${path} { ... } exists`);
    ok(/access_log\s+off;/.test(b),
      `${label}: location ${path}: access_log is off (no custom log_format is reachable at this layer)`);
    ok(/proxy_pass\s+http:\/\/exsiem_backend;/.test(b), `${label}: location ${path}: proxies to the backend`);
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
console.log("✅ a Splunk HEC ?token= credential is never written into an nginx access log.");
