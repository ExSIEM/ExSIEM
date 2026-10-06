/**
 * A credential passed as a URL query parameter is never written to any
 * access log — nginx's or the app's own.
 *
 * Four endpoints accept a credential AS a query parameter, for senders that
 * cannot set a header: Splunk HEC ?token= (server/hecReceiver.ts —
 * extractHecToken reads req.query), log-source webhooks
 * (server/routes/productionSiem.ts — `req.query.token`), and the Jira and
 * ServiceNow status-sync webhooks (server/ticketSync.ts). nginx's stock
 * access log records the whole request line — METHOD /path?query HTTP/1.1 —
 * so each of them wrote a live credential, in plaintext, into the proxy's
 * own log.
 *
 * MEDIUM #11 (2.1366.0 review) fixed the HEC path with a dedicated format
 * and two location blocks; the sweep that followed found the other three.
 * The fix moved up a level so the CLASS is closed, not one path:
 *
 *  - deploy/nginx.conf: every log_format logs "$request_method $uri
 *    $server_protocol" and none logs "$request"; every access_log names a
 *    format defined in the file — nginx's built-in `combined` logs
 *    $request, so an access_log with no format name would reopen the hole.
 *  - install.sh: both templates define `exsiem_noquery` beside the map
 *    blocks (http scope — where the site file is included) and EVERY server
 *    block sets access_log to it, so no server inherits the OS package's
 *    `combined` default. The per-path HEC `access_log off` blocks are gone;
 *    the server-level format covers them and every path added later.
 *  - The app: the per-request logger is handed req.path (never req.url or
 *    originalUrl), and the audit record's `query:` capture goes through the
 *    same depth-recursive, substring-keyed redactor as the body — the old
 *    exact list (password/token/api_key/secret) let ?apiKey=, ?access_token=
 *    and nested qs objects through.
 *
 * tests/nginx-proxy-hardening.test.ts renders install.sh's whole heredoc —
 * the new log_format included — through a real `nginx -t` when nginx is on
 * PATH, so "the directive parses in that scope" is covered there.
 *
 * Run: npx tsx tests/credential-in-query-string-never-logged.test.ts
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
const stripComments = (s: string) => s.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");

// `header { ... }` by brace matching from the first `{` after `header`.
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

/** Every `log_format NAME '…' '…';` in an nginx config: name → concatenated body. */
function logFormats(src: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const m of src.matchAll(/log_format\s+(\w+)\s+((?:'[^']*'\s*)+);/g)) out.set(m[1], m[2].replace(/'\s*'/g, ""));
  return out;
}
/** Every `access_log PATH [FORMAT];` / `access_log off;`. */
function accessLogs(src: string): { path: string; format: string | null }[] {
  return [...src.matchAll(/access_log\s+(\S+?)(?:\s+(\w+))?\s*;/g)].map((m) => ({ path: m[1], format: m[2] ?? null }));
}

console.log("\n=== deploy/nginx.conf (Compose stack): no format logs the query string ===");
{
  const src = stripComments(compose);
  const formats = logFormats(src);
  ok(formats.size >= 2, `log_format directives found: ${[...formats.keys()].join(", ")}`);
  for (const [name, body] of formats) {
    ok(body.includes('"$request_method $uri $server_protocol"'), `log_format ${name} logs the method, path and protocol separately`);
    ok(!/"\$request"/.test(body), `log_format ${name} never logs the raw $request (which carries the query string)`);
  }
  const logs = accessLogs(src);
  ok(logs.length >= 4, `access_log directives found: ${logs.length}`);
  for (const l of logs) {
    if (l.path === "off") continue;
    ok(l.format !== null && formats.has(l.format),
      `access_log ${l.path} names a format defined in this file (${l.format ?? "none — would fall back to nginx's built-in combined, which logs $request"})`);
  }
  // The HEC locations stay: they exempt high-EPS ingest from the /api/ rate
  // limit and give it its own log file. Both must still proxy to the app.
  for (const path of ["/services/collector", "/api/hec/"]) {
    const b = block(src, `location ${path} {`);
    ok(b.length > 0 && /proxy_pass\s+http:\/\/exsiem_backend;/.test(b), `location ${path} still exists and proxies to the backend`);
  }
  // No regex location under /api/ may intercept a HEC path ahead of its
  // prefix location (a regex match wins over a longer prefix).
  const regexLocations = [...src.matchAll(/location\s+~\s+(\^\/api\/\S+?)\s*\{/g)].map((m) => m[1]);
  ok(regexLocations.length >= 3, `existing regex locations under /api/ to check against: ${regexLocations.length}`);
  for (const path of ["/services/collector", "/api/hec/event", "/api/hec/services/collector"]) {
    for (const re of regexLocations) ok(!new RegExp(re).test(path), `regex location "${re}" does not also match ${path}`);
  }
}

console.log("\n=== install.sh (native-install nginx templates): one format, every server block uses it ===");
{
  const templates = [...install.matchAll(/cat > "\$NGINX_AVAILABLE\/exsiem" <<NGINX\n([\s\S]*?)\nNGINX\n/g)].map((m) => m[1]);
  ok(templates.length === 2, `install.sh writes two nginx templates (TLS and plain) [found ${templates.length}]`);
  for (const [i, raw] of templates.entries()) {
    const label = i === 0 ? "TLS template" : "plain template";
    const t = stripComments(raw);
    // Bash expands the heredoc, so nginx variables are written as \$name.
    const fmt = /log_format\s+exsiem_noquery\s+((?:'[^']*'\s*)+);/.exec(t);
    ok(fmt !== null, `${label}: defines log_format exsiem_noquery`);
    const body = fmt?.[1] ?? "";
    ok(body.includes('"\\$request_method \\$uri \\$server_protocol"'), `${label}: exsiem_noquery logs the method, path and protocol separately`);
    ok(!/"\\\$request"/.test(body), `${label}: exsiem_noquery never logs the raw $request`);
    ok(!/[`]|\$\(/.test(fmt?.[0] ?? ""), `${label}: the directive contains no backtick or $( — the unquoted heredoc would execute it as root`);
    const firstServer = t.indexOf("\nserver {");
    ok(fmt !== null && firstServer !== -1 && (fmt.index ?? 0) < firstServer,
      `${label}: log_format sits before the first server block (http scope, beside the map directives)`);
    const servers = (t.match(/^server \{/gm) ?? []).length;
    const using = (t.match(/^\s*access_log\s+\S+\s+exsiem_noquery;/gm) ?? []).length;
    ok(servers > 0 && using === servers,
      `${label}: every server block (${servers}) sets its access_log to exsiem_noquery (${using}) — none inherits the OS package's combined default`);
    for (const l of accessLogs(t)) {
      ok(l.path === "off" || l.format === "exsiem_noquery", `${label}: access_log ${l.path} ${l.format ?? ""} is off or exsiem_noquery`);
    }
  }
}

console.log("\n=== the app's own logs ===");
{
  const audit = readFileSync(join(ROOT, "server/middleware/audit.ts"), "utf8");
  const code = audit.replace(/\/\/[^\n]*/g, "").replace(/\/\*[\s\S]*?\*\//g, "");
  ok(/apiLog\(\s*req\.method,\s*req\.path,/.test(code), "the per-request API log is handed req.path");
  ok(!/\breq\.(originalUrl|url)\b/.test(code), "…and nothing in the audit middleware reads req.url / req.originalUrl (both carry the query string)");
  ok(/function sanitizeQuery\(query: any\): any \{\s*return sanitizeObject\(query\);/.test(code),
    "sanitizeQuery delegates to the depth-recursive, substring-keyed body redactor");
}
{
  const { sanitizeQuery } = await import("../server/middleware/audit");
  const out = sanitizeQuery({ token: "t", apiKey: "k", access_token: "a", api_key: "b", nested: { secretKey: "s" }, q: "failed login", page: "2" });
  ok(out.token === "[REDACTED]" && out.api_key === "[REDACTED]", "?token= and ?api_key= are redacted (the old exact list)");
  ok(out.apiKey === "[REDACTED]" && out.access_token === "[REDACTED]", "?apiKey= and ?access_token= are redacted — the spellings the old exact list let through");
  ok(out.nested?.secretKey === "[REDACTED]", "a nested qs object (a[secretKey]=) is redacted at depth");
  ok(out.q === "failed login" && out.page === "2", "ordinary parameters are untouched");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
console.log("✅ a credential in a query string reaches no access log: nginx logs the path only, and the app redacts by key at every depth.");
