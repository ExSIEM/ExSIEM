/**
 * ExSIEM Security Hardening Middleware v1.0
 *
 * Applies defense-in-depth to every request:
 *   1. Security headers (HSTS, CSP, X-Frame-Options, etc.)
 *   2. Request body sanitization (strip __proto__, constructor, prototype)
 *   3. Request size limits
 *   4. Parameter pollution prevention
 *   5. Sensitive field redaction in logs
 *
 * #StumpIndustriesLLC;)
 */

import { trackRequestInput, shouldAnswerNotFound, looksLikeSqlLeak } from "./lib/requestInputGuard";
import { Request, Response, NextFunction } from "express";
import { shouldEmitHsts, HSTS_VALUE } from "./hsts";

/**
 * A credential value that is a template placeholder, not a secret.
 *
 * Matched by PREFIX, not whole-word: the shipped `.env.example` says
 * `CHANGEME_run_openssl_rand_base64_32`, and the earlier whole-word rule
 * (`change_me` plus at most ONE `_segment`) let exactly that value through both
 * boot guards — 35 chars, 21 distinct, four segments — so an operator who copied
 * the template and edited only DATABASE_URL booted cleanly in production with
 * every stored credential, agent-action signature and audit seal keyed on a
 * string published in this repository. Shared by the production security
 * check and the SESSION_SECRET load-time guard so the two cannot disagree.
 */
export const PLACEHOLDER_CREDENTIAL_RE =
  /^(change[-_ ]?me(?:[^a-z0-9].*)?|placeholder(?:[^a-z0-9].*)?|your[-_ ].*|replace[-_ ]?(?:me|this|with)(?:[^a-z0-9].*)?|example(?:[^a-z0-9].*)?|password|secret|admin|default|todo(?:[^a-z0-9].*)?|xxx+|fixme(?:[^a-z0-9].*)?)$/i;
import { createChildLogger } from "./logger";

const log = createChildLogger("security-middleware");

// ── Security Headers ─────────────────────────────────────────────────────────

/** Request headers that select which tenant(s) an /api response describes. */
export const TENANT_VARY_HEADERS = ["X-Selected-Tenant", "X-Tenant-Scope"] as const;

/** Merge fields into the Vary header without clobbering what is already there. */
export function appendVary(res: Response, fields: readonly string[]): void {
  const current = res.getHeader("Vary");
  const existing = (Array.isArray(current) ? current.join(",") : current == null ? "" : String(current))
    .split(",").map((f) => f.trim()).filter(Boolean);
  if (existing.includes("*")) return;
  const seen = new Set(existing.map((f) => f.toLowerCase()));
  for (const f of fields) {
    if (!seen.has(f.toLowerCase())) { existing.push(f); seen.add(f.toLowerCase()); }
  }
  res.setHeader("Vary", existing.join(", "));
}

export function securityHeaders(req: Request, res: Response, next: NextFunction): void {
  // The superadmin tenant scope travels in a REQUEST HEADER (X-Selected-Tenant),
  // not in the URL, and many /api responses are Cache-Control: private, max-age=N.
  // Without Vary, the browser's HTTP cache keys those responses on URL alone, so
  // after switching tenants a refetch of the SAME url is served the previous
  // tenant's still-fresh body with no network request — the operator sees tenant
  // A's offenses/IOC totals/audit facets under tenant B's label for up to a
  // minute. The React Query cache is already cleared on switch; this closes the
  // layer underneath it. Applied centrally so every current and future cacheable
  // route is covered rather than each res.set('Cache-Control') site.
  //
  // X-Tenant-Scope (the aggregated parent+descendant view, server/tenantScope.ts)
  // is a second request header that changes the body of the same URL — the
  // dashboard KPIs are private, max-age=30 in both home and aggregated mode —
  // so it must be a cache key too (AC-06). appendVary keeps any Vary another
  // layer (cors → Origin, compression → Accept-Encoding) has already set.
  if (req.path.startsWith("/api")) {
    appendVary(res, TENANT_VARY_HEADERS);
  }
  // Prevent clickjacking + comprehensive CSP restrictions
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader(
    "Content-Security-Policy",
    [
      "frame-ancestors 'none'",  // clickjacking protection
      "object-src 'none'",       // no Flash/Java plugins
      "base-uri 'self'",         // prevent <base> tag injection
      "form-action 'self'",      // prevent form submission hijacking
    ].join("; ")
  );

  // Prevent MIME type sniffing
  res.setHeader("X-Content-Type-Options", "nosniff");

  // Disable legacy XSS auditor (removed in Chrome/Edge; can introduce vulnerabilities)
  res.setHeader("X-XSS-Protection", "0");

  // Referrer policy
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");

  // Permissions policy
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");

  // HSTS — production AND a TLS request (req.secure honours X-Forwarded-Proto
  // behind the configured trusted proxy). See server/hsts.ts for why not
  // "every production response".
  if (shouldEmitHsts(req)) {
    res.setHeader("Strict-Transport-Security", HSTS_VALUE);
  }

  // Hide server identity
  res.removeHeader("X-Powered-By");

  next();
}

// ── Prototype Pollution Prevention ───────────────────────────────────────────

export function sanitizeObject(obj: any, depth = 0): any {
  if (depth > 10) return obj; // Prevent infinite recursion
  if (obj === null || obj === undefined) return obj;
  if (typeof obj !== "object") return obj;
  if (Array.isArray(obj)) return obj.map(item => sanitizeObject(item, depth + 1));

  const cleaned: any = {};
  for (const key of Object.keys(obj)) {
    // Block prototype pollution vectors
    if (key === "__proto__" || key === "constructor" || key === "prototype") {
      log.warn("Blocked prototype pollution attempt", { key, path: "req.body" });
      continue;
    }

    // Block common injection patterns in keys
    if (key.includes("$") && key.startsWith("$")) {
      log.warn("Blocked NoSQL injection pattern in key", { key });
      continue;
    }

    cleaned[key] = sanitizeObject(obj[key], depth + 1);
  }
  return cleaned;
}

export function sanitizeBody(req: Request, res: Response, next: NextFunction): void {
  // A Buffer body is RAW BYTES from an express.raw() route, not a structured
  // object — and `typeof buffer === "object"` is true, so it used to fall into
  // sanitizeObject(), which rebuilds it key-by-key and hands the handler a plain
  // object of numeric byte indices (`{"0":123,"1":34,…}`) instead of the Buffer.
  // Every raw-body route is silently corrupted by that: the Splunk HEC receiver
  // saw its event payload turn into a numeric map and rejected valid events with
  // "Invalid data format" (found by an end-to-end request, not by unit tests).
  // Walking a multi-megabyte Buffer one index at a time is also pathologically
  // slow. Raw bytes carry no prototype-pollution risk — there are no attacker-
  // controlled KEY names in a Buffer — so skipping is safe as well as correct.
  if (Buffer.isBuffer(req.body)) return next();
  if (req.body && typeof req.body === "object") {
    req.body = sanitizeObject(req.body);
  }
  next();
}

// ── Whitelist Body Fields (for specific sensitive endpoints) ─────────────────

export function whitelistFields(...allowed: string[]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (req.body && typeof req.body === "object" && !Array.isArray(req.body)) {
      const cleaned: any = {};
      for (const key of allowed) {
        if (req.body[key] !== undefined) {
          cleaned[key] = req.body[key];
        }
      }
      req.body = cleaned;
    }
    next();
  };
}

// ── SQL Injection Pattern Detection ──────────────────────────────────────────

const SQL_INJECTION_PATTERNS = [
  /('\s*(OR|AND)\s*'?\s*\d+\s*=\s*\d+)/i,
  /(UNION\s+SELECT)/i,
  /(;\s*(DROP|DELETE|UPDATE|INSERT|ALTER|CREATE)\s)/i,
  /(\/\*.*\*\/)/,
  /(xp_cmdshell|EXEC\s*\()/i,
  /(LOAD_FILE|INTO\s+OUTFILE)/i,
];

/**
 * Whether a signature match REJECTS the request.
 *
 * Off by default, and that is the point. This middleware is global and runs
 * before every route, so on a security analytics product it was rejecting the
 * product's own subject matter with HTTP 400:
 *
 *   - an analyst searching `UNION SELECT` — the payload they are investigating —
 *     got "Potentially malicious input detected" instead of results;
 *   - POST /api/siem/detection-rules/test-match exists to run an arbitrary
 *     logLine against a rule, and a SQLi rule could not be tested against a SQLi
 *     log line;
 *   - a structured ingest body whose top-level string held an attacked URL, a
 *     WAF event, or a database audit line containing `/* … *' + `/`, was refused
 *     at the door.
 *
 * Signature rejection is also not what protects this application from SQL
 * injection. Database access goes through Drizzle's parameterized `sql` template
 * everywhere; the handful of `sql.raw` uses are DDL over internal constants and
 * strictly validated identifiers, with no request-derived value among them. So
 * the block bought nothing and cost the analyst their evidence.
 *
 * The detection is kept — knowing that someone is probing is useful telemetry,
 * and it is now recorded on the request as `sqlPatternMatch` and logged. An
 * operator running ExSIEM's routes in front of something that is NOT
 * parameterized can set EXSIEM_BLOCK_SQLI_PATTERNS=true to restore rejection.
 */
const BLOCK_SQL_PATTERNS = /^(1|true|yes|on)$/i.test(process.env.EXSIEM_BLOCK_SQLI_PATTERNS ?? "");

export function detectSQLInjection(req: Request, res: Response, next: NextFunction): void {
  const checkValue = (val: any, location: string): boolean => {
    if (typeof val !== "string") return false;
    for (const pattern of SQL_INJECTION_PATTERNS) {
      if (pattern.test(val)) {
        log.warn("SQL injection pattern detected", {
          pattern: pattern.source,
          location,
          ip: req.ip,
          path: req.path,
          value: val.substring(0, 100),
        });
        return true;
      }
    }
    return false;
  };

  // A match is RECORDED, not rejected (see BLOCK_SQL_PATTERNS above). The flag
  // is left on the request so an audit/abuse-telemetry consumer can read it.
  const flag = (where: string) => {
    (req as any).sqlPatternMatch = where;
    if (BLOCK_SQL_PATTERNS) return true;
    return false;
  };

  // Check query parameters
  for (const [key, val] of Object.entries(req.query)) {
    if (checkValue(val, `query.${key}`) && flag(`query.${key}`)) {
      return res.status(400).json({ error: "Potentially malicious input detected" }) as any;
    }
  }

  // Check body string values (top level only, deep scan too expensive).
  // Skip Buffer bodies (express.raw routes — the HEC receiver): same guard
  // sanitizeBody carries above, for the same two reasons — Object.entries()
  // on a Buffer materializes one [index, byte] pair PER BYTE (a 5 MB body is
  // ~5.2 million entries: measured 11 SECONDS of event-loop stall, reachable
  // UNAUTHENTICATED since this runs before any credential check), and every
  // entry is a number, which checkValue ignores anyway — all cost, no check.
  // The raw bytes are scanned only after the handler parses them, where the
  // parsed-object path here applies to structured ingest exactly as before.
  if (req.body && typeof req.body === "object" && !Buffer.isBuffer(req.body)) {
    for (const [key, val] of Object.entries(req.body)) {
      if (checkValue(val, `body.${key}`) && flag(`body.${key}`)) {
        return res.status(400).json({ error: "Potentially malicious input detected" }) as any;
      }
    }
  }

  next();
}

// ── Path Traversal Prevention ────────────────────────────────────────────────

export function preventPathTraversal(req: Request, res: Response, next: NextFunction): void {
  const suspicious = /\.\.\//g;
  const fullUrl = req.originalUrl || req.url;
  // Only the PATHNAME is checked — not the query string. req.originalUrl/
  // req.url include everything after "?", and this product's whole job is
  // searching log content for attack strings: a SOC analyst hunting for a
  // known LFI/path-traversal payload recorded in a web server's access log
  // (e.g. GET /api/logs/search?q=../../etc/passwd) was getting their own
  // search 400'd by this middleware, even though the REQUEST's actual route
  // has no traversal in it at all (MEDIUM #9, 2.1366.0 review). Express
  // routes are fixed patterns — "../" in a path segment is never legitimate
  // — but a query VALUE is free-form search content and must not be
  // policed the same way. Real traversal defense belongs at the filesystem
  // sink (resolve + containment check against an allowed base directory),
  // not a blanket scan of the whole URL; this middleware now checks only
  // what it is actually meant to check — request ROUTING.
  const pathOnly = fullUrl.split("?")[0];
  // decodeURIComponent throws on a malformed %-sequence (e.g. `%`, `%zz`); a
  // crafted URL must not 500 the middleware — fall back to the raw string.
  let decodedPath = pathOnly;
  try { decodedPath = decodeURIComponent(pathOnly); } catch { /* keep raw */ }

  if (suspicious.test(pathOnly) || suspicious.test(decodedPath)) {
    // EXSIEM-106-002: this used to log `{ url: fullUrl }` — req.originalUrl, the
    // whole request line INCLUDING the query string — so a blocked request
    // wrote whatever was after the "?" into the warn log verbatim, in the
    // clear, and the log line outlives the 400. On this product that reaches
    // credentials directly: every query-bearing credential the platform
    // accepts (a `?token=` on a share or invite link, an `?api_key=`, an SSO
    // RelayState) lands in a file an operator tails and a shipper forwards.
    // Worse, this middleware is global and runs BEFORE any credential check,
    // so an unauthenticated caller chooses what gets written.
    //
    // The line's job is to record ROUTING — "someone put ../ in a path
    // segment". So it logs exactly that, in the shape the express error logger
    // in server/index.ts already uses: the sanitized pathname (never the raw
    // URL), the method, and the query as STRUCTURE with sensitive keys
    // redacted (deepRedact + SENSITIVE_KEY_RE, below in this file) rather than
    // one opaque string nothing can redact.
    log.warn("Path traversal attempt blocked", {
      path: pathOnly,
      method: req.method,
      query: deepRedact(req.query),
      ip: req.ip,
      requestId: (req as any).requestId,
    });
    return res.status(400).json({ error: "Invalid path" }) as any;
  }

  // Check params
  for (const [key, val] of Object.entries(req.params)) {
    if (typeof val === "string" && (val.includes("../") || val.includes("..\\") || val.includes("%2e%2e"))) {
      // Same rule for a route param: `/api/x/:token` is a real shape in this
      // codebase, so the VALUE is redacted when the param's own name says it
      // carries a secret (EXSIEM-106-002). Everything else is attack content
      // worth keeping verbatim — that is what the line is for.
      //
      // And the ROUTE PATTERN, not the concrete pathname: a param's value is a
      // path SEGMENT, so logging `pathOnly` here would put the very string the
      // line above just redacted straight back into the entry, one field over.
      // `/api/share/:token` identifies what was attacked without quoting it.
      log.warn("Path traversal in param blocked", {
        param: key,
        value: SENSITIVE_KEY_RE.test(key) ? "***REDACTED***" : val,
        route: (req as any).route?.path ?? req.baseUrl ?? "",
        ip: req.ip,
        requestId: (req as any).requestId,
      });
      return res.status(400).json({ error: "Invalid parameter" }) as any;
    }
  }

  next();
}

// ── Request ID (for log correlation) ─────────────────────────────────────────

let requestCounter = 0;

export function requestId(req: Request, res: Response, next: NextFunction): void {
  const raw = req.headers["x-request-id"] as string | undefined;
  // Strip newlines and non-printable chars to prevent HTTP header injection
  const id = raw
    ? raw.replace(/[^\x20-\x7E]/g, '').substring(0, 64) || `exsiem-${Date.now()}-${++requestCounter}`
    : `exsiem-${Date.now()}-${++requestCounter}`;
  (req as any).requestId = id;
  res.setHeader("X-Request-Id", id);
  next();
}

// ── Sensitive Field Redaction ────────────────────────────────────────────────

// Match sensitive key names case-insensitively BY SUBSTRING, so nested/variant
// spellings (config.apiKey, credentials.token, headers.authorization, x-api-key,
// privateKey) are all caught — not just an exact top-level allowlist.
export const SENSITIVE_KEY_RE = /pass|secret|token|api[-_ ]?key|apikey|authorization|cookie|credential|private[-_ ]?key|\bmfa\b|\botp\b|passphrase|\bssn\b|credit[-_ ]?card/i;

// Recursively redact secrets from an arbitrary value before it is logged/serialized.
// Previously this walked only the TOP level and matched exact key names, so a
// secret one level down (or under a variant spelling) leaked through. Depth-capped
// to stay cheap and cycle-safe.
export function deepRedact(value: any, depth = 0): any {
  if (depth > 6 || value == null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((v) => deepRedact(v, depth + 1));
  const out: Record<string, any> = {};
  for (const k of Object.keys(value)) {
    out[k] = SENSITIVE_KEY_RE.test(k) ? "***REDACTED***" : deepRedact(value[k], depth + 1);
  }
  return out;
}

// Back-compat alias — kept so existing callers keep working, now recursive.
export function redactSensitiveFields(obj: any): any {
  return deepRedact(obj);
}

// ── Apply All Security Middleware ─────────────────────────────────────────────

export function applySecurityMiddleware(app: any): void {
  // requestId / securityHeaders / sanitizeBody / preventPathTraversal /
  // detectSQLInjection are now registered GLOBALLY in server/index.ts, right
  // after the body parsers and BEFORE any early route (native auth/register,
  // TLS-cert install, license activation) — those used to register ahead of this
  // call and so skipped these protections. Re-registering here would just
  // double-run them, so only the route-scoped error sanitizer remains.
  app.use(trackRequestInput); // before any route: server/lib/requestInputGuard.ts
  app.use(errorSanitizer);

  log.info("Security middleware applied", { errorSanitizer: true, note: "core hardening registered globally in index.ts" });
}

// ── Error Response Sanitization ──────────────────────────────────────────────
// In production, strip internal error details from API responses.
// Clients get a generic message; full details go to /var/log/ExSIEM.error.

export function errorSanitizer(req: Request, res: Response, next: NextFunction): void {
  const originalJson = res.json.bind(res);

  (res as any).json = function (body: any) {
    // A wrong URL is not a server failure: the database refused the path's id as
    // malformed and the handler's catch-all made it a 5xx (requestInputGuard.ts).
    const sqlText = res.statusCode >= 400 && body && (looksLikeSqlLeak(body.error) || looksLikeSqlLeak(body.message));
    if (shouldAnswerNotFound(req, sqlText ? 500 : res.statusCode)) {
      res.status(404);
      return originalJson({ error: "Not found" });
    }
    // A database statement or driver message is never a client's to read, in any
    // environment and under any status: a validation handler that replies 400
    // with `err.message` was sending "Failed query: SELECT * FROM … params: …".
    if (sqlText) {
      log.error("API error carried a database statement (withheld from client)", { path: req.path, method: req.method, statusCode: res.statusCode, requestId: (req as any).requestId });
      return originalJson({ error: res.statusCode >= 500 ? "Internal server error" : "The request could not be processed", requestId: (req as any).requestId });
    }
    // Only sanitize error responses in production
    if (process.env.NODE_ENV === "production" && res.statusCode >= 500 && body) {
      // A string carries an internal leak — and must be sanitized regardless of
      // status code — if it looks like a raw exception/upstream error rather than
      // a short, curated, user-facing message. Raw errors betray internals via
      // stack frames, syscall/TLS codes, URLs, host/file paths, or sheer length.
      const looksLikeLeak = (s: unknown): boolean =>
        typeof s === "string" && (
          s.length > 120 ||
          s.includes("Error:") ||
          /\n?\s+at\s/.test(s) ||                                  // stack frame
          /https?:\/\//i.test(s) ||                                // embedded URL
          /\b(?:E[A-Z]{3,}|ECONN|ETIMEDOUT|ENOTFOUND|ECONNRESET|EHOSTUNREACH|EAI_AGAIN|EPIPE)\b/.test(s) || // syscall codes
          /\b(self[- ]signed|certificate|SSL routines|getaddrinfo|connect ECONN)\b/i.test(s) || // TLS/connect
          /(?:\/home\/|\/var\/|\/usr\/|\/app\/|\/etc\/|\/opt\/|[A-Za-z]:\\)/.test(s) || // host/file paths
          looksLikeSqlLeak(s)                                      // a statement or driver message
        );
      // Sanitize when: an UNEXPECTED 500 carries any string error, OR any 5xx
      // (incl. 502/503/504 gateway states) carries a string error/message that
      // looks like a raw leak. Short curated messages — "Log source is disabled",
      // "Object storage not configured" — are preserved (audit F7).
      const leaked = looksLikeLeak(body.error) || looksLikeLeak(body.message);
      if ((res.statusCode === 500 && typeof body.error === "string") || leaked) {
        log.error("API error (sanitized for client)", {
          path: req.path,
          method: req.method,
          statusCode: res.statusCode,
          originalError: body.error ?? body.message,
          ip: req.ip,
          requestId: (req as any).requestId,
        });
        body = { error: "Internal server error", requestId: (req as any).requestId };
      }
    }
    return originalJson(body);
  };

  next();
}

// ── Startup Security Checks ──────────────────────────────────────────────────

export function enforceStartupSecurity(): void {
  const issues: string[] = [];

  // SESSION_SECRET must be set and not the default
  const secret = process.env.SESSION_SECRET;
  if (!secret || secret.length < 32) {
    issues.push("SESSION_SECRET is missing or too short (min 32 chars). Set a secure random string.");
  }
  if (secret === "change-this-to-a-secure-random-string-in-production" ||
      secret === "YOUR_SUPER_SECURE_SESSION_SECRET_HERE") {
    issues.push("SESSION_SECRET is still the default placeholder. Generate a secure random value: openssl rand -hex 32");
  }

  // No credential may keep a template placeholder value. deploy/.env.production
  // ships CLICKHOUSE_PASSWORD=change_me_clickhouse and REDIS placeholders so
  // compose's "variable must be set" check passes — but "set" is not "secret":
  // an operator who copies the template literally deploys a PREDICTABLE
  // credential that satisfies every presence check (independent build audit
  // F-04). Recognize the placeholder family by shape (change_me*, changeme,
  // YOUR_*, placeholder, password/secret literals) so renamed variants and
  // future template entries are caught without a new hardcoded list entry.
  // Master keys get the same strength rule SESSION_SECRET already has (min 32
  // chars, >= 8 distinct), not just the placeholder-shape check. FIELD_ENCRYPTION_KEY
  // is the scrypt master for every encrypted column, the audit-seal and
  // active-response HMACs and the manifest-signing fallback — a hand-written
  // 8-character value passed every boot check and turned a DB dump into an
  // offline guess. install.sh generates strong values; the from-source .env
  // path (the one external audits keep tripping on) is where this bites.
  const KEY_VARS = ["FIELD_ENCRYPTION_KEY", "ORI_ENCRYPTION_KEY", "LOG_ENCRYPTION_MASTER_KEY", "AGENT_MANIFEST_SIGNING_KEY", "EXSIEM_COLD_MASTER_KEY", "BACKUP_ENCRYPTION_KEY"];
  for (const name of KEY_VARS) {
    const v = process.env[name];
    if (!v) continue;
    if (v.trim().length < 32 || new Set(v.trim()).size < 8) {
      issues.push(`${name} is too weak (${v.trim().length} chars, ${new Set(v.trim()).size} distinct) — it must be at least 32 characters with at least 8 distinct characters. Generate one: openssl rand -hex 32`);
    }
  }

  // FIELD_ENCRYPTION_KEY must exist and must be its own key (audit L-02). Every
  // consumer — the scrypt master for encrypted columns, the audit-seal chain,
  // forensic-bundle and active-response HMACs — used to fall back to
  // SESSION_SECRET, so a deployment that never set it ran two trust domains on
  // one secret: a leaked session-signing key also decrypted every stored
  // credential, and rotating the cookie secret silently orphaned every
  // ciphertext and every seal. The install paths all generate a distinct key
  // (install.sh, quickstart.sh, the Helm chart's required secret); the
  // from-source .env is where "SESSION_SECRET is enough" could still be true.
  // Setting the two to the same value is the same defect spelled out by hand.
  const fieldKey = process.env.FIELD_ENCRYPTION_KEY;
  if (!fieldKey || !fieldKey.trim()) {
    issues.push("FIELD_ENCRYPTION_KEY is not set. It must be a dedicated key, distinct from SESSION_SECRET (the SESSION_SECRET fallback is development-only). Generate one: openssl rand -base64 32");
  } else if (secret && fieldKey.trim() === secret.trim()) {
    issues.push("FIELD_ENCRYPTION_KEY is identical to SESSION_SECRET. Field encryption and session signing must not share a key — rotating one would silently break the other. Generate a distinct value: openssl rand -base64 32");
  }

  const PLACEHOLDER_CRED = PLACEHOLDER_CREDENTIAL_RE;
  const CRED_VARS = [
    "CLICKHOUSE_PASSWORD", "REDIS_PASSWORD", "POSTGRES_PASSWORD", "PGPASSWORD",
    "FIELD_ENCRYPTION_KEY", "BACKUP_ENCRYPTION_KEY", "SMTP_PASSWORD", "SESSION_SECRET",
    "CLUSTER_KEY", "EXSIEM_COLD_MASTER_KEY",
    "ORI_ENCRYPTION_KEY", "LOG_ENCRYPTION_MASTER_KEY", "AGENT_MANIFEST_SIGNING_KEY",
    "METRICS_TOKEN", "BEATS_SHARED_TOKEN", "OIDC_CLIENT_SECRET", "LDAP_BIND_PASSWORD", "KAFKA_SASL_PASSWORD",
  ];
  for (const name of CRED_VARS) {
    const v = process.env[name];
    if (v && PLACEHOLDER_CRED.test(v.trim())) {
      issues.push(`${name} is a known template placeholder ("${v}"). Generate a real secret: openssl rand -hex 24`);
    }
  }
  // DATABASE_URL / REDIS_URL can embed the same placeholder as their password
  // component — the compose template does exactly this for Redis.
  for (const name of ["DATABASE_URL", "REDIS_URL", "CLICKHOUSE_URL"]) {
    const v = process.env[name];
    if (!v) continue;
    const m = v.match(/^[a-z+]+:\/\/[^:/@]*:([^@/]+)@/i);
    if (m && PLACEHOLDER_CRED.test(decodeURIComponent(m[1]))) {
      issues.push(`${name} embeds a template placeholder password. Replace it with a generated secret.`);
    }
  }

  // DATABASE_URL must be set
  if (!process.env.DATABASE_URL) {
    issues.push("DATABASE_URL not set. Cannot start without database.");
  }

  // Prometheus /metrics (server/routes/metrics.ts): METRICS_ENABLED with no
  // METRICS_TOKEN serves every ingest/pipeline gauge — unauthenticated — to
  // anyone who can reach this port (2.1366.0 review, LOW). The module's own
  // docstring called the token merely "optional," which read as a deliberate
  // choice; in practice it meant a deployment that flips METRICS_ENABLED=true
  // to wire up Grafana and never gets to the token line ships wide open.
  // Treat it like any other missing secret, with an explicit, named escape
  // hatch for an operator who really does want it open (e.g. scraped only
  // from a network segment with its own access control).
  if (process.env.METRICS_ENABLED === "true" && !process.env.METRICS_TOKEN &&
      process.env.METRICS_ALLOW_UNAUTHENTICATED !== "true") {
    issues.push("METRICS_ENABLED=true with no METRICS_TOKEN exposes /metrics (ingest/pipeline telemetry) unauthenticated to anyone who can reach this port. Set METRICS_TOKEN, or set METRICS_ALLOW_UNAUTHENTICATED=true to accept the exposure deliberately.");
  }

  // Warn about missing HTTPS in production. COOKIE_SECURE=true is the strongest
  // signal that the operator is running behind a TLS terminator (nginx, ELB,
  // cloud load balancer), since the install.sh TLS flow flips that for them.
  // BEHIND_PROXY_HTTPS=true is the explicit override for other reverse proxies.
  const httpsConfigured =
    process.env.SSL_CERT_PATH ||
    process.env.HTTPS_ENABLED ||
    process.env.COOKIE_SECURE === "true" ||
    process.env.BEHIND_PROXY_HTTPS === "true";
  // Both boot-time SECURITY warnings below go through console.warn, not
  // log.warn: in production the winston console transport passes only
  // `error`, so a log.warn here reached the JSON log file and nothing an
  // operator tails (journalctl, docker logs). The HTTPS warning had been
  // invisible that way since it was written — the same trap the first-admin
  // bootstrap-token banner (server/localAuth.ts) hit and avoids the same way.
  if (process.env.NODE_ENV === "production" && !httpsConfigured) {
    console.warn("SECURITY: running in production without HTTPS. Configure SSL/TLS (or COOKIE_SECURE=true / BEHIND_PROXY_HTTPS=true behind a TLS terminator).");
  }

  // The Beats/Lumberjack listener (server/beatsReceiver.ts) is ON by default
  // and, unless one of three things is configured, accepts events from any
  // sender that can reach the port — a documented posture ("bind it to a
  // trusted network"), the same one UDP syslog has by protocol design, so it
  // is a warning rather than a refusal. But nothing said so at boot: the only
  // mention was `token=optional` inside the listener's own start line. Name
  // the exposure and the three ways to close it where the operator looks.
  const beatsOn = process.env.BEATS_ENABLED !== "false";
  const beatsAuth = !!process.env.BEATS_SHARED_TOKEN || process.env.BEATS_REQUIRE_TOKEN === "1" ||
    !!process.env.BEATS_TLS_CLIENT_CA || process.env.BEATS_REQUIRE_SOURCE_MATCH === "1";
  if (beatsOn && !beatsAuth) {
    console.warn(`SECURITY: the Beats (Lumberjack) listener on ${process.env.BEATS_BIND ?? "0.0.0.0"}:${process.env.BEATS_PORT ?? "5044"} accepts events from ANY sender that can reach it — no BEATS_SHARED_TOKEN, BEATS_TLS_CLIENT_CA or BEATS_REQUIRE_SOURCE_MATCH is set (ingest/combined workers bind it). Fine on a trusted network segment; otherwise set one of those, or BEATS_ENABLED=false.`);
  }

  if (issues.length > 0) {
    for (const issue of issues) {
      log.error(`SECURITY: ${issue}`);
    }
    if (process.env.NODE_ENV === "production") {
      log.error("Refusing to start with security issues in production mode");
      process.exit(1);
    } else {
      log.warn(`${issues.length} security warnings (non-fatal in development mode)`);
    }
  } else {
    log.info("Startup security checks passed");
  }
}

// authRateLimiter was consolidated into authLimiter in security.ts.
// Import from there to avoid duplicate definitions.
export { authLimiter as authRateLimiter } from './security';
