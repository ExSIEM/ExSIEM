/**
 * ExQL's field-name normaliser and its `eval` expression evaluator.
 *
 * Lifted out of server/exqlEngine.ts whole, behaviour unchanged. The engine was
 * 276 lines past the module-size ratchet's baseline after three releases of
 * additions, and the ratchet only shrinks: a change either takes at least as
 * many lines out or lands in a bounded module. This is the bounded module, and
 * these ten declarations are the natural cut — one closed dependency group:
 *
 *   normalizeField   one spelling of a field → the one surface that answers for
 *                    it (a column, a catalogued ECS path, an ExNorm name)
 *   tokenizeExpr     the `eval` expression tokeniser
 *   exprFunction     every function `eval` offers, over one row
 *   safeRegex        a ReDoS-checked RegExp or null, the only way this file
 *                    compiles caller text
 *   ipv4ToInt, safeField, and the four constants they read
 *
 * Nothing here imports exqlEngine, so the dependency is one-way and no cycle is
 * introduced; the engine imports what it needs back. Everything is exported for
 * that reason, not because it is a public API — the only intended caller is
 * exqlEngine and the gates that drive it.
 */
import { createHash } from "crypto";
import { createChildLogger } from "./logger";
import { isSafeRegex } from "./customParserEngine";
import { dottedFieldEnd } from "./exqlPayloadFields";
import { ECS_DOTTED_FIELD_FAMILIES, DOTLESS_NON_SCALAR_CATALOG_FIELDS, canonicalCatalogFieldName } from "./dataFieldCatalog";
import { resolveExNormField, isExNormCanonical } from "@shared/exnorm";

const log = createChildLogger("exql-expr");

// ReDoS protection: reject patterns that are too long or catastrophic.
export const MAX_REGEX_LEN = 500;

// Cap the output length of per-row string builders (repeat/padleft/padright) in the
// EXQL eval engine. The count/width comes from request-controlled query text and the
// builder runs across up to 10k fetched rows; without a ceiling an uncapped repeat/pad
// multiplies into tens of GB and OOM-crashes the worker. 1 MB per produced value is far
// beyond any legitimate derived field yet keeps total bounded.
export const EXQL_MAX_EVAL_STR = 1_000_000;


export const JSONB_PATH_RE = /^[a-zA-Z_][a-zA-Z0-9_.]{0,200}$/;


export const ALLOWED_EXQL_FIELDS = new Set([
  // log fields
  "id", "timestamp", "source", "level", "message", "sourceIp", "destinationIp",
  "port", "protocol", "action", "user", "category", "threatScore", "tenantId",
  "storageTier", "aiPriorityScore", "isSecurityRelevant", "createdAt",
  "iocs", "objectKey", "encryptionKeyId", "compressionFormat",
  "aiTriageModel", "aiTriagedAt", "sourceAgentType", "sourceAgentId",
  "ingestBatchId", "rawPayload", "normalizedPayload",
  "username", "severity", "hostname", "status",
  // offense / alert fields
  "title", "riskScore", "assignedTo", "description",
  // UEBA / BLADE profile + anomaly fields (engine handles `where riskLevel=...`,
  // and these are groupable via `count by` against the anomalies/profiles tables)
  "riskLevel", "anomalyType", "anomalyCategory", "anomalyCount",
  // IOC / alert fields
  "type", "threatLevel", "value", "confidence", "isActive",
  // asset fields
  "name", "assetType", "ipAddress", "macAddress", "operatingSystem", "criticality",
  "department", "owner", "lastSeen", "discoveredAt",
  // rule fields
  "ruleType", "outputSeverity", "isEnabled", "triggerCount", "lastTriggered",
  // user fields
  "email", "firstName", "lastName", "role", "mfaEnabled", "lastLoginAt", "loginAttempts",
  // playbook fields
  "category", "triggerType", "priority", "executionCount", "successCount", "failureCount",
  // agent fields
  "agentVersion",
]);

export function safeRegex(pattern: string, flags = ""): RegExp | null {
  if (!pattern || pattern.length > MAX_REGEX_LEN) return null;
  // The old adjacent-quantifier heuristic (`(\+|\*|\{..\})\s*(\+|\*|\?)`) missed
  // the canonical ReDoS shape — a quantifier applied to a GROUP that already
  // contains a quantifier/alternation, e.g. `(a+)+$`, `(a|a)*$`, `(.*a)+$` — the
  // `)` between the two quantifiers defeated the `\s*`. isSafeRegex walks paren
  // nesting and rejects nested UNBOUNDED quantifiers while allowing bounded
  // `{n}`/`{n,m}` repetition. These patterns otherwise reach both an in-memory
  // `.test()` over the fetch pool (single-thread stall for ALL tenants) and
  // Postgres `~*`.
  if (!isSafeRegex(pattern)) return null;
  try { return new RegExp(pattern, flags); } catch { return null; }
}


export function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.').map(Number);
  // Return null (not 0) on invalid input so callers can distinguish a malformed/
  // IPv6 value from the real address 0.0.0.0.
  if (parts.length !== 4 || parts.some(p => isNaN(p) || p < 0 || p > 255)) return null;
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}


export function safeField(field: string, fallback = "timestamp"): string {
  if (field.startsWith("np.") || field.startsWith("rp.")) {
    const path = field.slice(3);
    return JSONB_PATH_RE.test(path) ? field : fallback;
  }
  if (!ALLOWED_EXQL_FIELDS.has(field)) {
    log.warn(`ExQL: unknown field '${field}', falling back to '${fallback}'`);
  }
  return ALLOWED_EXQL_FIELDS.has(field) ? field : fallback;
}


export function normalizeField(field: string): string {
  // Pass np.* and rp.* JSONB paths through unchanged
  if (field.startsWith("np.") || field.startsWith("rp.")) return field;
  const map: Record<string, string> = {
    sourceip: "sourceIp", src: "sourceIp", src_ip: "sourceIp", srcip: "sourceIp",
    destinationip: "destinationIp", dst: "destinationIp", dst_ip: "destinationIp",
    dest: "destinationIp", dstip: "destinationIp", destip: "destinationIp",
    severity: "severity", level: "level", sev: "severity",
    source: "source", src_host: "source",
    category: "category", cat: "category",
    user: "user", username: "user", account: "user", uname: "user",
    action: "action", act: "action",
    hostname: "hostname", host: "hostname", fqdn: "hostname",
    message: "message", msg: "message", log: "message", description: "message",
    timestamp: "timestamp", "@timestamp": "timestamp", time: "timestamp", ts: "timestamp", datetime: "timestamp",
    status: "status", state: "status",
    // `entity` resolves to the real `user` column (mirrors username/account/uname).
    // It previously mapped to "username", which is NOT a column on security_logs —
    // so `logs entity="admin"` emitted `WHERE "username" = 'admin'` and the query
    // FAILED with `column "username" does not exist`. The UEBA blade:profiles/
    // anomalies branches match f.field === "user" too, so they keep resolving to
    // ueba_user_profiles.username correctly.
    entity: "user",
    protocol: "protocol", proto: "protocol",
    port: "port",
    riskscore: "riskScore", threatscore: "threatScore",
    isactive: "isActive",
    confidence: "confidence",
    type: "type",
    criticality: "criticality",
    department: "department",
    owner: "owner",
    assignedto: "assignedTo",
    name: "name",
    ip: "sourceIp",
    ipaddress: "ipAddress",
    ostype: "operatingSystem",
    os: "operatingSystem",
    // snake_case → camelCase for DB columns
    is_security_relevant: "isSecurityRelevant",
    issecurityrelevant: "isSecurityRelevant",
    threat_score: "threatScore",
    storage_tier: "storageTier",
    ai_priority_score: "aiPriorityScore",
    source_ip: "sourceIp",
    destination_ip: "destinationIp",
    dest_ip: "destinationIp",
    // Syslog / CEF destination-port aliases → port DB column. `src_port` and
    // `srcport` used to land here too, so a source-port filter read the
    // DESTINATION port (the column is dst ?? src); ExNorm routes them to
    // np.source.port, the value they name.
    // `ipport` is not here any more: Windows 4624's IpPort is the logon's SOURCE
    // port, and ExNorm reads it as source.port (XN7-07, 2026-10-14).
    dst_port: "port", dstport: "port",
    // Syslog source field aliases. `proc` is not here: ExNorm reads it as
    // process.name at ingest and in rules, and ExQL read it as the log SOURCE —
    // one spelling, two fields (2026-10-14).
    appname: "source", vendor: "source", product: "source",
    // `destination` was in KV_ALLOWED_FIELDS and mapped nowhere, so
    // `destination=10.0.0.1` fell through safeField() to the timestamp column
    // and threw `value.toISOString is not a function`.
    destination: "destinationIp",
  };
  const lower = field.toLowerCase();
  if (map[lower]) return map[lower];
  // ExNorm first, for any spelling of a field that HAS a typed column — the
  // canonical name included. `user.name`, `source.ip`, `log.level` and
  // `@timestamp` used to fall through to the dotted-family rule below and
  // read the normalized document (`np.user.name`) while `user`, `src_ip` and
  // `level` read the indexed column: the same field, two answers (nothing
  // writes `np.log.level` at all), and the document path is the one the
  // long-range tiers cannot evaluate. docs/EXNORM.md promised the column
  // for every spelling; now it is (2026-10-14).
  const enCol = resolveExNormField(field);
  if (enCol?.column) return enCol.column;
  // Catalogued non-scalars with no dot (`tags`, `labels`) live at the root of the
  // normalized tree, so the dotted-family rule below could never reach them and
  // both were reported "unknown field" by a validator reading the same catalogue
  // that advertised them (V87-002). Routed here to the JSONB column they are
  // actually stored in, which makes them real filters rather than valid-looking
  // ones: `tags` matches by array membership, `labels` by child path.
  if (DOTLESS_NON_SCALAR_CATALOG_FIELDS.has(lower)) return "np." + lower;
  // Any other dotted path in a catalog-known ECS family (source.geo.city_name,
  // cloud.provider, tls.client.ja3, …) routes to the normalized_payload JSONB
  // column. This is what makes the built-in field catalog
  // (server/dataFieldCatalog.ts) queryable without a per-field alias entry.
  if (lower.includes(".") && JSONB_PATH_RE.test(lower)) {
    const family = lower.slice(0, lower.indexOf("."));
    // CASE IS DATA here: `np.` + the LOWERCASED path read a key no record has —
    // see canonicalCatalogFieldName, whose spelling wins for a name it knows.
    if (ECS_DOTTED_FIELD_FAMILIES.has(family)) return "np." + (canonicalCatalogFieldName(lower) ?? field);
  }
  // ExNorm (shared/exnorm.ts): any spelling the model knows — `ip_src`,
  // `SourceAddress`, `dest_port`, `cmdline`, `EventID` — resolves to the field's
  // typed column when it has one, else to its path in the normalized document.
  // Consulted last, so every spelling the map above already defines keeps its
  // meaning; tests/exnorm-model.test.ts proves the two agree.
  const en = resolveExNormField(field);
  if (en && !isExNormCanonical(en, field)) return en.column ?? "np." + en.name;
  return field;
}


export function tokenizeExpr(expr: string): string[] {
  const tokens: string[] = [];
  let i = 0;
  while (i < expr.length) {
    if (/\s/.test(expr[i])) { i++; continue; }

    // String literals
    if (expr[i] === '"' || expr[i] === "'") {
      const q = expr[i];
      let j = i + 1;
      while (j < expr.length) {
        if (expr[j] === '\\') { j += 2; continue; }
        if (expr[j] === q) break;
        j++;
      }
      tokens.push(expr.slice(i, j + 1));
      i = j + 1;
      continue;
    }

    // Numbers (including leading minus only when not preceded by identifier/rparen)
    const lastTok = tokens[tokens.length - 1];
    const canBeNeg = expr[i] === '-' && /\d/.test(expr[i + 1] || '')
      && (!lastTok || lastTok === '(' || lastTok === ',' || ['+','-','*','/','%'].includes(lastTok));
    if (/\d/.test(expr[i]) || canBeNeg) {
      let j = i;
      if (expr[j] === '-') j++;
      while (j < expr.length && /[\d.]/.test(expr[j])) j++;
      tokens.push(expr.slice(i, j));
      i = j;
      continue;
    }

    // Two-char operators
    if (i + 1 < expr.length) {
      const two = expr.slice(i, i + 2);
      if (['==','!=','<=','>=','&&','||','<>'].includes(two)) {
        tokens.push(two === '<>' ? '!=' : two);
        i += 2;
        continue;
      }
    }

    // Single-char tokens
    if ('=<>+-*/%.,!()[]'.includes(expr[i])) {
      tokens.push(expr[i]);
      i++;
      continue;
    }

    // Identifiers. A dotted ECS/ExNorm field is ONE identifier when it resolves to
    // a field; `.` is otherwise concat, which made `host.name` the word "hostname".
    if (/[a-zA-Z_]/.test(expr[i])) {
      let j = i;
      while (j < expr.length && /[\w]/.test(expr[j])) j++;
      j = dottedFieldEnd(expr, i, j, (n) => { const f = normalizeField(n); return f.startsWith("np.") || f.startsWith("rp.") || ALLOWED_EXQL_FIELDS.has(f); });
      tokens.push(expr.slice(i, j));
      i = j;
      continue;
    }
    i++;
  }
  return tokens;
}


export function exprFunction(name: string, args: any[], row: Record<string, any>): any {
  const s0 = () => String(args[0] ?? '');
  const n0 = () => Number(args[0]) || 0;
  switch (name) {
    // ── Conditional ──────────────────────────────────────────────────────────
    case 'if':      return args[0] ? args[1] : (args[2] ?? null);
    case 'iff':     return args[0] ? args[1] : (args[2] ?? null);
    case 'iif':     return args[0] ? args[1] : (args[2] ?? null);
    case 'case': {
      for (let i = 0; i < args.length - 1; i += 2) {
        if (args[i] === true || args[i] === 1 || args[i] > 0) return args[i + 1];
      }
      return args.length % 2 === 1 ? args[args.length - 1] : null;
    }
    case 'coalesce': return args.find(a => a !== null && a !== undefined && a !== '') ?? null;
    case 'null':    return null;
    case 'nullif':  return String(args[0]) === String(args[1]) ? null : args[0];
    case 'true':    return true;
    case 'false':   return false;

    // ── Type predicates ───────────────────────────────────────────────────────
    case 'isnull':    case 'is_null':     return args[0] === null || args[0] === undefined;
    case 'isnotnull': case 'is_not_null': return args[0] !== null && args[0] !== undefined;
    case 'isnum':     return args[0] !== null && args[0] !== '' && !isNaN(Number(args[0]));
    case 'isstr':     return typeof args[0] === 'string';
    case 'isbool':    return typeof args[0] === 'boolean';
    case 'typeof': {
      const v = args[0];
      if (v === null || v === undefined) return 'null';
      if (typeof v === 'boolean') return 'boolean';
      if (!isNaN(Number(v)) && v !== '') return 'number';
      if (Array.isArray(v)) return 'array';
      return 'string';
    }
    case 'tonumber': case 'toint': case 'tofloat': {
      const n = Number(args[0]);
      return isNaN(n) ? null : n;
    }
    case 'tostring': return args[0] === null || args[0] === undefined ? null : String(args[0]);
    case 'tobool':   return Boolean(args[0]);

    // ── String functions ──────────────────────────────────────────────────────
    case 'upper':     return s0().toUpperCase();
    case 'lower':     return s0().toLowerCase();
    case 'trim':      return s0().trim();
    case 'ltrim':     return s0().trimStart();
    case 'rtrim':     return s0().trimEnd();
    case 'len': case 'length': return s0().length;
    case 'substr': case 'substring': {
      const str = s0();
      const start = Number(args[1]) || 0;
      const len   = args[2] !== undefined ? Number(args[2]) : undefined;
      return len !== undefined ? str.substr(start, len) : str.substr(start);
    }
    case 'left':   return s0().slice(0, Number(args[1]) || 0);
    case 'right':  { const k = Number(args[1]) || 0; return k > 0 ? s0().slice(-k) : ''; }
    case 'replace': {
      const re = safeRegex(String(args[1] ?? ''), 'gi');
      return re ? s0().replace(re, String(args[2] ?? '')) : s0();
    }
    case 'split':  return s0().split(String(args[1] ?? ','));
    case 'concat': return args.map(a => String(a ?? '')).join('');
    case 'join':   return (Array.isArray(args[0]) ? args[0] : [args[0]]).join(String(args[1] ?? ','));
    // repeat/padleft/padright: cap the OUTPUT length. These run per-row across up to
    // 10k fetched rows, and the count/length comes straight from request-controlled
    // query text — an uncapped `repeat("A", 5000000)` (or pad to a huge width) stays
    // under JS's per-string RangeError yet multiplies across rows into tens of GB,
    // OOM-crashing the worker (uncatchable, so the eval try/catch doesn't help). Cap
    // each produced string to MAX_EVAL_STR — generous for any real derived field.
    case 'repeat': {
      const base = s0();
      if (!base.length) return '';
      const want = Math.max(0, Number(args[1]) || 0);
      const n = Math.min(want, Math.floor(EXQL_MAX_EVAL_STR / base.length));
      return base.repeat(n);
    }
    case 'reverse': return s0().split('').reverse().join('');
    case 'padleft':  return s0().padStart(Math.min(Math.max(0, Number(args[1]) || 0), EXQL_MAX_EVAL_STR), String(args[2] ?? ' '));
    case 'padright': return s0().padEnd(Math.min(Math.max(0, Number(args[1]) || 0), EXQL_MAX_EVAL_STR), String(args[2] ?? ' '));
    case 'contains': return s0().toLowerCase().includes(String(args[1] ?? '').toLowerCase());
    case 'startswith': return s0().toLowerCase().startsWith(String(args[1] ?? '').toLowerCase());
    case 'endswith':   return s0().toLowerCase().endsWith(String(args[1] ?? '').toLowerCase());
    case 'indexof':    return s0().indexOf(String(args[1] ?? ''));
    case 'count_substr': {
      const hay = s0(), needle = String(args[1] ?? '');
      if (!needle) return 0;
      let c = 0, p = 0;
      while ((p = hay.indexOf(needle, p)) !== -1) { c++; p += needle.length; }
      return c;
    }
    case 'urldecode': {
      try { return decodeURIComponent(s0().replace(/\+/g, ' ')); } catch { return args[0]; }
    }
    case 'urlencode': {
      try { return encodeURIComponent(s0()); } catch { return args[0]; }
    }
    case 'base64decode': {
      try { return Buffer.from(s0(), 'base64').toString('utf8'); } catch { return null; }
    }
    case 'base64encode': {
      return Buffer.from(s0()).toString('base64');
    }
    case 'htmlencode': return s0().replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    case 'md5':    return createHash('md5').update(s0()).digest('hex');
    case 'sha1':   return createHash('sha1').update(s0()).digest('hex');
    case 'sha256': return createHash('sha256').update(s0()).digest('hex');
    case 'match': case 'regex_match': {
      return safeRegex(String(args[1] ?? ''), 'i')?.test(s0()) ?? false;
    }
    case 'like': {
      const pattern = '^' + String(args[1] ?? '').replace(/%/g, '.*').replace(/_/g, '.') + '$';
      return safeRegex(pattern, 'i')?.test(s0()) ?? false;
    }
    case 'extract': {
      try {
        const jsPattern = String(args[1] ?? '').replace(/\(\?P</g, '(?<');
        const m = s0().match(safeRegex(jsPattern, 'i') ?? /(?:)/);
        const groupName = String(args[2] ?? '');
        return groupName && m?.groups ? (m.groups[groupName] ?? null) : (m?.[1] ?? null);
      } catch { return null; }
    }
    case 'printf': case 'format_str': {
      // Simple sprintf: %s %d %f
      let out = String(args[0] ?? '');
      let ai = 1;
      out = out.replace(/%([sdf])/g, (_, spec) => {
        const val = args[ai++];
        if (spec === 'd') return String(Math.round(Number(val) || 0));
        if (spec === 'f') return (Number(val) || 0).toFixed(2);
        return String(val ?? '');
      });
      return out;
    }

    // ── Math functions ────────────────────────────────────────────────────────
    case 'abs':     return Math.abs(n0());
    case 'round':   return parseFloat((n0()).toFixed(Number(args[1]) || 0));
    case 'floor':   return Math.floor(n0());
    case 'ceil': case 'ceiling': return Math.ceil(n0());
    case 'sqrt':    return Math.sqrt(n0());
    case 'pow':     return Math.pow(n0(), Number(args[1]) || 0);
    case 'log':     return n0() > 0 ? Math.log(n0()) : null;
    case 'log2':    return n0() > 0 ? Math.log2(n0()) : null;
    case 'log10':   return n0() > 0 ? Math.log10(n0()) : null;
    case 'exp':     return Math.exp(n0());
    case 'sign':    return Math.sign(n0());
    case 'mod':     { const d = Number(args[1]) || 1; return n0() % d; }
    case 'min':     return Math.min(...args.map(a => Number(a) || 0));
    case 'max':     return Math.max(...args.map(a => Number(a) || 0));
    case 'clamp':   return Math.min(Math.max(n0(), Number(args[1]) || 0), Number(args[2]) || Infinity);
    case 'random':  return Math.random();
    case 'pi':      return Math.PI;
    case 'e':       return Math.E;
    case 'infinity': return Infinity;
    case 'sigfig': {
      const digits = Number(args[1]) || 3;
      return parseFloat(n0().toPrecision(digits));
    }
    case 'exact':   return args[0];

    // ── IP / Network functions ────────────────────────────────────────────────
    case 'cidrmatch': {
      const cidr = String(args[0] ?? ''), ip = String(args[1] ?? '');
      try {
        const [network, bits] = cidr.split('/');
        const bitsN = parseInt(bits, 10);
        if (!bits || isNaN(bitsN) || bitsN < 0 || bitsN > 32) return false;
        // /0 must match everything (mask 0). `1 << 32` wraps to `1 << 0 = 1` in
        // JS, so the general formula produced 0xFFFFFFFF (match nothing) for /0.
        const mask = bitsN === 0 ? 0 : bitsN === 32 ? 0xFFFFFFFF : (~((1 << (32 - bitsN)) - 1)) >>> 0;
        const netInt = ipv4ToInt(network);
        const ipInt  = ipv4ToInt(ip);
        // A malformed/IPv6 value must not be treated as 0.0.0.0 (which would
        // false-match any 0.0.0.0/N CIDR); ipv4ToInt returns null on invalid input.
        if (netInt === null || ipInt === null) return false;
        return (netInt & mask) === (ipInt & mask);
      } catch { return false; }
    }
    case 'ip_to_int': case 'iptoint': return ipv4ToInt(s0());
    case 'int_to_ip': case 'intoip': {
      const n = Number(args[0]) >>> 0;
      return [(n >>> 24), (n >>> 16) & 0xFF, (n >>> 8) & 0xFF, n & 0xFF].join('.');
    }
    case 'ip_version': {
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s0())) return 4;
      if (/:[0-9a-f:/]+/i.test(s0())) return 6;
      return null;
    }
    case 'is_private_ip': {
      const ip = s0();
      return exprFunction('cidrmatch', ['10.0.0.0/8', ip], row)
          || exprFunction('cidrmatch', ['172.16.0.0/12', ip], row)
          || exprFunction('cidrmatch', ['192.168.0.0/16', ip], row);
    }

    // ── Time functions ────────────────────────────────────────────────────────
    case 'now':           return new Date().toISOString();
    case 'now_epoch':     return Math.floor(Date.now() / 1000);
    case 'toepoch': case 'to_epoch': case 'epoch': {
      const d = new Date(args[0]);
      return isNaN(d.getTime()) ? null : Math.floor(d.getTime() / 1000);
    }
    case 'fromepoch': case 'from_epoch': case 'from_unix': {
      const d = new Date((Number(args[0]) || 0) * 1000);
      return isNaN(d.getTime()) ? null : d.toISOString();
    }
    case 'age': case 'age_seconds': {
      const ts = new Date(args[0]);
      return isNaN(ts.getTime()) ? null : Math.round((Date.now() - ts.getTime()) / 1000);
    }
    case 'age_minutes': {
      const ts = new Date(args[0]);
      return isNaN(ts.getTime()) ? null : Math.round((Date.now() - ts.getTime()) / 60000);
    }
    case 'age_hours': {
      const ts = new Date(args[0]);
      return isNaN(ts.getTime()) ? null : Math.round((Date.now() - ts.getTime()) / 3600000);
    }
    case 'age_days': {
      const ts = new Date(args[0]);
      return isNaN(ts.getTime()) ? null : Math.round((Date.now() - ts.getTime()) / 86400000);
    }
    case 'strftime': {
      // Convention: strftime(timestamp_field, format_string)
      // args[0] = date value, args[1] = format string (e.g. "%Y-%m-%d")
      const d = args[0] ? new Date(args[0]) : new Date();
      if (isNaN(d.getTime())) return null;
      const fmt = args[1] != null ? String(args[1]) : '%Y-%m-%d';
      // Simple subset of strftime
      return fmt
        .replace('%Y', String(d.getUTCFullYear()))
        .replace('%y', String(d.getUTCFullYear()).slice(-2))
        .replace('%m', String(d.getUTCMonth() + 1).padStart(2, '0'))
        .replace('%d', String(d.getUTCDate()).padStart(2, '0'))
        .replace('%H', String(d.getUTCHours()).padStart(2, '0'))
        .replace('%M', String(d.getUTCMinutes()).padStart(2, '0'))
        .replace('%S', String(d.getUTCSeconds()).padStart(2, '0'))
        .replace('%w', String(d.getUTCDay()))
        .replace('%W', String(Math.floor((d.getUTCDate() + new Date(d.getUTCFullYear(), d.getUTCMonth(), 1).getUTCDay()) / 7)))
        .replace('%j', String(Math.ceil((d.getTime() - new Date(d.getUTCFullYear(), 0, 0).getTime()) / 86400000)))
        .replace('%s', String(Math.floor(d.getTime() / 1000)));
    }
    case 'dateadd': {
      const ts = new Date(args[2] ?? Date.now());
      const n = Number(args[1]) || 0;
      // Unit case is significant (mirrors the bin/bucket span parser): 'M' = month,
      // 'm' = minute. The old `String(unit).toLowerCase()` + `unit[0]` collapsed
      // 'M'/"month" onto 'm' → a 1-MINUTE add, and had no month/year entry at all
      // ('y'/"year" fell through to a silent no-op). Resolve month/year calendar-aware
      // (honoring month lengths + year boundaries via Date normalization); the rest
      // stay fixed spans.
      const rawUnit = String(args[0] ?? "");
      const lu = rawUnit.toLowerCase();
      if (rawUnit === "M" || lu === "month" || lu === "months") {
        const d = new Date(ts.getTime()); d.setUTCMonth(d.getUTCMonth() + n); return d.toISOString();
      }
      if (lu === "y" || lu === "year" || lu === "years") {
        const d = new Date(ts.getTime()); d.setUTCFullYear(d.getUTCFullYear() + n); return d.toISOString();
      }
      const ms: Record<string, number> = { s: 1000, m: 60000, h: 3600000, d: 86400000, w: 604800000 };
      return new Date(ts.getTime() + (ms[lu[0]] ?? 0) * n).toISOString();
    }
    case 'datediff': {
      const d1 = new Date(args[2] ?? Date.now()), d2 = new Date(args[1]);
      // Same 'M'=month / 'm'=minute case-sensitivity as dateadd. Month/year diffs are
      // month-boundary-crossing counts (T-SQL DATEDIFF semantics), not ms/60/…; the
      // old code returned `datediff("month", …)` in MINUTES.
      const rawUnit = String(args[0] ?? "");
      const lu = rawUnit.toLowerCase();
      if (rawUnit === "M" || lu === "month" || lu === "months") {
        return (d1.getUTCFullYear() * 12 + d1.getUTCMonth()) - (d2.getUTCFullYear() * 12 + d2.getUTCMonth());
      }
      if (lu === "y" || lu === "year" || lu === "years") {
        return d1.getUTCFullYear() - d2.getUTCFullYear();
      }
      const diff = (d1.getTime() - d2.getTime()) / 1000;
      const divs: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400, w: 604800 };
      return Math.round(diff / (divs[lu[0]] ?? 1));
    }
    case 'startofday': {
      const d = new Date(args[0] ?? Date.now());
      return new Date(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()).toISOString();
    }
    case 'startofweek': {
      const d = new Date(args[0] ?? Date.now());
      const day = d.getUTCDay();
      return new Date(d.getTime() - day * 86400000).toISOString();
    }
    case 'startofmonth': {
      const d = new Date(args[0] ?? Date.now());
      return new Date(d.getUTCFullYear(), d.getUTCMonth(), 1).toISOString();
    }

    // ── Multi-value field functions ───────────────────────────────────────────
    case 'mvcount':  return Array.isArray(args[0]) ? args[0].length : (args[0] !== null && args[0] !== undefined ? 1 : 0);
    case 'mvindex':  return Array.isArray(args[0]) ? args[0][Number(args[1]) || 0] : args[0];
    case 'mvjoin':   return (Array.isArray(args[0]) ? args[0] : [args[0]]).join(String(args[1] ?? ','));
    case 'mvappend': return [...(Array.isArray(args[0]) ? args[0] : [args[0]]), ...args.slice(1)];
    case 'mvdedup':  { const arr = Array.isArray(args[0]) ? args[0] : [args[0]]; return [...new Set(arr)]; }
    case 'mvsort':   { const arr = [...(Array.isArray(args[0]) ? args[0] : [args[0]])]; return arr.sort(); }
    case 'mvzip': {
      const a = Array.isArray(args[0]) ? args[0] : [args[0]];
      const b = Array.isArray(args[1]) ? args[1] : [args[1]];
      const d = String(args[2] ?? ',');
      return a.map((v, i) => `${v}${d}${b[i] ?? ''}`);
    }
    case 'mvmap': {
      // mvmap(field, "upper") — apply a named function to each element
      const arr = Array.isArray(args[0]) ? args[0] : [args[0]];
      const fn  = String(args[1] ?? 'tostring').toLowerCase();
      return arr.map(v => exprFunction(fn, [v], row));
    }
    case 'mvfilter': {
      const arr = Array.isArray(args[0]) ? args[0] : [args[0]];
      const re = safeRegex(String(args[1] ?? ''), 'i');
      return re ? arr.filter(v => re.test(String(v))) : arr;
    }

    // ── Stat-like scalar functions ────────────────────────────────────────────
    case 'arr_sum':  return (Array.isArray(args[0]) ? args[0] : [args[0]]).reduce((s, v) => s + (Number(v) || 0), 0);
    case 'arr_avg': {
      const arr2 = Array.isArray(args[0]) ? args[0] : [args[0]];
      return arr2.length ? arr2.reduce((s, v) => s + (Number(v) || 0), 0) / arr2.length : null;
    }
    // Manual reduce instead of Math.min/max(...arr) — the spread
    // stack-overflows once the array is in the ~100 k range, which an ExQL
    // arr_min / arr_max over a large IOC list or grouped-array column
    // will hit.
    case 'arr_min': {
      const a = Array.isArray(args[0]) ? args[0] : [args[0]];
      if (a.length === 0) return null;
      let m = Number(a[0]) || 0;
      for (let i = 1; i < a.length; i++) { const v = Number(a[i]) || 0; if (v < m) m = v; }
      return m;
    }
    case 'arr_max': {
      const a = Array.isArray(args[0]) ? args[0] : [args[0]];
      if (a.length === 0) return null;
      let m = Number(a[0]) || 0;
      for (let i = 1; i < a.length; i++) { const v = Number(a[i]) || 0; if (v > m) m = v; }
      return m;
    }

    default: return null;
  }
}
