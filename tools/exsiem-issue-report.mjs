// ExSIEM issue report — one uploadable file describing what went wrong.
//
// WHAT THIS IS FOR
// ----------------
// You hit a problem on the platform. Instead of describing it from memory and
// pasting fragments of logs, you run one command and get one file:
//
//     npm run issue:report -- --note="alerts stopped appearing after the upgrade"
//     → /var/log/exsiem/exsiem-issue-2026-08-07T23-40-11Z.md
//
// Upload that file and everything needed to work the issue is in it: the live
// state of every service, the recent errors with duplicates collapsed, the
// restart and crash history, the configuration shape, and the versions. It is
// written as Markdown so it is readable on its own, without tooling.
//
// SAFE TO UPLOAD — THIS IS THE POINT
// ----------------------------------
// The report is built to leave a machine. This codebase reads ~380 environment
// variables and dozens of them carry secrets (FIELD_ENCRYPTION_KEY,
// SESSION_SECRET, ANTHROPIC_API_KEY, AWS_SECRET_ACCESS_KEY, LDAP_BIND_PASSWORD,
// SAML_PRIVATE_KEY, CLUSTER_KEY, …), and log lines routinely contain connection
// strings and bearer tokens. So redaction is not a filter applied at the end —
// it is applied to every string that enters the document, through two
// independent layers:
//
//   1. BY NAME  — a variable whose name looks secret never has its value read.
//   2. BY SHAPE — every string that survives is still scanned for things that
//                 LOOK like credentials (JWTs, sk-… keys, AKIA…, hex/base64
//                 blobs, user:pass@host) and those are masked.
//
// Layer 2 exists because layer 1 cannot know about the secret someone adds
// next week. Neither layer is trusted alone.
//
// Diagnostic value is kept where it is safe to keep it: a database URL is
// reported as postgresql://exsiem:***@127.0.0.1:5432/exsiem, because the host,
// port, user and database name are what you actually need to see, and the
// password is the only part that must not travel.
//
// USAGE
//   npm run issue:report                          # everything, last 6 hours
//   npm run issue:report -- --note="what I did"   # include your description
//   npm run issue:report -- --hours=24            # widen the window
//   npm run issue:report -- --out=./issue.md      # somewhere other than /var/log
//
// Exit codes: 0 = report written   2 = could not write a report
//
//Stump Industries, LLC
import fs from "fs";
import os from "os";
import path from "path";
import crypto from "crypto";
import { execFileSync } from "child_process";
import { fileURLToPath } from "url";
import {
  takeSnapshot, diffSnapshots, resolveLogDir, summariseEvents, findPgLog, tailNewLines, PG_LOG_PATTERN,
} from "./service-health-recorder.mjs";

const MB = 1024 * 1024;

// ── Redaction, layer 1: by name ──────────────────────────────────────────────
// Anything matching this never has its value printed. Deliberately broad: a
// false positive costs one line of diagnostic detail, a false negative leaks a
// key. Tested directly in tests/exsiem-issue-report.test.ts against the real
// variable names this codebase reads.

// `_KEY_PATH` / `_KEY_FILE` / `_CERT_PATH` are withheld too even though a
// filesystem path is not itself a secret. Two reasons: deployments do put PEM
// material directly into variables named like paths (SAML_CERT is a real
// example), and EXSIEM_COLD_MASTER_KEY_FILE differs from EXSIEM_COLD_MASTER_KEY
// by one suffix. Losing a path from the report costs one line of diagnostics;
// the "set (N chars)" entry still shows it is configured.
export const SECRET_NAME_PATTERN =
  /(SECRET|PASSWORD|PASSWD|^PWD$|_PWD|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|_KEY($|_PATH|_FILE)|^KEY$|KEY_RING|MASTER_KEY|CREDENTIAL|_CERT($|_PATH|_FILE)|_CA($|_PATH|_FILE)|SALT|SIGNATURE|SESSION|COOKIE|AUTH(?!_USER_CACHE)|BEARER|LICENSE|ENROLLMENT|DSN)/i;

// URLs are not secret in themselves and their host/port/database are the most
// useful facts in the whole report — so they are kept, with credentials masked.
export const URL_NAME_PATTERN = /(_URL$|^DATABASE_URL$|^REDIS_URL$|ENDPOINT$|_BASE$|BROKERS$|^LDAP_HOST$)/i;

// ── Redaction, layer 2: by shape ─────────────────────────────────────────────
// Applied to every string in the document, including ones layer 1 already
// approved and every line of every log excerpt.

const SHAPE_RULES = [
  // credentials embedded in a URL — keep scheme/user/host, drop the password
  // The username may be EMPTY: `redis://:hunter2@redis:6379` is exactly the
  // shape deploy/docker-compose.yml builds for REDIS_URL, and a rule that
  // required one or more user characters left that password standing.
  [/\b([a-z][a-z0-9+.-]*:\/\/)([^:/@\s]*):([^@/\s]+)@/gi, "$1$2:***@"],
  // Bearer/Basic FIRST. The generic header rule below stops at whitespace, so
  // running it first on "authorization: Bearer <token>" would mask the word
  // "Bearer" and leave the token standing — which is exactly what it did until
  // tests/exsiem-issue-report.test.ts caught it. Order is load-bearing here.
  [/\bBearer\s+[A-Za-z0-9._~+/-]{8,}=*/gi, "Bearer ***"],
  [/\bBasic\s+[A-Za-z0-9+/]{8,}=*/gi, "Basic ***"],
  // Any remaining authorization header: consume the WHOLE value, to the closing
  // quote or end of line, never just the first whitespace-delimited word.
  [/\b(authorization|proxy-authorization)(["']?\s*[:=]\s*)(["']?)([^"'\n,}]+)/gi, "$1$2$3***"],
  // JSON/KV fields whose KEY says secret, whatever the value looks like
  [/(["']?(?:password|passwd|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|client[-_]?secret|credential|signature|session[-_]?secret)["']?\s*[:=]\s*)(["']?)([^"'\s,;}&]{3,})\2/gi, "$1$2***$2"],
  // ExSIEM's own API keys: `exs_` / `exsiem_` + 64 hex. `_` is a word
  // character, so the bare-hex rule below never saw a `\b` in front of the hex
  // and `x-api-key: exs_<64 hex>` passed through a bundle untouched.
  [/\bexs(?:iem)?_[0-9a-f]{32,}/gi, (m) => `${m.slice(0, m.indexOf("_") + 1)}***`],
  // NAME=value where the NAME is secret-bearing — this is layer 1's knowledge
  // applied to free text, and it is not optional.
  //
  // Found by a planted-secret test against a real bundle: `ps auxww` captures
  // full command lines, so a process started as
  //     LDAP_BIND_PASSWORD=hunter2 node dist/index.js
  // puts the password in the process table, and from there into the bundle. No
  // shape rule can catch it, because `hunter2` does not look like anything.
  // The same applies to `--password=x` and `-p x` style arguments and to any
  // `.env` content that gets echoed into a log.
  [/\b([A-Za-z][A-Za-z0-9_]{2,})=(\S+)/g,
    (m, name, val) => (SECRET_NAME_PATTERN.test(name) && !URL_NAME_PATTERN.test(name) ? `${name}=***` : m)],
  [/(--|-{1,2})(password|passwd|pass|secret|token|api-?key|access-?key|private-?key|client-?secret|credential|auth)([= ])(\S+)/gi,
    "$1$2$3***"],
  // vendor-shaped keys
  [/\bsk-[A-Za-z0-9_-]{16,}/g, "sk-***"],
  [/\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}/g, "$1_***"],
  [/\bgithub_pat_[A-Za-z0-9_]{20,}/g, "github_pat_***"],
  [/\bAKIA[0-9A-Z]{12,}/g, "AKIA***"],
  [/\bASIA[0-9A-Z]{12,}/g, "ASIA***"],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}/g, "xox*-***"],
  [/\bAIza[0-9A-Za-z_-]{30,}/g, "AIza***"],
  [/\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g, "SG.***"],
  // JWTs
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, "eyJ***.***.***"],
  // PEM blocks
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "-----BEGIN PRIVATE KEY----- *** -----END PRIVATE KEY-----"],
  // Bare high-entropy blobs — the last resort, for secrets with no recognisable
  // vendor prefix. The threshold is 32, not 40, because `openssl rand -hex 16`
  // and a 32-byte URL-safe base64 token are both extremely common ways to
  // generate a key and both sit under 40 characters.
  //
  // The threshold was set by measurement, not taste. Across 80MB of this
  // system's real application logs there are ZERO 32-char hex strings and the
  // only 32-39 char base64 matches are fragments of VAPID keys — i.e. key
  // material that SHOULD be redacted. So lowering 40 → 32 costs no real
  // diagnostic detail here.
  //
  // Known and accepted trade-off: an MD5 file hash is also 32 hex characters
  // and is indistinguishable by shape from a 16-byte key, so malware hashes in
  // a report will read as `<32-char hex redacted>`. Masking a hash is a smaller
  // harm than leaking a key, and the placeholder still shows something was
  // there. Full 40-char git SHAs are affected the same way; the report's own
  // git fields use --short, so this only touches SHAs quoted inside log lines.
  //
  // UUIDs are unaffected: their hyphens break every run below 32 characters,
  // and a lowercase UUID fails the mixed-case requirement of the base64 rule.
  // Lookarounds instead of \b so a hex run that follows a `_` or `-` (a
  // vendor prefix) is still caught; a letter or digit on either side still
  // means "part of a longer token" and is left alone.
  [/(?<![0-9A-Za-z])[0-9a-f]{32,}(?![0-9A-Za-z])/gi, (m) => `<${m.length}-char hex redacted>`],
  [/\b(?=[A-Za-z0-9+/_-]*[A-Z])(?=[A-Za-z0-9+/_-]*[a-z])(?=[A-Za-z0-9+/_-]*[0-9])[A-Za-z0-9+/_-]{32,}={0,2}\b/g, (m) => `<${m.length}-char blob redacted>`],
  // email addresses — useful to know one was involved, not whose
  [/\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g, "$1***$2"],
];

export function redact(input) {
  if (input === null || input === undefined) return input;
  let s = String(input);
  for (const [re, to] of SHAPE_RULES) s = s.replace(re, to);
  return s;
}

// Recursively redact an object's string values so a snapshot can be embedded
// whole without auditing every field by hand.
export function redactDeep(value, depth = 0) {
  if (depth > 12) return "<too deep>";
  if (typeof value === "string") return redact(value);
  if (Array.isArray(value)) return value.map((v) => redactDeep(v, depth + 1));
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = SECRET_NAME_PATTERN.test(k) && !URL_NAME_PATTERN.test(k) ? "***" : redactDeep(v, depth + 1);
    }
    return out;
  }
  return value;
}

// A URL with its password masked but everything diagnostically useful intact.
export function safeUrl(raw) {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    if (u.password) u.password = "***";
    return redact(u.toString());
  } catch {
    return redact(raw);
  }
}

// ── Environment ──────────────────────────────────────────────────────────────
// Reports the SHAPE of the configuration: what is set, and the values of the
// things that are safe to show. Never dumps process.env.

/**
 * Environment variables whose VALUE may appear in an uploadable bundle.
 *
 * An ALLOWLIST, because the previous denylist was only as good as its two name
 * patterns and everything unmatched fell through to `shown`. Measured on a
 * synthetic but realistic environment, the bundle disclosed the host FQDN
 * (`prod-siem-01.internal.acme.corp`), the service account (`USER`, `LOGNAME`),
 * the home path, and the Kubernetes API address — while `PWD` happened to be
 * hidden only because its NAME matches the password pattern. Protection by
 * coincidence is not protection, and `tools/collect-logs.mjs` tells the customer
 * the bundle is "Safe to upload".
 *
 * The inversion is the point: a variable nobody has thought about is now
 * reported as set/unset rather than printed. Adding a new deployment knob can no
 * longer silently widen what leaves the customer's network.
 *
 * Entries here must be non-identifying: they describe the SHAPE of a
 * deployment, never who or where it is.
 */
export const ENV_VALUE_ALLOWLIST = new Set([
  // Runtime posture
  "NODE_ENV", "TZ", "LANG", "LC_ALL", "PORT", "EXSIEM_MODE", "LOG_LEVEL",
  // Cluster / capacity shape — the numbers that explain a performance report
  "CLUSTER_WORKERS", "CLUSTER_WORKERS_MAX", "WORKER_INDEX",
  "DB_POOL_MAX", "DB_POOL_MIN", "DB_IDLE_TIMEOUT", "DB_MAX_CONNECTIONS",
  "COPY_POOL_SIZE", "INTERACTIVE_POOL_SIZE", "BATCH_MAX_WAIT_MS",
  // Feature switches that change which code path ran
  "EXSIEM_OFFLINE", "ENABLE_TRGM_INDEXES", "INGEST_SPOOL_ENABLED",
  "INGEST_FAST_COMMIT", "SYSLOG_STAGING_TABLE", "FAST_LANE",
  // Node's own knobs, which explain OOM and GC reports
  "NODE_OPTIONS", "UV_THREADPOOL_SIZE",
]);

/** Names that are pure host/user/path identity — never shown, not even clipped. */
const IDENTITY_NAME_PATTERN =
  /(^HOSTNAME$|^HOST$|^COMPUTERNAME$|^USER$|^USERNAME$|^LOGNAME$|^HOME$|^PWD$|^OLDPWD$|^PATH$|^SHELL$|^TMPDIR$|^MAIL$|^SSH_|^KUBERNETES_|^AWS_|^AZURE_|^GOOGLE_|^GCP_|_HOST$|_HOSTNAME$|_USER$|_ACCOUNT$|_TENANT$|_DOMAIN$)/i;

export function describeEnv(env = process.env) {
  const shown = [];
  const setButHidden = [];
  for (const name of Object.keys(env).sort()) {
    const value = env[name];
    if (value === undefined || value === "") continue;

    // Secrets are classified FIRST. The identity pattern below matches whole
    // provider prefixes (^AWS_, ^AZURE_, …), and a secret that happens to sit
    // under one — AWS_SECRET_ACCESS_KEY is the obvious case — must still be
    // reported with its length, which is the diagnostic that distinguishes "the
    // key is empty" from "the key is wrong". Neither branch prints the value, so
    // the order costs nothing in disclosure and keeps the length.
    if (SECRET_NAME_PATTERN.test(name)) {
      // Length is safe and genuinely diagnostic — "FIELD_ENCRYPTION_KEY is set,
      // 12 chars" explains a failure that "it is set" does not.
      setButHidden.push([name, `set (${value.length} chars)`]);
      continue;
    }
    // URL-named variables keep their existing credential-masking treatment: the
    // host/port/database of a connection string is the single most useful fact
    // in a support report, and safeUrl already strips the credentials. Checked
    // before the identity pattern so its `_HOST$` rule does not swallow
    // LDAP_HOST, which URL_NAME_PATTERN names explicitly.
    if (URL_NAME_PATTERN.test(name) && !/PRIVATE_KEY|SECRET|PASSWORD/i.test(name)) {
      shown.push([name, safeUrl(value)]);
      continue;
    }
    if (IDENTITY_NAME_PATTERN.test(name)) {
      setButHidden.push([name, "set"]);
      continue;
    }
    if (!ENV_VALUE_ALLOWLIST.has(name)) {
      // The default for anything unrecognised. Its presence is still reported,
      // because "is X configured at all" is most of the diagnostic value and
      // costs nothing to disclose.
      setButHidden.push([name, "set"]);
      continue;
    }
    // Allowlisted. Layer 2 still gets a look, and long values are clipped so a
    // stray blob cannot ride along in the tail of one.
    const safe = redact(value);
    shown.push([name, safe.length > 200 ? safe.slice(0, 200) + " …<clipped>" : safe]);
  }
  return { shown, setButHidden };
}

// ── Log reading ──────────────────────────────────────────────────────────────

function readTail(file, maxBytes) {
  try {
    const st = fs.statSync(file);
    const start = Math.max(0, st.size - maxBytes);
    const fd = fs.openSync(file, "r");
    try {
      const buf = Buffer.alloc(st.size - start);
      fs.readSync(fd, buf, 0, buf.length, start);
      const text = buf.toString("utf8");
      // A partial first line from mid-file is noise; drop it.
      return { text: start > 0 ? text.slice(text.indexOf("\n") + 1) : text, truncated: start > 0, size: st.size };
    } finally { fs.closeSync(fd); }
  } catch (e) {
    return { text: "", truncated: false, size: 0, error: e?.code ?? String(e) };
  }
}

// Read a whole log STREAM, not a single file.
//
// server/logger.ts gives each cluster worker its own file
// (ExSIEM-error-2026-08-08-w3.log) because a shared filename made N workers
// race their rotations and lose data. That means the ExSIEM.error symlink only
// ever points at ONE writer's file, so reading it alone would make every
// worker's errors invisible — in the tool whose entire job is surfacing errors.
//
// So this globs the stream instead: the primary's dated file and every worker's,
// newest first, merged under one byte budget. The symlink itself is skipped
// rather than followed, since its target is already in the glob and following it
// would double-count.
function readStream(logDir, matches, maxBytes) {
  let names;
  try { names = fs.readdirSync(logDir); }
  catch (e) { return { text: "", truncated: false, size: 0, files: [], error: e?.code ?? String(e) }; }

  const candidates = [];
  for (const name of names) {
    if (!matches(name)) continue;
    let st;
    try { st = fs.lstatSync(path.join(logDir, name)); } catch { continue; }
    if (!st.isFile()) continue;                       // skips the symlink
    candidates.push({ name, mtime: st.mtimeMs, size: st.size });
  }
  // Newest first, so a tight budget keeps the most recent evidence.
  candidates.sort((a, b) => b.mtime - a.mtime);

  let budget = maxBytes;
  let text = "";
  let truncated = false;
  let total = 0;
  const used = [];
  for (const c of candidates) {
    total += c.size;
    if (budget <= 0) { truncated = true; continue; }
    const part = readTail(path.join(logDir, c.name), budget);
    if (part.error) continue;
    if (part.truncated) truncated = true;
    text += part.text;
    budget -= Buffer.byteLength(part.text);
    used.push(c.name);
  }
  return { text, truncated, size: total, files: used, error: null };
}

function parseTs(ts) {
  // winston writes 'YYYY-MM-DD HH:mm:ss.SSS' in local time.
  if (!ts || typeof ts !== "string") return null;
  const m = ts.match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})/);
  if (!m) return null;
  const [, y, mo, d, h, mi, s] = m.map(Number);
  return new Date(y, mo - 1, d, h, mi, s).getTime();
}

// Collapse duplicates. A crash loop writes the same stack 5,000 times; showing
// it 5,000 times makes the report unreadable and hides the one line that
// differs. Group, count, keep first and last seen.
export function groupLogLines(text, sinceMs) {
  const groups = new Map();
  let parsed = 0, skipped = 0, outOfWindow = 0;
  for (const raw of text.split("\n")) {
    if (!raw.trim()) continue;
    let o;
    try { o = JSON.parse(raw); } catch { skipped++; continue; }
    parsed++;
    const t = parseTs(o.timestamp);
    if (sinceMs && t && t < sinceMs) { outOfWindow++; continue; }
    // Key on the stable parts. Numbers inside a message are usually ids or
    // counts, and keying on them would defeat the grouping entirely.
    const shape = String(o.message ?? "").replace(/\b\d+\b/g, "N").replace(/\b[0-9a-f-]{16,}\b/gi, "ID");
    const key = `${o.level}|${o.service ?? ""}|${o.event ?? ""}|${shape}`;
    const g = groups.get(key) ?? {
      level: o.level, service: o.service ?? "", event: o.event ?? "",
      message: o.message ?? "", count: 0, first: o.timestamp, last: o.timestamp, sample: o,
    };
    g.count++;
    g.last = o.timestamp;
    groups.set(key, g);
  }
  const order = { error: 0, warn: 1, http: 2, info: 3, debug: 4 };
  return {
    groups: [...groups.values()].sort((a, b) =>
      (order[a.level] ?? 9) - (order[b.level] ?? 9) || b.count - a.count),
    parsed, skipped, outOfWindow,
  };
}

// ── Report assembly ──────────────────────────────────────────────────────────

function h(level, text) { return `${"#".repeat(level)} ${text}\n`; }

function table(headers, rows) {
  if (rows.length === 0) return "_none_\n\n";
  const esc = (v) => String(v ?? "").replace(/\|/g, "\\|").replace(/\n/g, " ");
  return [
    `| ${headers.join(" | ")} |`,
    `| ${headers.map(() => "---").join(" | ")} |`,
    ...rows.map((r) => `| ${r.map(esc).join(" | ")} |`),
    "",
  ].join("\n") + "\n";
}

function gitFacts() {
  const run = (args) => {
    try { return execFileSync("git", args, { encoding: "utf8", timeout: 5000, stdio: ["ignore", "pipe", "ignore"] }).trim(); }
    catch { return null; }
  };
  return {
    commit: run(["rev-parse", "--short", "HEAD"]),
    branch: run(["rev-parse", "--abbrev-ref", "HEAD"]),
    describe: run(["describe", "--tags", "--always", "--dirty"]),
    dirty: run(["status", "--porcelain"]) ? "yes — working tree has uncommitted changes" : "no",
    lastCommit: run(["log", "-1", "--format=%h %cI %s"]),
  };
}

function pkgVersion() {
  try { return JSON.parse(fs.readFileSync(path.join(process.cwd(), "package.json"), "utf8")).version; }
  catch { return null; }
}

export async function buildReport(opts = {}) {
  const hours = opts.hours ?? 6;
  const logDir = opts.logDir ?? resolveLogDir();
  const sinceMs = Date.now() - hours * 3600_000;
  const perFileBytes = opts.perFileBytes ?? 8 * MB;
  const now = new Date();

  const snap = await takeSnapshot({ logDir });
  // A first-sample diff turns the snapshot into a list of things that are wrong
  // right now — the same judgement the recorder applies, reused rather than
  // reimplemented so the two can never disagree.
  const findings = diffSnapshots(null, snap);

  const out = [];
  out.push(h(1, "ExSIEM issue report"));
  out.push(`Generated ${now.toISOString()} · covering the last ${hours}h\n`);
  if (opts.note) out.push(`> **What I was doing:** ${redact(opts.note)}\n`);

  // ── verdict first ──
  const errs = findings.filter((f) => f.level === "error");
  const warns = findings.filter((f) => f.level === "warn");
  out.push(h(2, "Summary"));
  if (errs.length === 0 && warns.length === 0) {
    out.push("No faults detected at the moment this report was generated. If the problem is\n" +
             "intermittent, the log sections below cover the window before it.\n\n");
  } else {
    // Collapse by event kind. On a first run the PostgreSQL log backlog alone
    // can produce 20+ findings of one kind, which pushes everything else off
    // the screen — a summary that has to be scrolled is not a summary. Each
    // kind gets one row with a count and the most recent example; the full
    // list is in the sections below.
    const byKind = new Map();
    for (const f of [...errs, ...warns]) {
      const g = byKind.get(f.event) ?? { level: f.level, event: f.event, count: 0, latest: f };
      g.count += 1;
      g.latest = f;                                  // findings arrive in order
      byKind.set(f.event, g);
    }
    out.push(table(["", "×", "Finding", "Detail"],
      [...byKind.values()].map((g) => [
        g.level === "error" ? "✗" : "!",
        g.count > 1 ? g.count : "",
        redact(g.latest.message),
        redact(JSON.stringify(Object.fromEntries(
          Object.entries(g.latest).filter(([k]) => !["level", "message", "service", "event"].includes(k))
        ))).slice(0, 300),
      ])));
    if ([...byKind.values()].some((g) => g.count > 1)) {
      out.push(`_Repeated findings are collapsed — the × column is the count and the row shows the most recent._\n\n`);
    }
  }

  // ── service state ──
  const p = snap.postgres, r = snap.redis, c = snap.clickhouse, x = snap.exsiem, hst = snap.host, lg = snap.logs;
  out.push(h(2, "Service state"));
  out.push(table(["Service", "Status", "Detail"], [
    ["postgres", p.reachable ? (p.queryable === false ? "BOUND, NOT ANSWERING" : "up") : "DOWN",
      p.reachable
        ? (p.queryable === false ? redact(String(p.error))
          : `${p.backends}/${p.maxConnections} backends · idle-in-txn ${p.idleInTxn} · longest txn ${p.longestXactSec}s · deadlocks ${p.deadlocks} · db ${Math.round((p.dbBytes ?? 0) / MB)}MB · up since ${p.postmasterStart} · query ${p.queryLatencyMs}ms`)
        : `${p.host}:${p.port} — ${redact(String(p.error))}`],
    ["redis", r.reachable ? "up" : (r.configured === false ? "not configured" : "DOWN"),
      r.reachable ? `${r.version ?? "?"} · ${r.connectedClients ?? "?"} clients · ${Math.round((r.usedMemoryBytes ?? 0) / MB)}MB · evicted ${r.evictedKeys ?? 0} · rejected ${r.rejectedConnections ?? 0} · up ${r.uptimeSec}s`
                  : `${r.host}:${r.port} — ${redact(String(r.error))}`],
    ["clickhouse", c.configured ? (c.reachable ? "up" : "DOWN") : "not configured",
      c.configured ? `${c.host}:${c.port}${c.reachable ? ` · ${c.connectLatencyMs}ms` : ` — ${redact(String(c.error))}`}` : "—"],
    ["exsiem", x.reachable ? "up" : (x.listening ? "LISTENING, NOT HEALTHY" : "DOWN"),
      `port ${x.port} · HTTP ${x.httpStatus ?? "—"} · ${x.nodeProcesses} node process(es) · ${Math.round(x.nodeRssBytes / MB)}MB RSS${x.error ? ` · ${redact(String(x.error))}` : ""}`],
    ["host", "—",
      `${hst.cpuCount} cpu${hst.cgroupCpuLimit ? ` (cgroup limit ${hst.cgroupCpuLimit})` : ""} · load ${hst.load1}/${hst.load5}/${hst.load15} · ` +
      `mem ${Math.round((hst.memAvailableBytes ?? 0) / MB)}MB free of ${Math.round((hst.memTotalBytes ?? 0) / MB)}MB · ` +
      `disk ${Math.round((hst.diskAvailBytes ?? 0) / MB)}MB free of ${Math.round((hst.diskTotalBytes ?? 0) / MB)}MB · ` +
      `up ${Math.round((hst.uptimeSec ?? 0) / 3600)}h · oom kills ${hst.oomKills ?? 0}`],
    ["logs", lg.error ? "UNREADABLE" : "—",
      lg.error ? redact(String(lg.error))
               : `${lg.dir} · ${Math.round(lg.totalBytes / MB)}MB across ${lg.fileCount} files · largest ${lg.largest?.name ?? "—"} ${Math.round((lg.largest?.bytes ?? 0) / MB)}MB · ${lg.emptyArchives} empty archive(s)`],
  ]));

  // ── build identity ──
  const git = gitFacts();
  out.push(h(2, "Build and platform"));
  out.push(table(["Fact", "Value"], [
    ["ExSIEM version", pkgVersion() ?? "unknown"],
    ["git commit", git.commit ?? "unknown"],
    ["git branch", git.branch ?? "unknown"],
    ["git describe", git.describe ?? "unknown"],
    ["uncommitted changes", git.dirty],
    ["last commit", git.lastCommit ? redact(git.lastCommit) : "unknown"],
    ["node", process.version],
    ["platform", `${os.platform()} ${os.release()} ${os.arch()}`],
    // Hashed, matching the support bundle's inventory: the raw hostname
    // identifies the machine and must not travel, but a stable hash still
    // correlates reports from the same deployment. redact() cannot catch it —
    // a hostname carries no credential shape.
    ["hostname (sha256/12)", crypto.createHash("sha256").update(os.hostname()).digest("hex").slice(0, 12)],
    ["EXSIEM_MODE", process.env.EXSIEM_MODE ?? "(unset — standalone)"],
    ["NODE_ENV", process.env.NODE_ENV ?? "(unset)"],
    ["process uptime", `${Math.round(process.uptime())}s (this report tool)`],
  ]));

  // ── errors, grouped ──
  // The whole error STREAM across every worker, not just the symlink's target.
  const errTail = readStream(logDir,
    (n) => (n.startsWith("ExSIEM-error-") && n.endsWith(".log")) || n === "ExSIEM.error",
    perFileBytes);
  const errorFile = errTail.files.length
    ? `${logDir}/ExSIEM-error-*.log (${errTail.files.length} file(s): ${errTail.files.slice(0, 6).join(", ")}${errTail.files.length > 6 ? ", …" : ""})`
    : path.join(logDir, "ExSIEM.error");
  const errGrouped = groupLogLines(errTail.text, sinceMs);
  out.push(h(2, `Errors — ${errorFile}`));
  if (errTail.error) {
    out.push(`Could not read: \`${errTail.error}\`\n\n`);
  } else {
    out.push(`${errGrouped.parsed} entries read${errTail.truncated ? ` (tail of a ${Math.round(errTail.size / MB)}MB file)` : ""}, ` +
             `${errGrouped.groups.length} distinct after collapsing duplicates, ${errGrouped.outOfWindow} outside the ${hours}h window.\n\n`);
    out.push(table(["#", "Level", "Service", "Message", "First", "Last"],
      errGrouped.groups.slice(0, 60).map((g) => [
        g.count, g.level, redact(g.service), redact(g.message).slice(0, 220), g.first, g.last,
      ])));
    if (errGrouped.groups.length > 60) out.push(`_…and ${errGrouped.groups.length - 60} more distinct error(s) not shown._\n\n`);

    // Full detail for the worst offenders, because a grouped message loses the
    // stack trace and the stack is usually the answer.
    const top = errGrouped.groups.slice(0, 5);
    if (top.length) {
      out.push(h(3, "Full detail for the most frequent errors"));
      for (const g of top) {
        out.push(`**×${g.count}** \`${redact(g.message).slice(0, 160)}\`\n\n`);
        out.push("```json\n" + redact(JSON.stringify(redactDeep(g.sample), null, 2)).slice(0, 4000) + "\n```\n\n");
      }
    }
  }

  // ── the health record ──
  const mainFile = path.join(logDir, "ExSIEM.log");
  // Health events are written to ExSIEM.log directly by the recorder, and the
  // app writes ExSIEM-<date>[-wN].log — read both so the health record is not
  // lost in a clustered deployment.
  const mainTail = readStream(logDir,
    (n) => (/^ExSIEM-\d{4}-\d{2}-\d{2}(-w\d+)?\.log$/.test(n)) || n === "ExSIEM.log",
    perFileBytes);
  const health = summariseEvents(mainTail.text.split("\n").filter(Boolean));
  out.push(h(2, "Service health record"));
  if (health.byEvent.length === 0) {
    out.push("_The health recorder has not run, so there is no record of service restarts,_\n" +
             "_CPU changes or resource pressure over time. Start it with `npm run health:watch`_\n" +
             "_to have that history available next time._\n\n");
  } else {
    out.push(table(["Count", "Event", "First seen", "Last seen"],
      health.byEvent.map((e) => [e.count, e.key, e.first, e.last])));
    const recent = health.timeline.slice(-30);
    if (recent.length) {
      out.push(h(3, "Recent health events"));
      out.push(table(["When", "", "What"],
        recent.map((o) => [o.timestamp, o.level === "error" ? "✗" : "!", redact(o.message)])));
    }
  }

  // ── postgres's own log ──
  const pgLogPath = findPgLog();
  out.push(h(2, "PostgreSQL server log"));
  if (!pgLogPath) {
    out.push("_Not found. Set `HEALTH_PG_LOG` to its path to include it._\n\n");
  } else {
    // Read a generous window from the end and keep the failures.
    const tail = readTail(pgLogPath, perFileBytes);
    if (tail.error) {
      out.push(`\`${pgLogPath}\` could not be read: \`${tail.error}\`\n\n`);
    } else {
      const lines = tail.text.split("\n").filter((l) => PG_LOG_PATTERN.test(l));
      out.push(`\`${pgLogPath}\` — ${lines.length} failure line(s) in the tail of a ${Math.round(tail.size / MB)}MB file.\n\n`);
      const show = lines.slice(-80);
      if (show.length) out.push("```\n" + show.map((l) => redact(l)).join("\n") + "\n```\n\n");
      if (lines.length > show.length) out.push(`_…${lines.length - show.length} earlier failure line(s) not shown._\n\n`);
    }
  }

  // ── log inventory ──
  out.push(h(2, "Log inventory"));
  try {
    const files = fs.readdirSync(logDir)
      .map((name) => { try { const st = fs.lstatSync(path.join(logDir, name)); return { name, st }; } catch { return null; } })
      .filter((f) => f && f.st.isFile())
      .sort((a, b) => b.st.size - a.st.size)
      .slice(0, 25);
    out.push(table(["File", "Size", "Modified"],
      files.map((f) => [f.name, `${Math.round(f.st.size / MB)}MB`, new Date(f.st.mtimeMs).toISOString()])));
  } catch (e) {
    out.push(`Could not list \`${logDir}\`: \`${e?.code ?? e}\`\n\n`);
  }

  // ── configuration shape ──
  const env = describeEnv();
  out.push(h(2, "Configuration"));
  out.push(`${env.shown.length} variable(s) shown, ${env.setButHidden.length} set but withheld as secret-bearing.\n\n`);
  out.push(h(3, "Secret-bearing variables — names and lengths only, values never read"));
  out.push(table(["Variable", "State"], env.setButHidden));
  out.push(h(3, "Other configuration"));
  out.push(table(["Variable", "Value"], env.shown));

  // ── raw snapshot ──
  out.push(h(2, "Raw snapshot"));
  out.push("The complete probe output this report was built from.\n\n");
  out.push("```json\n" + redact(JSON.stringify(redactDeep(snap), null, 2)) + "\n```\n\n");

  out.push("---\n\n");
  out.push("_Generated by `npm run issue:report`. Secrets are removed by name and by shape;\n" +
           "if you see anything in here that should not have left the machine, that is a bug —\n" +
           "please report it._\n");

  return out.join("");
}

// ── Main ─────────────────────────────────────────────────────────────────────

async function main(argv) {
  const value = (name, dflt) => {
    const hit = argv.find((a) => a.startsWith(`--${name}=`));
    return hit ? hit.slice(name.length + 3) : dflt;
  };

  const hours = parseInt(value("hours", "6"), 10) || 6;
  const maxMb = parseInt(value("max-mb", "5"), 10) || 5;
  const note = value("note", "");
  const logDir = resolveLogDir();

  const stamp = new Date().toISOString().replace(/[:.]/g, "-").replace(/-\d{3}Z$/, "Z");
  const outPath = value("out", path.join(logDir, `exsiem-issue-${stamp}.md`));

  let body;
  try {
    body = await buildReport({ hours, logDir, note });
  } catch (e) {
    console.error(`✗ Could not build the report: ${e?.stack ?? e}`);
    return 2;
  }

  // Bound the size so the file stays uploadable, and say so in the file rather
  // than truncating silently.
  const limit = maxMb * MB;
  if (Buffer.byteLength(body) > limit) {
    body = body.slice(0, limit - 400) +
      `\n\n---\n\n**Report truncated at ${maxMb}MB.** Re-run with \`--max-mb=${maxMb * 4}\` for the full text,\n` +
      `or \`--hours=1\` to narrow the window.\n`;
  }

  try {
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, body);
  } catch (e) {
    console.error(`✗ Could not write ${outPath}: ${e?.code ?? e}`);
    return 2;
  }

  const kb = Math.round(Buffer.byteLength(body) / 1024);
  console.log(`\n✓ Issue report written\n`);
  console.log(`    ${outPath}  (${kb}KB)\n`);
  console.log(`  Upload that file. It contains service state, grouped errors, restart history,`);
  console.log(`  configuration shape and versions. Secrets are redacted by name and by shape.\n`);
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  main(process.argv.slice(2))
    .then((code) => process.exit(code ?? 0))
    .catch((e) => { console.error(`✗ issue report failed: ${e?.stack ?? e}`); process.exit(2); });
}
