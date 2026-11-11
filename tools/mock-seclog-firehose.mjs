#!/usr/bin/env node
/**
 * mock-seclog-firehose — EPS-adjustable mock security-log service for ExSIEM.
 *
 * Invoked through the ./mock_seclogs wrapper at the repo root; run
 * `./mock_seclogs -h` for the full option list.
 *
 * WHAT IT IS
 *   A load/soak/chaos generator that speaks plain syslog (UDP or TCP) at a
 *   rate you choose — 1 EPS to as fast as the box will go — against either a
 *   standalone ExSIEM (`--host <siem-ip>`, port 5514) or one or more collector
 *   nodes (`--host node1,node2,node3`). It runs as a foreground service until
 *   you stop it (Ctrl-C / SIGTERM) or until `--duration` elapses, and it can
 *   emit a systemd unit for itself with `--print-systemd`.
 *
 * WHY IT IS SEPARATE FROM ./generate_seclogs
 *   generate_seclogs is a *soak* tool: it models a coherent enterprise with
 *   multi-stage attack campaigns and is deliberately capped at 100 EPS so it
 *   never competes with the SIEM it is measuring. This is the opposite tool —
 *   an unapologetic firehose for capacity, backpressure and parser-robustness
 *   testing, with a malformed-input generator attached.
 *
 * HOW IT STAYS FAST
 *   · optional multi-process fan-out (--workers), each with its own socket set
 *   · a pre-rendered buffer pool at high EPS, continuously refreshed so
 *     timestamps stay current (--pool / --pool-ttl / --no-pool)
 *   · TCP writes coalesce a whole tick's worth of lines into one syscall
 *   · pacing by token bucket, so a slow tick is repaid rather than lost
 *
 * WHAT IT SENDS
 *   Every event is drawn at random from two sources, both filterable:
 *     1. the fixture corpus in tests/fixtures/parser-corpus (~3k labelled
 *        vendor lines covering the whole parser library), re-timestamped and
 *        re-addressed on every send so no two events are identical, and
 *     2. ~70 built-in templates that render fresh vendor lines from scratch,
 *        so the tool still works with no corpus present.
 *   Optionally a configurable share is deliberately MALFORMED (truncated,
 *   oversized, bad PRI, broken JSON/CSV/KV, NUL bytes, invalid UTF-8, embedded
 *   newlines, …) to exercise the parser fallback and the ingest gate.
 *
 * All external addresses come from the RFC 5737 documentation ranges, so
 * synthetic traffic can never be confused with — or attributed to — a real host.
 *
 * #StumpIndustriesLLC;)
 */

import dgram from "node:dgram";
import net from "node:net";
import os from "node:os";
import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fork } from "node:child_process";
import { fileURLToPath } from "node:url";

import { TEMPLATES } from "./lib/mock-seclog-templates.mjs";

const SELF = fileURLToPath(import.meta.url);
const REPO_ROOT = path.resolve(path.dirname(SELF), "..");
const VERSION = "1.0.0";

// ── Defaults ─────────────────────────────────────────────────────────────────

const DEFAULTS = {
  host: process.env.EXSIEM_SYSLOG_HOST || "127.0.0.1",
  // 5514 is what ExSIEM itself binds (SYSLOG_PORT's default), so the tool aims
  // at a stock install with no flags. 514 — the well-known syslog port — is one
  // --port away, and the banner flags it, because "sends fine, lands nowhere"
  // with no error is exactly what a wrong UDP port looks like.
  port: parseInt(process.env.EXSIEM_SYSLOG_PORT || "5514", 10),
  proto: "udp",
  eps: 100,
  duration: Infinity,
  workers: "auto",
  connections: 1,
  framing: "lf",
  mtu: 1472,
  balance: "rr",
  tickMs: 20,
  profile: "constant",
  jitter: 0,
  burstEvery: 60,
  burstFor: 5,
  burstMult: 10,
  waveMin: 0.25,
  wavePeriod: 300,
  malformedRate: 0,
  malformedSize: 12000,
  attackRate: 0.05,
  hosts: 25,
  users: 40,
  mutate: "full",
  wrap: "auto",
  facility: 13,          // log audit — what a security appliance would use
  severity: 5,           // notice
  poolTtl: 20,
  statsInterval: 10,
  maxEvents: Infinity,
  maxInflight: 20000,
};

const UNIT_SEC = {
  s: 1, sec: 1, secs: 1, second: 1, seconds: 1,
  m: 60, min: 60, mins: 60, minute: 60, minutes: 60,
  h: 3600, hr: 3600, hrs: 3600, hour: 3600, hours: 3600,
  d: 86400, day: 86400, days: 86400,
  w: 604800, week: 604800, weeks: 604800,
};

// ── Malformed-log catalogue ──────────────────────────────────────────────────
// Each entry mangles a finished wire line. Kinds are individually selectable
// (--malformed-kinds) so a test can isolate one failure mode; the default is
// the whole catalogue, picked uniformly at random.

const MALFORMED_KINDS = {
  truncate: {
    doc: "cut the line off mid-field (lost datagram tail / MTU clip)",
    apply: (s, c) => s.slice(0, Math.max(1, Math.floor(s.length * (0.15 + c.rnd() * 0.6)))),
  },
  overlong: {
    doc: "pad far past any sane line length (default 12000 bytes)",
    apply: (s, c) => s + " " + "A".repeat(Math.max(0, c.cfg.malformedSize - s.length)),
  },
  "bad-pri": {
    doc: "broken syslog priority: <999>, <abc>, <134 (unterminated), <>",
    apply: (s, c) => c.pick(["<999>", "<abc>", "<134", "<>", "<-1>", "<>>"]) + s.replace(/^<\d+>/, ""),
  },
  "bad-timestamp": {
    doc: "impossible or garbage timestamps (Feb 31, 99:99:99, not-a-date)",
    apply: (s, c) => {
      const junk = c.pick(["Feb 31 99:99:99", "not-a-date", "0000-00-00T99:99:99Z", "13/Xxx/9999:99:99:99 +9999", "1970-01-01T00:00:00Z"]);
      const pats = [
        /\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?/,
        /[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}/,
        /\d{4}\/\d{2}\/\d{2}\s\d{2}:\d{2}:\d{2}/,
      ];
      for (const p of pats) if (p.test(s)) return s.replace(p, junk);
      return `${junk} ${s}`;
    },
  },
  "json-broken": {
    doc: "unterminated / trailing-comma / unquoted-key / bad-escape JSON",
    apply: (s, c) => {
      const body = /^\s*[{[]/.test(s) ? s : `{"message":${JSON.stringify(s)}}`;
      switch (c.int(0, 4)) {
        case 0: return body.slice(0, -1);                                  // unterminated
        case 1: return body.replace(/}\s*$/, ',}');                        // trailing comma
        case 2: return body.replace(/"([A-Za-z_]+)":/, "$1:");             // unquoted key
        case 3: return body.replace(/"/g, '\\"');                          // escaped to death
        default: return body.replace(/:\s*"([^"]*)"/, ': "$1');            // unterminated string
      }
    },
  },
  "kv-broken": {
    doc: "key=value damage: empty values, doubled '=', unquoted spaces",
    apply: (s, c) => {
      switch (c.int(0, 3)) {
        case 0: return s.replace(/=([^\s]+)/g, (m, v) => (c.rnd() < 0.3 ? "=" : m));
        case 1: return s.replace(/=/g, (m) => (c.rnd() < 0.2 ? "==" : m));
        case 2: return s.replace(/="([^"]*)"/g, "=$1 with spaces");
        default: return s.replace(/(\w+)=/g, (m, k) => (c.rnd() < 0.2 ? `${k}` : m));
      }
    },
  },
  "csv-broken": {
    doc: "wrong field count for CSV/TSV formats (added, dropped, ragged)",
    apply: (s, c) => {
      const sep = s.includes("\t") ? "\t" : ",";
      const f = s.split(sep);
      if (f.length < 3) return s + sep + sep + sep;
      if (c.rnd() < 0.5) f.splice(c.int(0, f.length - 1), c.int(1, 3));
      else f.splice(c.int(0, f.length - 1), 0, "", "EXTRA", String(c.int(1, 9999)));
      return f.join(sep);
    },
  },
  "huge-field": {
    doc: "one absurdly long field inside an otherwise valid line",
    apply: (s, c) => {
      const blob = "X".repeat(c.int(2000, 8000));
      return s.includes("=") ? s.replace(/=([^\s]+)/, `=${blob}`) : `${s} blob=${blob}`;
    },
  },
  "null-bytes": {
    doc: "embedded NUL and C0 control characters",
    apply: (s, c) => {
      const i = c.int(0, Math.max(0, s.length - 1));
      return s.slice(0, i) + "\u0000" + c.pick(["\u0001", "\u0007", "\u001b", "\u0004"]) + s.slice(i);
    },
  },
  "invalid-utf8": {
    doc: "raw bytes that are not valid UTF-8 (lone continuation, truncated seq)",
    apply: (s, c) => {
      const buf = Buffer.from(s, "utf8");
      const bad = Buffer.from(c.pick([[0xc3], [0x80, 0x80], [0xed, 0xa0, 0x80], [0xff, 0xfe]]));
      const i = c.int(0, Math.max(0, buf.length - 1));
      return Buffer.concat([buf.subarray(0, i), bad, buf.subarray(i)]);
    },
  },
  "newline-injection": {
    doc: "embedded CR/LF — the classic log-injection / line-splitting probe",
    apply: (s, c) => {
      const inject = c.pick(["\n", "\r\n", "\n<13>Jan  1 00:00:00 spoofed su: FAKE root login\n"]);
      const i = c.int(1, Math.max(1, s.length - 1));
      return s.slice(0, i) + inject + s.slice(i);
    },
  },
  empty: {
    doc: "empty or whitespace-only line",
    apply: (_s, c) => c.pick(["", " ", "\t", "   \t  "]),
  },
  "unicode-abuse": {
    doc: "RTL override, zero-width joiners, homoglyphs, astral emoji, BOM",
    apply: (s, c) => s + " " + c.pick([
      "\u202eevil\u202c",                       // right-to-left override
      "a\u200bd\u200bm\u200bi\u200bn",            // zero-width spaces inside a username
      "\u0430dm\u0456n",                         // Cyrillic homoglyphs
      "\u{1f9e8}".repeat(20),                   // astral plane
      "\ufeff\ufeff",                            // stray byte-order marks
    ]),
  },
  "ansi-escapes": {
    doc: "terminal escape sequences in field values (log-viewer injection)",
    apply: (s) => (/=[^\s]+/.test(s)
      ? s.replace(/=([^\s]+)/, "=\u001b[31m$1\u001b[0m\u001b]0;pwn\u0007")
      : s + " \u001b[2J"),
  },
  "dup-delims": {
    doc: "collapsed/duplicated delimiters (||||, ^^^, ,,,,)",
    apply: (s, c) => s.replace(c.pick([/\|/, /\^/, /,/, /=/]), (m) => m.repeat(c.int(3, 8))),
  },
  "header-only": {
    doc: "a syslog header with no message body at all",
    apply: (s, c) => (s.match(/^<\d+>[^:]{0,64}:/) || [`<${c.int(0, 191)}>${c.ts.bsd()} ${c.host()} tag:`])[0],
  },
  "binary-blob": {
    doc: "a wholly binary payload (not a log line at all)",
    apply: (_s, c) => {
      const n = c.int(64, 900);
      const b = Buffer.allocUnsafe(n);
      for (let i = 0; i < n; i++) b[i] = c.int(0, 255);
      return b;
    },
  },
};

const ALL_MALFORMED = Object.keys(MALFORMED_KINDS);

// ── Small utilities ──────────────────────────────────────────────────────────

/** Deterministic PRNG (mulberry32) so --seed reproduces a run exactly. */
function mulberry32(a) {
  return function () {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function parseDuration(raw) {
  if (raw == null) return null;
  const s = String(raw).trim().toLowerCase();
  if (s === "forever" || s === "infinite" || s === "inf") return Infinity;
  if (/^\d+$/.test(s)) return parseInt(s, 10);
  const m = s.match(/^(\d+(?:\.\d+)?)\s*([a-z]+)$/);
  if (!m) return null;
  const mult = UNIT_SEC[m[2]];
  if (!mult) return null;
  return Math.round(parseFloat(m[1]) * mult);
}

function fmtDuration(sec) {
  if (!isFinite(sec)) return "forever";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = Math.floor(sec % 60);
  const hms = [h, m, s].map((n) => String(n).padStart(2, "0")).join(":");
  return d > 0 ? `${d}d ${hms}` : hms;
}

const num = (n) => (isFinite(n) ? Math.round(n).toLocaleString("en-US") : "∞");

function fmtBytes(b) {
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return `${b.toFixed(b >= 100 || i === 0 ? 0 : 1)} ${u[i]}`;
}

function die(msg) {
  console.error(`mock_seclogs: ${msg}`);
  process.exit(2);
}

// ── Help ─────────────────────────────────────────────────────────────────────

function usage() {
  const D = DEFAULTS;
  console.log(`
mock_seclogs — EPS-adjustable mock security-log firehose for ExSIEM  (v${VERSION})

Streams realistic (and, on request, deliberately broken) security logs over
syslog UDP/TCP at any rate from 1 EPS to as fast as the host can push. Runs
until you stop it, or for a duration you set.

USAGE
  ./mock_seclogs [duration] [options]

TARGET  — a standalone ExSIEM, or one or more collector nodes
  --host <ip[,ip...]>    target host(s); comma-separated = load balanced
                         (default ${D.host}, or \$EXSIEM_SYSLOG_HOST)
  --port <n>             syslog port (default ${D.port}, or \$EXSIEM_SYSLOG_PORT)
  --target <host:port>   explicit target, repeatable; overrides --host/--port
  --proto udp|tcp        transport (default ${D.proto})
  --balance rr|random    how to spread across multiple targets (default ${D.balance})
  --connections <n>      TCP connections per worker (default ${D.connections})
  --framing lf|octet     TCP framing: newline, or RFC 6587 octet-counted
                         (default ${D.framing})
  --mtu <bytes>          max UDP payload; longer events are truncated
                         (default ${D.mtu}; 0 = never truncate)
  --check                connectivity preflight against the target(s), then exit
  --dry-run              print to stdout instead of sending
  --sample <n>           print n sample events and exit (implies --dry-run)

RATE  — low to super high, all adjustable at start
  --eps <n>              events per second (default ${D.eps})
  --max-rate             no pacing: push as fast as the host allows
  --workers <n|auto>     sender processes (default ${D.workers}: 1 per 20k EPS,
                         capped at the CPU count). Each gets eps/workers.
  --profile <p>          rate shape over time (default ${D.profile}):
                           constant  flat --eps
                           ramp      --eps → --ramp-to over --ramp-time
                           sine      oscillate between --wave-min×eps and eps
                           burst     baseline --eps with periodic spikes
                           step      staircase up to --ramp-to in --steps stages
  --ramp-to <n>          target EPS for ramp/step profiles
  --ramp-time <dur>      time to reach --ramp-to (default: the whole run)
  --steps <n>            stages for the step profile (default 5)
  --wave-min <0..1>      trough of the sine profile (default ${D.waveMin})
  --wave-period <dur>    sine period (default ${D.wavePeriod}s)
  --burst-every <dur>    burst interval (default ${D.burstEvery}s)
  --burst-for <dur>      burst length (default ${D.burstFor}s)
  --burst-mult <n>       burst multiplier on --eps (default ${D.burstMult})
  --jitter <0..1>        random ± wobble applied to the rate (default ${D.jitter})
  --max-events <n>       stop after n events, whatever the clock says
  --tick-ms <n>          scheduler granularity (default ${D.tickMs})

DURATION  — run as a service until stopped, or for a fixed window
  --forever              run until Ctrl-C / SIGTERM              (default)
  --duration <dur>       s / m / h / d / w  (e.g. 90s, 30m, 2h, 7d, 1w)
  --30m --2h --7d        shorthand: --<number><unit>

CONTENT  — what the fake logs look like
  --families <a,b,...>   only these families      (--list-families)
  --exclude-families <a,b,...>
  --formats <a,b,...>    only these wire formats: syslog cef leef json kv csv
                         tsv raw                  (--list-formats)
  --parsers <substr,...> only sources whose label matches   (--list-parsers)
  --corpus <dir>         fixture corpus dir
                         (default tests/fixtures/parser-corpus if present)
  --no-corpus            built-in templates only
  --builtin-weight <0..1> share of events from built-in templates when a corpus
                         is loaded (default 0.35)
  --mutate full|light|none
                         rewrite corpus lines before sending (default ${D.mutate}):
                         full = timestamps + addresses + identities,
                         light = timestamps only, none = replay verbatim
  --keep-multiline       send multi-line fixtures as captured instead of
                         flattening them to one event per line
  --hosts <n>            distinct source devices to simulate (default ${D.hosts})
  --users <n>            distinct user accounts (default ${D.users})
  --attack-rate <0..1>   share of events carrying known-bad indicators
                         (default ${D.attackRate}; 0 = clean traffic only)
  --wrap auto|always|never
                         add a syslog PRI+header to payloads that lack one
                         (default ${D.wrap}: text yes, JSON no)
  --wrap-rate <0..1>     with --wrap auto, probability of wrapping
  --facility <0..23>     syslog facility (default ${D.facility})
  --severity <0..7>      syslog severity (default ${D.severity})
  --seed <n>             deterministic stream

MALFORMED  — parser-robustness / chaos testing
  --malformed-rate <0..1>   share of events to corrupt (default ${D.malformedRate})
  --malformed-kinds <a,b>   restrict to these kinds (--list-malformed)
  --malformed-size <n>      target size for the 'overlong' kind (default ${D.malformedSize})
  --malformed-only          send nothing but malformed events

PERFORMANCE  — only matters above a few thousand EPS
  --pool auto|off|<n>    pre-render n finished events and cycle them instead of
                         building each one (default auto: off below 5k EPS,
                         sized to --eps above it, capped at 50k)
  --pool-ttl <dur>       how often the whole pool is rolled over, so pooled
                         timestamps stay current (default ${D.poolTtl}s)
  --no-pool              always render every event fresh
  --max-inflight <n>     per-worker cap on unsent datagrams / queued bytes
                         before events are dropped locally (default ${D.maxInflight})

SERVICE / OUTPUT
  --stats-interval <s>   throughput line cadence (default ${D.statsInterval}, 0 = off)
  --json-stats           emit stats as JSON lines (for scraping)
  --quiet                errors only
  --log-file <path>      append all output to a file as well as stdout
  --pidfile <path>       write the pid, remove it on exit
  --print-systemd [name] print a systemd unit for the current options, then exit
  --list-families / --list-formats / --list-parsers / --list-malformed
  --version
  -h, --help

EXAMPLES
  # 100 EPS at a standalone ExSIEM on its syslog port, until Ctrl-C
  ./mock_seclogs --host 10.0.0.10

  # 50k EPS for two hours at a collector node, TCP, 4 sender processes
  ./mock_seclogs --2h --eps 50000 --host 10.0.0.21 --proto tcp --workers 4

  # Three collectors, round-robin, one week soak at a gentle 25 EPS
  ./mock_seclogs --duration 7d --eps 25 --host 10.0.0.21,10.0.0.22,10.0.0.23

  # Parser chaos: 20% of events malformed, all kinds
  ./mock_seclogs --eps 2000 --malformed-rate 0.2

  # Only truncated and invalid-UTF-8 damage, nothing else
  ./mock_seclogs --eps 500 --malformed-rate 1 --malformed-kinds truncate,invalid-utf8

  # Ramp 100 → 100k over 10 minutes to find the knee
  ./mock_seclogs --duration 10m --profile ramp --eps 100 --ramp-to 100000

  # What does it actually emit?
  ./mock_seclogs --sample 20

  # Install it as a service
  ./mock_seclogs --eps 5000 --host 10.0.0.10 --forever --print-systemd > \\
      /etc/systemd/system/mock-seclogs.service && systemctl enable --now mock-seclogs

NOTE ON PORTS
  This tool defaults to 5514 — what ExSIEM itself binds (SYSLOG_PORT), so a
  stock standalone install needs no --port at all. Use --port 514 for a
  collector or relay on the well-known syslog port. Either way: if events are
  sent with no errors but nothing lands, you are aimed at a port nothing is
  listening on, and UDP will never tell you. Run --check first.
`);
}

// ── Argument parsing ─────────────────────────────────────────────────────────

function parseArgs(argv) {
  const cfg = {
    ...DEFAULTS,
    targets: [],
    hostList: null,
    dryRun: false,
    sample: 0,
    check: false,
    quiet: false,
    jsonStats: false,
    maxRate: false,
    corpusDir: null,
    noCorpus: false,
    builtinWeight: 0.35,
    families: null,
    excludeFamilies: null,
    formats: null,
    parserFilter: null,
    keepMultiline: false,
    malformedKinds: null,
    malformedOnly: false,
    wrapRate: null,
    seed: null,
    rampTo: null,
    rampTime: null,
    steps: 5,
    logFile: null,
    pidFile: null,
    printSystemd: null,
    childIndex: null,
  };
  const rawArgs = argv.slice();

  const need = (i, name) => {
    if (i + 1 >= argv.length) die(`${name} needs a value`);
    return argv[i + 1];
  };
  const numArg = (v, name) => {
    const n = Number(v);
    if (!isFinite(n)) die(`${name} needs a number, got "${v}"`);
    return n;
  };
  const list = (v) => String(v).split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  const durArg = (v, name) => {
    const d = parseDuration(v);
    if (d == null) die(`${name}: cannot read "${v}" as a duration (try 30s, 5m, 2h, 7d)`);
    return d;
  };

  for (let i = 0; i < argv.length; i++) {
    let a = argv[i];
    let inlineVal = null;
    const eq = a.indexOf("=");
    if (a.startsWith("--") && eq > 2) { inlineVal = a.slice(eq + 1); a = a.slice(0, eq); }
    const val = (name) => {
      if (inlineVal !== null) return inlineVal;
      const v = need(i, name); i++; return v;
    };

    switch (a) {
      case "-h": case "--help": usage(); process.exit(0); break;
      case "--version": console.log(VERSION); process.exit(0); break;

      // target
      case "--host": cfg.hostList = String(val(a)).split(",").map((s) => s.trim()).filter(Boolean); break;
      case "--port": cfg.port = numArg(val(a), a); break;
      case "--target": cfg.targets.push(String(val(a))); break;
      case "--proto": case "--protocol": cfg.proto = String(val(a)).toLowerCase(); break;
      case "--balance": cfg.balance = String(val(a)).toLowerCase(); break;
      case "--connections": cfg.connections = Math.max(1, numArg(val(a), a)); break;
      case "--framing": cfg.framing = String(val(a)).toLowerCase(); break;
      case "--mtu": cfg.mtu = numArg(val(a), a); break;
      case "--check": cfg.check = true; break;
      case "--dry-run": cfg.dryRun = true; break;
      case "--sample": cfg.sample = Math.max(1, numArg(val(a), a)); cfg.dryRun = true; break;

      // rate
      case "--eps": case "--rate": cfg.eps = numArg(val(a), a); break;
      case "--max-rate": case "--unlimited": cfg.maxRate = true; break;
      case "--workers": cfg.workers = String(val(a)).toLowerCase(); break;
      case "--profile": cfg.profile = String(val(a)).toLowerCase(); break;
      case "--ramp-to": cfg.rampTo = numArg(val(a), a); break;
      case "--ramp-time": cfg.rampTime = durArg(val(a), a); break;
      case "--steps": cfg.steps = Math.max(1, numArg(val(a), a)); break;
      case "--wave-min": cfg.waveMin = numArg(val(a), a); break;
      case "--wave-period": cfg.wavePeriod = durArg(val(a), a); break;
      case "--burst-every": cfg.burstEvery = durArg(val(a), a); break;
      case "--burst-for": cfg.burstFor = durArg(val(a), a); break;
      case "--burst-mult": cfg.burstMult = numArg(val(a), a); break;
      case "--jitter": cfg.jitter = numArg(val(a), a); break;
      case "--max-events": cfg.maxEvents = numArg(val(a), a); break;
      case "--tick-ms": cfg.tickMs = Math.max(1, numArg(val(a), a)); break;
      case "--max-inflight": cfg.maxInflight = Math.max(1, numArg(val(a), a)); break;

      // duration
      case "--forever": cfg.duration = Infinity; break;
      case "--duration": case "--for": cfg.duration = durArg(val(a), a); break;

      // content
      case "--families": cfg.families = list(val(a)); break;
      case "--exclude-families": cfg.excludeFamilies = list(val(a)); break;
      case "--formats": cfg.formats = list(val(a)); break;
      case "--parsers": case "--labels": cfg.parserFilter = list(val(a)); break;
      case "--corpus": cfg.corpusDir = String(val(a)); break;
      case "--no-corpus": case "--builtin-only": cfg.noCorpus = true; break;
      case "--builtin-weight": cfg.builtinWeight = numArg(val(a), a); break;
      case "--mutate": cfg.mutate = String(val(a)).toLowerCase(); break;
      case "--keep-multiline": cfg.keepMultiline = true; break;
      case "--hosts": cfg.hosts = Math.max(1, numArg(val(a), a)); break;
      case "--users": cfg.users = Math.max(1, numArg(val(a), a)); break;
      case "--attack-rate": cfg.attackRate = numArg(val(a), a); break;
      case "--wrap": case "--syslog-wrap": cfg.wrap = String(val(a)).toLowerCase(); break;
      case "--wrap-rate": cfg.wrapRate = numArg(val(a), a); break;
      case "--facility": cfg.facility = numArg(val(a), a); break;
      case "--severity": cfg.severity = numArg(val(a), a); break;
      case "--seed": cfg.seed = numArg(val(a), a); break;

      // malformed
      case "--malformed-rate": cfg.malformedRate = numArg(val(a), a); break;
      case "--malformed-kinds": cfg.malformedKinds = list(val(a)); break;
      case "--malformed-size": cfg.malformedSize = Math.max(1, numArg(val(a), a)); break;
      case "--malformed-only": cfg.malformedOnly = true; cfg.malformedRate = 1; break;

      // pool
      case "--pool": cfg.pool = String(val(a)).toLowerCase(); break;
      case "--no-pool": cfg.pool = "off"; break;
      case "--pool-ttl": cfg.poolTtl = durArg(val(a), a); break;

      // output / service
      case "--stats-interval": cfg.statsInterval = numArg(val(a), a); break;
      case "--json-stats": cfg.jsonStats = true; break;
      case "--quiet": case "-q": cfg.quiet = true; break;
      case "--log-file": cfg.logFile = String(val(a)); break;
      case "--pidfile": cfg.pidFile = String(val(a)); break;
      case "--print-systemd":
        cfg.printSystemd = (inlineVal !== null || (argv[i + 1] && !argv[i + 1].startsWith("-")))
          ? String(val(a)) : "mock-seclogs";
        break;

      // listings
      case "--list-families": cfg.listFamilies = true; break;
      case "--list-formats": cfg.listFormats = true; break;
      case "--list-parsers": cfg.listParsers = true; break;
      case "--list-malformed": cfg.listMalformed = true; break;

      // internal
      case "--_child": cfg.childIndex = parseInt(val(a), 10); break;

      default: {
        const m = /^--(\d+(?:\.\d+)?)(s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|week|weeks)$/.exec(a);
        if (m) { cfg.duration = parseDuration(m[1] + m[2]); break; }
        die(`unknown option "${a}" — run with -h for the option list`);
      }
    }
  }

  cfg.rawArgs = rawArgs;

  // ── validation / normalisation ────────────────────────────────────────────
  if (!["udp", "tcp"].includes(cfg.proto)) die(`--proto must be udp or tcp (got "${cfg.proto}")`);
  if (!["lf", "octet"].includes(cfg.framing)) die(`--framing must be lf or octet (got "${cfg.framing}")`);
  if (!["rr", "random"].includes(cfg.balance)) die(`--balance must be rr or random (got "${cfg.balance}")`);
  if (!["full", "light", "none"].includes(cfg.mutate)) die(`--mutate must be full, light or none (got "${cfg.mutate}")`);
  if (!["auto", "always", "never"].includes(cfg.wrap)) die(`--wrap must be auto, always or never (got "${cfg.wrap}")`);
  if (!["constant", "ramp", "sine", "burst", "step"].includes(cfg.profile)) {
    die(`--profile must be constant, ramp, sine, burst or step (got "${cfg.profile}")`);
  }
  if (cfg.eps < 0) die("--eps cannot be negative");
  if (cfg.eps === 0 && !cfg.maxRate) die("--eps 0 sends nothing; use --max-rate for an unpaced firehose");
  for (const [k, v] of [["--malformed-rate", cfg.malformedRate], ["--attack-rate", cfg.attackRate], ["--jitter", cfg.jitter], ["--builtin-weight", cfg.builtinWeight], ["--wave-min", cfg.waveMin]]) {
    if (v < 0 || v > 1) die(`${k} must be between 0 and 1 (got ${v})`);
  }
  if (cfg.wrapRate != null && (cfg.wrapRate < 0 || cfg.wrapRate > 1)) die("--wrap-rate must be between 0 and 1");
  if (cfg.facility < 0 || cfg.facility > 23) die("--facility must be 0..23");
  if (cfg.severity < 0 || cfg.severity > 7) die("--severity must be 0..7");
  if ((cfg.profile === "ramp" || cfg.profile === "step") && cfg.rampTo == null) {
    die(`--profile ${cfg.profile} needs --ramp-to <eps>`);
  }
  if (cfg.malformedKinds) {
    const bad = cfg.malformedKinds.filter((k) => !ALL_MALFORMED.includes(k));
    if (bad.length) die(`unknown --malformed-kinds: ${bad.join(", ")}\n  known kinds: ${ALL_MALFORMED.join(", ")}`);
    if (cfg.malformedRate === 0) cfg.malformedRate = DEFAULTS.malformedRate;
  }
  // Validated here rather than at first use: --pool only takes effect on the
  // send path, so a typo checked there would sail through --sample/--dry-run
  // and only surface once a long run had already started.
  if (cfg.pool != null && cfg.pool !== "auto" && cfg.pool !== "off") {
    const n = parseInt(cfg.pool, 10);
    if (!Number.isFinite(n) || n < 0 || String(n) !== String(cfg.pool)) {
      die(`--pool must be auto, off, or a size (got "${cfg.pool}")`);
    }
  }
  if (cfg.formats) {
    const known = ["syslog", "cef", "leef", "json", "kv", "csv", "tsv", "raw"];
    const bad = cfg.formats.filter((f) => !known.includes(f));
    if (bad.length) die(`unknown --formats: ${bad.join(", ")}\n  known formats: ${known.join(", ")}`);
  }

  // Targets: --target wins, else host list × port.
  if (cfg.targets.length) {
    cfg.targets = cfg.targets.map((t) => {
      const m = /^\[?([^\]]+)\]?:(\d+)$/.exec(t) || /^([^:]+):(\d+)$/.exec(t);
      if (!m) die(`--target must be host:port (got "${t}")`);
      return { host: m[1], port: parseInt(m[2], 10) };
    });
  } else {
    const hosts = cfg.hostList && cfg.hostList.length ? cfg.hostList : [cfg.host];
    cfg.targets = hosts.map((h) => ({ host: h, port: cfg.port }));
  }
  for (const t of cfg.targets) {
    if (!(t.port > 0 && t.port < 65536)) die(`invalid port ${t.port} for target ${t.host}`);
  }

  if (cfg.maxRate) cfg.eps = 0;
  if (cfg.seed == null) cfg.seed = (Date.now() ^ (process.pid << 8)) >>> 0;
  return cfg;
}

// ── Generation context ───────────────────────────────────────────────────────

const FIRST_NAMES = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy",
  "mallory", "olivia", "peggy", "trent", "victor", "walter", "jdoe", "msmith", "rpatel", "kchen",
  "lgarcia", "tnguyen", "aokafor", "syamada", "dmurphy", "ekowalski"];
const SVC_NAMES = ["svc_backup", "svc_sql", "svc_scan", "svc_deploy", "svc_ldap", "svc_monitor"];
const MALWARE = ["Trojan:Win32/Emotet.A", "Ransom:Win32/LockBit", "HackTool:Win64/Mimikatz",
  "Backdoor:Win32/CobaltStrike", "TrojanDownloader:PowerShell/Nemucod", "Worm:Win32/Conficker"];
const UAS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Safari/17.5",
  "curl/8.5.0", "python-requests/2.32.0", "sqlmap/1.8#stable", "Nmap Scripting Engine",
  "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/127.0"];
const BAD_TLDS = ["top", "xyz", "click", "zip", "ru", "cc"];

/**
 * Everything a template (or a corpus mutation) needs to render one event.
 * @typedef {object} GenContext
 */
function makeContext(cfg, rand) {
  const pad = (n, w = 2) => String(n).padStart(w, "0");
  const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

  const hostPool = Array.from({ length: cfg.hosts }, (_, i) => {
    const kind = ["srv", "wks", "fw", "dc", "app", "db", "gw"][i % 7];
    return `${kind}-${pad(i + 1, 2)}`;
  });
  const userPool = Array.from({ length: cfg.users }, (_, i) =>
    i % 7 === 0 ? SVC_NAMES[(i / 7 | 0) % SVC_NAMES.length]
      : FIRST_NAMES[i % FIRST_NAMES.length] + (i >= FIRST_NAMES.length ? String(i) : ""));

  // A small, STABLE set of known-bad indicators: repetition is the point —
  // threshold and correlation rules need the same indicator to recur before
  // they can fire.
  const badRand = mulberry32(cfg.seed ^ 0x9e3779b9);
  const badIps = Array.from({ length: 12 }, () =>
    `${["203.0.113", "198.51.100", "192.0.2"][(badRand() * 3) | 0]}.${1 + ((badRand() * 253) | 0)}`);
  const badDomains = Array.from({ length: 12 }, (_, i) =>
    `${["cdn-update", "sync-node", "mail-relay", "login-secure", "api-metrics"][i % 5]}${i}.${BAD_TLDS[(badRand() * BAD_TLDS.length) | 0]}`);
  const badHashes = Array.from({ length: 12 }, () =>
    Array.from({ length: 64 }, () => "0123456789abcdef"[(badRand() * 16) | 0]).join(""));

  const int = (lo, hi) => lo + Math.floor(rand() * (hi - lo + 1));
  const pick = (arr) => arr[(rand() * arr.length) | 0];
  const hex = (n) => Array.from({ length: n }, () => "0123456789abcdef"[(rand() * 16) | 0]).join("");

  const nowParts = () => new Date();
  const ts = {
    iso: () => new Date().toISOString(),
    isoMicro: () => new Date().toISOString().replace("Z", `${pad(int(0, 999), 3)}+0000`),
    utcString: () => new Date().toISOString().replace("T", " ").replace(/\.\d+Z$/, ""),
    date: () => { const d = nowParts(); return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`; },
    time: () => { const d = nowParts(); return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`; },
    slash: () => { const d = nowParts(); return `${d.getUTCFullYear()}/${pad(d.getUTCMonth() + 1)}/${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`; },
    bsd: () => { const d = nowParts(); return `${MON[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, " ")} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`; },
    clf: () => { const d = nowParts(); return `${pad(d.getUTCDate())}/${MON[d.getUTCMonth()]}/${d.getUTCFullYear()}:${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} +0000`; },
    clfNoTz: () => { const d = nowParts(); return `${pad(d.getUTCDate())}/${MON[d.getUTCMonth()]}/${d.getUTCFullYear()}:${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}.${pad(int(0, 999), 3)}`; },
    epoch: () => Math.floor(Date.now() / 1000),
    epochMs: () => Date.now(),
    epochNs: () => Date.now() * 1e6,
  };

  const ctx = {
    cfg, rnd: rand, int, pick, hex, ts,
    /** true when THIS event should carry a known-bad indicator */
    bad: false,
    host: () => pick(hostPool),
    user: () => pick(userPool),
    ipInt: () => pick([`10.${int(0, 40)}.${int(0, 255)}.${int(1, 254)}`,
      `192.168.${int(0, 40)}.${int(1, 254)}`,
      `172.${int(16, 31)}.${int(0, 255)}.${int(1, 254)}`]),
    ipExt: () => (ctx.bad && rand() < 0.6 ? ctx.badIp()
      : `${pick(["203.0.113", "198.51.100", "192.0.2"])}.${int(1, 254)}`),
    badIp: () => pick(badIps),
    badDomain: () => (ctx.bad ? pick(badDomains) : pick(["www.example.com", "updates.example.net", "cdn.example.org", ...badDomains.slice(0, 3)])),
    sha256: () => (ctx.bad && rand() < 0.6 ? pick(badHashes) : hex(64)),
    uuid: () => `${hex(8)}-${hex(4)}-4${hex(3)}-${pick(["8", "9", "a", "b"])}${hex(3)}-${hex(12)}`,
    ephPort: () => int(32768, 60999),
    svcPort: () => pick([22, 25, 53, 80, 88, 135, 139, 389, 443, 445, 636, 1433, 3306, 3389, 5432, 8080, 8443]),
    malware: () => pick(MALWARE),
    ua: () => pick(UAS),
    cve: () => `CVE-20${int(17, 26)}-${int(1000, 49999)}`,
    hostPool, userPool, badIps, badDomains, badHashes,
  };
  return ctx;
}

// ── Corpus ───────────────────────────────────────────────────────────────────

const FAMILY_KEYWORDS = [
  [/(aws|cloudtrail|s3|guardduty|azure(?!ad)|gcp|google-?cloud|o365|office365|cloudflare|oci|alibaba|digitalocean|vpc)/, "cloud"],
  [/(okta|duo|ping|auth0|azuread|azure-ad|jumpcloud|onelogin|saml|oidc|ldap|kerberos|radius|ise|freeipa|cyberark|hashicorp-vault|beyondtrust|thycotic|delinea|keeper|1password)/, "identity"],
  [/(forti|palo|panos|asa|checkpoint|check-point|sonicwall|pfsense|opnsense|iptables|ufw|juniper|srx|meraki|watchguard|barracuda|stormshield|firewall|f5|netscaler)/, "firewall"],
  [/(crowdstrike|sentinelone|carbonblack|carbon-black|defender|cylance|cortex-xdr|tanium|trellix|sophos|eset|kaspersky|malwarebytes|edr|osquery|sysmon|velociraptor)/, "edr"],
  [/(suricata|zeek|bro|snort|ids|ips|darktrace|vectra|extrahop|corelight|arkime|ndr)/, "ids"],
  [/(proofpoint|mimecast|barracuda-email|exchange|message-?trace|abnormal|ironport|esa|dmarc|phish|email|smtp)/, "email"],
  [/(kube|k8s|docker|falco|containerd|openshift|rancher|aqua|sysdig|twistlock|prisma-cloud|harbor|trivy)/, "container"],
  [/(zscaler|netskope|squid|bluecoat|proxy|umbrella|forcepoint|websense|mcafee-web)/, "proxy"],
  [/(dlp|varonis|digital-?guardian|code42|incydr|purview|nightfall)/, "dlp"],
  [/(waf|modsecurity|imperva|akamai|awswaf|cloudflare-waf|fastly)/, "waf"],
  [/(vpn|anyconnect|globalprotect|openvpn|wireguard|ipsec|pulse|ivanti|citrix-gateway)/, "vpn"],
  [/(mysql|postgres|mssql|oracle|mongo|redis|elastic|snowflake|bigquery|database|db2|cassandra)/, "database"],
  [/(dns|bind|unbound|dnsmasq|resolver|infoblox)/, "dns"],
  [/(scada|modbus|dnp3|ics|ot-|plc|purdue|claroty|nozomi|dragos)/, "ot"],
  [/(badge|door|camera|physical|lenel|genetec|ccure|access-?control)/, "physical"],
  [/(github|gitlab|bitbucket|jira|confluence|slack|teams|zoom|salesforce|workday|servicenow|box|dropbox|atlassian|saas)/, "saas"],
  [/(nessus|tenable|qualys|rapid7|openvas|vuln|nuclei|wiz|orca)/, "vuln"],
  [/(misp|otx|threat-?intel|taxii|stix|intel|recordedfuture|anomali|virustotal)/, "intel"],
  [/(bedrock|openai|vertex|anthropic|llm|mcp|copilot|ai-)/, "ai"],
  [/(apache|nginx|iis|tomcat|haproxy|httpd|envoy|traefik|caddy|web|cdn)/, "web"],
  [/(windows|winevent|wineventlog|mswin|4624|4625|4688|powershell|wmi|active-?directory)/, "endpoint"],
  [/(linux|sshd|sudo|auditd|pam|systemd|cron|selinux|macos|unified-?log)/, "auth"],
  [/(cisco|arista|switch|router|netflow|sflow|snmp|dhcp|bgp|ospf|wireless|wlc|aruba|unifi|mikrotik|ubiquiti)/, "network"],
  [/(krb5|kerb|keycloak|adfs|vault|strongswan|ipsec|gws-login|shibboleth|oauth)/, "identity"],
  [/(exim|sendmail|postfix|amavis|spamassassin|milter)/, "email"],
  [/(etcd|argocd|nomad|consul|cert-manager|helm|istio|linkerd|flux)/, "container"],
  [/(vcenter|esxi|vsphere|proxmox|hyperv|libvirt|qemu|xcp|nutanix|ovirt|xenserver)/, "infra"],
  [/(netapp|veeam|rubrik|cohesity|commvault|synology|qnap|powerscale|zfs|smartd|ups-|nut\b|cups|printer|bacnet)/, "infra"],
  [/(santa|xprotect|kandji|munki|jamf|intune|mdm|autopilot)/, "endpoint"],
  [/(^|-)win-?\d{3,4}|ps-\d{4}|sysmon|schtask|wmi-/, "endpoint"],
  [/(arcsight|qradar|splunk|sumologic|graylog|logrhythm|securonix|exabeam|chronicle|sentinel-one)/, "siem"],
  [/(checkmarx|bandit|semgrep|snyk|aide|tripwire|censys|armis|shodan|sast|dast|sca)/, "vuln"],
];

function classifyFamily(label, fileBucket) {
  const l = String(label).toLowerCase();
  for (const [re, fam] of FAMILY_KEYWORDS) if (re.test(l)) return fam;
  return fileBucket || "misc";
}

function classifyFormat(line) {
  const s = String(line);
  if (/^\s*[{[]/.test(s)) return "json";
  if (/CEF:\d\|/.test(s)) return "cef";
  if (/LEEF:\d/.test(s)) return "leef";
  if (s.includes("\t")) return "tsv";
  if (/^<\d{1,3}>/.test(s)) return "syslog";
  const kvHits = (s.match(/\b[\w.]+=["'\w]/g) || []).length;
  if (kvHits >= 4) return "kv";
  if ((s.match(/,/g) || []).length >= 8) return "csv";
  if (/^[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}\s/.test(s) || /%[A-Z\-]+-\d-[A-Z_]+:/.test(s)) return "syslog";
  return "raw";
}

function fileBucketOf(basename) {
  const b = basename.replace(/\.json$/, "");
  if (/^coverage/.test(b)) return null;      // mixed bags — classify by label only
  if (/cloud/.test(b)) return "cloud";
  if (/firewall/.test(b)) return "firewall";
  if (/edr|endpoint/.test(b)) return "edr";
  if (/identity|sso/.test(b)) return "identity";
  if (/email/.test(b)) return "email";
  if (/ids|dlp/.test(b)) return "ids";
  if (/web|db/.test(b)) return "web";
  if (/ai_/.test(b)) return "ai";
  return null;
}

function loadCorpus(cfg, log) {
  if (cfg.noCorpus) return [];
  const dir = cfg.corpusDir || path.join(REPO_ROOT, "tests", "fixtures", "parser-corpus");
  let files;
  try {
    files = fs.readdirSync(dir).filter((f) => f.endsWith(".json"));
  } catch (err) {
    if (cfg.corpusDir) die(`--corpus ${dir}: ${err.message}`);
    log(`no fixture corpus at ${dir} — using built-in templates only`);
    return [];
  }
  const out = [];
  for (const f of files) {
    let parsed;
    try {
      parsed = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8"));
    } catch (err) {
      log(`skipping corpus file ${f}: ${err.message}`);
      continue;
    }
    if (!Array.isArray(parsed)) continue;
    const bucket = fileBucketOf(f);
    for (const e of parsed) {
      const line = typeof e === "string" ? e : e?.line;
      if (typeof line !== "string" || !line.length) continue;
      const label = (typeof e === "object" && e.label) ? String(e.label) : path.basename(f, ".json");
      out.push({ label, family: classifyFamily(label, bucket), format: classifyFormat(line), line, corpus: true });
    }
  }
  return out;
}

// ── Corpus mutation ──────────────────────────────────────────────────────────
// A replayed fixture is a fixed string: same timestamp, same addresses, same
// user, forever. That is useless for a SIEM under test — dedup collapses it,
// rules group everything into one bucket, and the stored timestamps are all in
// the past. Mutation rewrites the volatile parts of the line so every send is a
// distinct, *current* event, while leaving the vendor's syntax untouched.

const RE_ISO = /\d{4}-\d{2}-\d{2}([T ])\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:?\d{2})?/g;
// MariaDB / MySQL error log pads the hour with a space, not a zero
// ("2023-10-15  3:22:41"), so RE_ISO's two-digit hour never matched it and the
// line went out carrying the fixture's year.
const RE_ISO_SPACE_HOUR = /\d{4}-\d{2}-\d{2}  \d:\d{2}:\d{2}/g;
const RE_SLASH = /\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}/g;
const RE_BSD = /\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s(\d{2}:\d{2}:\d{2})/g;
const RE_CLF = /\d{2}\/(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\/\d{4}:\d{2}:\d{2}:\d{2}\s[+-]\d{4}/g;
const RE_DATE_ONLY = /(date=)(\d{4}-\d{2}-\d{2})/g;
const RE_TIME_ONLY = /(time=)(\d{2}:\d{2}:\d{2})/g;
const RE_EPOCH_S = /\b1[5-9]\d{8}\b/g;
const RE_EPOCH_MS = /\b1[5-9]\d{11}\b/g;
const RE_IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
// Identities that appear across the fixtures. Structural principals (root,
// admin, Administrator, SYSTEM, krbtgt) are deliberately NOT rotated: rules key
// on them by name, and renaming them would change what the event MEANS.
const RE_IDENT = /\b(alice|bob|carol|dave|eve|mallory|trent|jdoe|jsmith|msmith|jane\.doe|john\.doe|testuser|svc_backup|svc_sql|svc_app)\b/g;

const KEEP_IPS = new Set(["0.0.0.0", "255.255.255.255", "127.0.0.1", "8.8.8.8", "1.1.1.1", "169.254.169.254"]);

function mutateLine(line, c, mode) {
  if (mode === "none") return line;
  let s = line;

  // 1. Timestamps → now, in whatever shape the vendor used.
  s = s.replace(RE_ISO, (_m, sep, ms, zone) => {
    let out = c.ts.iso();                                   // 2026-08-17T12:34:56.789Z
    if (!ms) out = out.replace(/\.\d+/, "");
    if (sep === " ") out = out.replace("T", " ");
    if (zone === undefined) out = out.replace(/Z$/, "");
    else if (zone && zone !== "Z") out = out.replace(/Z$/, zone.includes(":") ? "+00:00" : "+0000");
    return out;
  });
  s = s.replace(RE_ISO_SPACE_HOUR, () => {
    const [d, t] = c.ts.iso().replace(/\.\d+Z$/, "").split("T");
    return `${d} ${t.replace(/^0/, " ")}`;
  });
  s = s.replace(RE_SLASH, () => c.ts.slash());
  s = s.replace(RE_CLF, () => c.ts.clf());
  s = s.replace(RE_BSD, () => c.ts.bsd());
  s = s.replace(RE_DATE_ONLY, (_m, k) => k + c.ts.date());
  s = s.replace(RE_TIME_ONLY, (_m, k) => k + c.ts.time());
  s = s.replace(RE_EPOCH_MS, () => String(c.ts.epochMs()));
  s = s.replace(RE_EPOCH_S, () => String(c.ts.epoch()));

  if (mode === "light") return s;

  // 2. Addresses → this run's pools, consistently within the line (the same
  //    fixture address maps to the same generated address on both sides of a
  //    "src -> dst" pair, so the event still reads as one flow).
  const ipMap = new Map();
  s = s.replace(RE_IPV4, (ip) => {
    if (KEEP_IPS.has(ip)) return ip;
    const oct = ip.split(".").map(Number);
    if (oct.some((o) => o > 255)) return ip;                // version string, not an IP
    let mapped = ipMap.get(ip);
    if (!mapped) {
      const priv = oct[0] === 10 || (oct[0] === 172 && oct[1] >= 16 && oct[1] <= 31) ||
        (oct[0] === 192 && oct[1] === 168) || oct[0] === 127;
      mapped = priv ? c.ipInt() : c.ipExt();
      ipMap.set(ip, mapped);
    }
    return mapped;
  });

  // 3. Identities → this run's user pool (structural principals excluded).
  const userMap = new Map();
  s = s.replace(RE_IDENT, (name) => {
    let mapped = userMap.get(name);
    if (!mapped) { mapped = c.user(); userMap.set(name, mapped); }
    return mapped;
  });

  return s;
}

// ── Event source ─────────────────────────────────────────────────────────────

function buildSource(cfg, ctx, log) {
  const corpus = loadCorpus(cfg, log);
  let builtins = TEMPLATES.slice();

  const famOk = (f) => {
    if (cfg.families && !cfg.families.includes(f)) return false;
    if (cfg.excludeFamilies && cfg.excludeFamilies.includes(f)) return false;
    return true;
  };
  const fmtOk = (f) => !cfg.formats || cfg.formats.includes(f);
  const labelOk = (l) => !cfg.parserFilter || cfg.parserFilter.some((p) => l.toLowerCase().includes(p));

  const keptCorpus = corpus.filter((e) => famOk(e.family) && fmtOk(e.format) && labelOk(e.label));
  builtins = builtins.filter((t) => famOk(t.family) && fmtOk(t.format) && labelOk(t.label));

  if (!keptCorpus.length && !builtins.length) {
    die("no event sources left after --families/--formats/--parsers filtering (see --list-parsers)");
  }

  const wrapRate = cfg.wrapRate != null ? cfg.wrapRate
    : cfg.wrap === "always" ? 1 : cfg.wrap === "never" ? 0 : null;   // null = shape-driven

  const pri = cfg.facility * 8 + cfg.severity;

  // A line that already carries a BSD/ISO timestamp + host at the very front IS
  // a syslog message — a fixture captured off the wire. Giving it a SECOND full
  // header produces something no collector would ever emit, and pushes the real
  // fields past the offset the vendor parsers anchor on. Such a line gets the
  // PRI alone when wrapping is asked for (exactly what a relay adds), and is
  // left untouched otherwise.
  const HEADERED = /^(?:[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}\s\S|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\S*\s\S)/;

  const wrapSyslog = (line, format) => {
    if (/^<\d{1,3}>/.test(line)) return line;                         // already framed, PRI and all
    const headered = HEADERED.test(line);
    let doWrap;
    if (wrapRate != null) doWrap = ctx.rnd() < wrapRate;
    else if (headered) doWrap = false;                                // auto: leave captured syslog alone
    else doWrap = format !== "json" && format !== "tsv";              // auto: text yes, JSON no
    if (!doWrap) return line;
    if (headered) return `<${pri}>${line}`;
    const tag = format === "cef" || format === "leef" ? "CEF" : "exsiem";
    return `<${pri}>${ctx.ts.bsd()} ${ctx.host()} ${tag}: ${line}`;
  };

  const builtinShare = keptCorpus.length && builtins.length
    ? cfg.builtinWeight
    : (builtins.length ? 1 : 0);

  // A handful of fixtures are genuinely multi-line (MySQL slow-query blocks,
  // stack traces). Sent verbatim over TCP they arrive as several events, so one
  // "event" in the stats would not be one event at the SIEM. Flattened by
  // default; --keep-multiline sends them as captured. Deliberate line splitting
  // remains available as the 'newline-injection' malformed kind.
  const flatten = (s) => (cfg.keepMultiline ? s : s.replace(/\r?\n\s*/g, " "));

  /** Render one event (post-wrap, pre-malform). */
  const render = () => {
    ctx.bad = ctx.rnd() < cfg.attackRate;
    if (ctx.rnd() < builtinShare) {
      const t = builtins[(ctx.rnd() * builtins.length) | 0];
      const line = flatten(t.gen(ctx));
      return t.wrap === false ? line : wrapSyslog(line, t.format);
    }
    const e = keptCorpus[(ctx.rnd() * keptCorpus.length) | 0];
    return wrapSyslog(flatten(mutateLine(e.line, ctx, cfg.mutate)), e.format);
  };

  return { render, corpusCount: keptCorpus.length, builtinCount: builtins.length, all: [...keptCorpus, ...builtins] };
}

// ── Malformer ────────────────────────────────────────────────────────────────

function makeMalformer(cfg, ctx) {
  const kinds = cfg.malformedKinds && cfg.malformedKinds.length ? cfg.malformedKinds : ALL_MALFORMED;
  return {
    kinds,
    /** @returns {{value: string|Buffer, kind: string|null}} */
    maybe(line) {
      if (cfg.malformedRate <= 0 || ctx.rnd() >= cfg.malformedRate) return { value: line, kind: null };
      const kind = kinds[(ctx.rnd() * kinds.length) | 0];
      try {
        return { value: MALFORMED_KINDS[kind].apply(line, ctx), kind };
      } catch {
        return { value: line.slice(0, Math.max(1, (line.length / 2) | 0)), kind: "truncate" };
      }
    },
  };
}

// ── Senders ──────────────────────────────────────────────────────────────────

const NEWLINE = Buffer.from("\n");

class Sender {
  constructor(cfg, stats) { this.cfg = cfg; this.stats = stats; }
  async start() {}
  send(_buf) {}
  flush() {}
  async stop() {}
}

class StdoutSender extends Sender {
  send(buf) {
    process.stdout.write(buf);
    process.stdout.write("\n");
    this.stats.sent++;
    this.stats.bytes += buf.length;
  }
}

class UdpSender extends Sender {
  constructor(cfg, stats) {
    super(cfg, stats);
    this.sockets = [];
    this.rr = 0;
    this.inflight = 0;
  }
  async start() {
    for (const t of this.cfg.targets) {
      const sock = dgram.createSocket(net.isIPv6(t.host) ? "udp6" : "udp4");
      sock.unref();
      sock.on("error", (err) => {
        this.stats.errors++;
        this.stats.lastError = `${t.host}:${t.port} ${err.code || err.message}`;
      });
      // A connected socket skips the per-send address resolution AND surfaces
      // ICMP port-unreachable as an error event on Linux — which is the only
      // way UDP ever tells you nothing is listening.
      await new Promise((res) => sock.connect(t.port, t.host, res));
      this.sockets.push(sock);
    }
  }
  send(buf) {
    if (this.cfg.mtu > 0 && buf.length > this.cfg.mtu) {
      buf = buf.subarray(0, this.cfg.mtu);
      this.stats.truncated++;
    }
    if (this.inflight >= this.cfg.maxInflight) { this.stats.dropped++; return; }
    const sock = this.cfg.balance === "random"
      ? this.sockets[(Math.random() * this.sockets.length) | 0]
      : this.sockets[this.rr++ % this.sockets.length];
    this.inflight++;
    sock.send(buf, (err) => {
      this.inflight--;
      if (err) {
        this.stats.errors++;
        this.stats.lastError = err.code || err.message;
      } else {
        this.stats.sent++;
        this.stats.bytes += buf.length;
      }
    });
  }
  async stop() {
    // Give in-flight datagrams a moment to leave the socket buffer.
    const deadline = Date.now() + 1000;
    while (this.inflight > 0 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 20));
    for (const s of this.sockets) { try { s.close(); } catch {} }
  }
}

class TcpSender extends Sender {
  constructor(cfg, stats) {
    super(cfg, stats);
    this.conns = [];
    this.rr = 0;
    this.stopping = false;
  }
  async start() {
    const wanted = [];
    for (const t of this.cfg.targets) {
      for (let i = 0; i < this.cfg.connections; i++) wanted.push(t);
    }
    this.conns = wanted.map((t) => this._makeConn(t));
    await Promise.all(this.conns.map((c) => c.ready));
  }
  _makeConn(target) {
    const conn = { target, sock: null, queue: [], queued: 0, writable: false, ready: null };
    const connect = () => {
      const sock = net.connect({ host: target.host, port: target.port });
      sock.setNoDelay(true);
      sock.unref();
      conn.sock = sock;
      conn.ready = new Promise((res) => {
        sock.once("connect", () => { conn.writable = true; res(); });
        sock.once("error", () => res());
      });
      sock.on("drain", () => { conn.writable = true; this._drainQueue(conn); });
      sock.on("error", (err) => {
        conn.writable = false;
        this.stats.errors++;
        this.stats.lastError = `${target.host}:${target.port} ${err.code || err.message}`;
      });
      sock.on("close", () => {
        conn.writable = false;
        if (this.stopping) return;
        this.stats.reconnects++;
        setTimeout(connect, 500).unref?.();
      });
    };
    connect();
    return conn;
  }
  _drainQueue(conn) {
    if (!conn.queue.length || !conn.writable) return;
    const batch = Buffer.concat(conn.queue);
    conn.queue = [];
    conn.queued = 0;
    this._rawWrite(conn, batch);
  }
  _rawWrite(conn, batch) {
    const ok = conn.sock.write(batch, (err) => {
      if (err) { this.stats.errors++; this.stats.lastError = err.code || err.message; }
    });
    if (!ok) conn.writable = false;
  }
  send(buf) {
    const conn = this.cfg.balance === "random"
      ? this.conns[(Math.random() * this.conns.length) | 0]
      : this.conns[this.rr++ % this.conns.length];
    const framed = this.cfg.framing === "octet"
      ? Buffer.concat([Buffer.from(`${buf.length} `), buf])
      : Buffer.concat([buf, NEWLINE]);
    if (!conn.sock || conn.sock.destroyed) { this.stats.dropped++; return; }
    if (conn.queued > this.cfg.maxInflight * 256) { this.stats.dropped++; return; }
    conn.queue.push(framed);
    conn.queued += framed.length;
    this.stats.sent++;
    this.stats.bytes += framed.length;
  }
  /** Called once per tick: one syscall per connection instead of one per event. */
  flush() {
    for (const conn of this.conns) {
      if (!conn.queue.length) continue;
      if (!conn.writable) {                   // backpressure — hold, drop only if unbounded
        if (conn.queued > this.cfg.maxInflight * 256) { conn.queue = []; conn.queued = 0; }
        continue;
      }
      const batch = Buffer.concat(conn.queue);
      conn.queue = [];
      conn.queued = 0;
      this._rawWrite(conn, batch);
    }
  }
  async stop() {
    this.stopping = true;
    this.flush();
    await new Promise((r) => setTimeout(r, 100));
    for (const c of this.conns) { try { c.sock?.end(); c.sock?.destroy(); } catch {} }
  }
}

// ── Rate profiles ────────────────────────────────────────────────────────────

/** Target EPS at `elapsed` seconds into the run. */
function targetEps(cfg, elapsed, rand) {
  const base = cfg.eps;
  let eps;
  switch (cfg.profile) {
    case "ramp": {
      const span = cfg.rampTime ?? (isFinite(cfg.duration) ? cfg.duration : 600);
      const f = span > 0 ? Math.min(1, elapsed / span) : 1;
      eps = base + (cfg.rampTo - base) * f;
      break;
    }
    case "step": {
      const span = cfg.rampTime ?? (isFinite(cfg.duration) ? cfg.duration : 600);
      const stage = Math.min(cfg.steps - 1, Math.floor((elapsed / Math.max(1, span)) * cfg.steps));
      eps = base + ((cfg.rampTo - base) * stage) / Math.max(1, cfg.steps - 1);
      break;
    }
    case "sine": {
      const phase = (2 * Math.PI * elapsed) / Math.max(1, cfg.wavePeriod);
      const mid = base * (1 + cfg.waveMin) / 2;
      const amp = base * (1 - cfg.waveMin) / 2;
      eps = mid + amp * Math.sin(phase);
      break;
    }
    case "burst": {
      const inCycle = elapsed % Math.max(1, cfg.burstEvery);
      eps = inCycle < cfg.burstFor ? base * cfg.burstMult : base;
      break;
    }
    default:
      eps = base;
  }
  if (cfg.jitter > 0) eps *= 1 + (rand() * 2 - 1) * cfg.jitter;
  return Math.max(0, eps);
}

// ── Buffer pool ──────────────────────────────────────────────────────────────
// Above a few thousand EPS the cost of rendering + mutating every event
// dominates, so we pre-render a pool of finished buffers and cycle it, rolling
// a slice over every tick so no buffer is older than --pool-ttl. Below that
// threshold every event is rendered fresh (--pool off forces this).

function resolvePoolSize(cfg) {
  if (cfg.pool === "off") return 0;
  if (cfg.pool && cfg.pool !== "auto") {
    const n = parseInt(cfg.pool, 10);
    if (!isFinite(n) || n < 0) die(`--pool must be auto, off, or a size (got "${cfg.pool}")`);
    return n;
  }
  if (cfg.maxRate) return 20000;
  if (cfg.eps <= 5000) return 0;                       // fresh events, plenty fast
  return Math.min(50000, Math.max(5000, Math.ceil(cfg.eps)));
}

// ── Stats ────────────────────────────────────────────────────────────────────

function newStats() {
  return { attempted: 0, sent: 0, bytes: 0, errors: 0, dropped: 0, truncated: 0, malformed: 0, reconnects: 0, generated: 0, lastError: null };
}

// ── Preflight ────────────────────────────────────────────────────────────────

async function preflight(cfg, out) {
  let allOk = true;
  for (const t of cfg.targets) {
    const label = `${t.host}:${t.port}/${cfg.proto}`;
    if (cfg.proto === "tcp") {
      const ok = await new Promise((res) => {
        const s = net.connect({ host: t.host, port: t.port });
        const done = (v) => { try { s.destroy(); } catch {} res(v); };
        s.setTimeout(3000);
        s.once("connect", () => done(true));
        s.once("timeout", () => done(false));
        s.once("error", () => done(false));
      });
      out(`  ${ok ? "OK  " : "FAIL"} ${label}${ok ? "" : "  (connection refused / timed out)"}`);
      allOk &&= ok;
    } else {
      const err = await new Promise((res) => {
        const s = dgram.createSocket(net.isIPv6(t.host) ? "udp6" : "udp4");
        s.on("error", (e) => { try { s.close(); } catch {} res(e); });
        s.connect(t.port, t.host, () => {
          s.send(Buffer.from(`<134>${new Date().toISOString()} mock_seclogs preflight probe\n`), (e) => {
            if (e) { try { s.close(); } catch {} return res(e); }
            // ICMP unreachable comes back asynchronously; give it a moment.
            setTimeout(() => { try { s.close(); } catch {} res(null); }, 400);
          });
        });
      });
      if (err) { out(`  FAIL ${label}  (${err.code || err.message})`); allOk = false; }
      else out(`  OK   ${label}  (probe sent; UDP cannot confirm delivery)`);
    }
  }
  return allOk;
}

// ── systemd unit ─────────────────────────────────────────────────────────────

function systemdUnit(cfg, name) {
  const args = cfg.rawArgs.filter((a, i, arr) =>
    a !== "--print-systemd" && !(arr[i - 1] === "--print-systemd" && !a.startsWith("-")) && !a.startsWith("--print-systemd="));
  const wrapper = path.join(REPO_ROOT, "mock_seclogs");
  const exec = fs.existsSync(wrapper) ? wrapper : `${process.execPath} ${SELF}`;
  return `[Unit]
Description=ExSIEM mock security-log firehose (${name})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${REPO_ROOT}
ExecStart=${exec} ${args.map((a) => (/[\s"']/.test(a) ? JSON.stringify(a) : a)).join(" ")}
Restart=always
RestartSec=5
# The firehose is deliberately CPU-hungry; keep it below the SIEM it feeds.
Nice=5
StandardOutput=journal
StandardError=journal
KillSignal=SIGTERM
TimeoutStopSec=20

[Install]
WantedBy=multi-user.target
`;
}

// ── Engine (one process: the whole run, or one worker's share) ───────────────

async function runEngine(cfg, { quiet } = {}) {
  const rand = mulberry32(cfg.seed);
  const ctx = makeContext(cfg, rand);
  const stats = newStats();
  const log = (m) => { if (!quiet) console.error(`[mock_seclogs] ${m}`); };

  const source = buildSource(cfg, ctx, log);
  const malformer = makeMalformer(cfg, ctx);

  const renderOne = () => {
    const line = source.render();
    const { value, kind } = malformer.maybe(line);
    if (kind) stats.malformed++;
    stats.generated++;
    return Buffer.isBuffer(value) ? value : Buffer.from(value, "utf8");
  };

  const sender = cfg.dryRun ? new StdoutSender(cfg, stats)
    : cfg.proto === "tcp" ? new TcpSender(cfg, stats)
      : new UdpSender(cfg, stats);
  await sender.start();

  // Buffer pool
  const poolSize = resolvePoolSize(cfg);
  let pool = null, poolCursor = 0, refreshCursor = 0;
  if (poolSize > 0) {
    pool = new Array(poolSize);
    for (let i = 0; i < poolSize; i++) pool[i] = renderOne();
  }

  const started = Date.now();
  let credits = 0;
  // Events handed to the sender. stats.sent is settled asynchronously for UDP
  // (it counts only what the socket accepted), so --max-events has to key off
  // a synchronous counter or it would overshoot by a whole tick.
  let emitted = 0;
  let stopping = false;
  let timer = null;
  let resolveDone;
  const done = new Promise((r) => { resolveDone = r; });

  const nextBuf = () => {
    if (!pool) return renderOne();
    const b = pool[poolCursor++ % poolSize];
    return b;
  };

  // Fractional refresh is CARRIED, not rounded up. Rounding up meant at least
  // one entry was re-rendered every single tick — 50/s at the default tick —
  // so a 20-entry pool turned over twice a second no matter what --pool-ttl
  // said, burning exactly the CPU the pool exists to save. Carrying the debt
  // makes the pool turn over once per --pool-ttl, as documented.
  let refreshDebt = 0;
  const refreshPool = (dtSec) => {
    if (!pool) return;
    refreshDebt += (poolSize * dtSec) / Math.max(1, cfg.poolTtl);
    const n = Math.floor(refreshDebt);
    if (n <= 0) return;
    refreshDebt -= n;
    for (let i = 0; i < n; i++) pool[refreshCursor++ % poolSize] = renderOne();
  };

  let lastTick = Date.now();
  const tick = () => {
    if (stopping) return;
    const now = Date.now();
    const dt = (now - lastTick) / 1000;
    lastTick = now;
    const elapsed = (now - started) / 1000;

    if (elapsed >= cfg.duration) return stop("duration reached");

    let budget;
    if (cfg.maxRate) {
      // Unpaced: a bounded slab per tick keeps the event loop responsive enough
      // to service socket callbacks and signals while still saturating the
      // link. maxInflight is the natural slab — beyond it UDP sends would only
      // queue up and be dropped locally.
      budget = cfg.maxInflight;
    } else {
      credits += targetEps(cfg, elapsed, rand) * dt;
      budget = Math.floor(credits);
      credits -= budget;
      // A stalled tick (GC, a slow disk, a paused TCP peer) must not build an
      // unbounded backlog that then fires as one huge burst.
      if (credits > cfg.eps) credits = cfg.eps;
    }

    if (isFinite(cfg.maxEvents)) budget = Math.min(budget, Math.max(0, cfg.maxEvents - emitted));

    for (let i = 0; i < budget; i++) { sender.send(nextBuf()); emitted++; }
    stats.attempted = emitted;
    sender.flush();
    refreshPool(dt);

    if (isFinite(cfg.maxEvents) && emitted >= cfg.maxEvents) return stop("max-events reached");
  };

  async function stop(reason) {
    if (stopping) return;
    stopping = true;
    if (timer) clearInterval(timer);
    await sender.stop();
    resolveDone({ stats, reason, elapsed: (Date.now() - started) / 1000 });
  }

  timer = setInterval(tick, cfg.tickMs);
  timer.unref?.();
  // Every socket is unref'd (so a dead peer can never wedge shutdown), which
  // leaves nothing holding the event loop open. This does.
  const keepalive = setInterval(() => {}, 1 << 30);

  return {
    stop,
    done: done.finally(() => clearInterval(keepalive)),
    stats,
    source,
    poolSize,
    started,
  };
}

// ── Child worker mode ────────────────────────────────────────────────────────

async function runChild(cfg) {
  const engine = await runEngine(cfg, { quiet: true });
  let last = { sent: 0, bytes: 0 };
  const report = (final = false) => {
    const s = engine.stats;
    process.send?.({
      t: final ? "final" : "stats",
      attempted: s.attempted, sent: s.sent, bytes: s.bytes, errors: s.errors, dropped: s.dropped,
      malformed: s.malformed, truncated: s.truncated, reconnects: s.reconnects,
      lastError: s.lastError,
      dSent: s.sent - last.sent, dBytes: s.bytes - last.bytes,
    });
    last = { sent: s.sent, bytes: s.bytes };
  };
  const t = setInterval(() => report(false), 1000);
  t.unref?.();
  process.on("message", (m) => { if (m === "stop") engine.stop("parent asked to stop"); });
  const onSig = () => engine.stop("signal");
  process.on("SIGINT", onSig);
  process.on("SIGTERM", onSig);
  await engine.done;
  clearInterval(t);
  report(true);
  // Give the IPC message a tick to flush before the process exits.
  setTimeout(() => process.exit(0), 50);
}

// ── Parent / single-process orchestration ────────────────────────────────────

function resolveWorkers(cfg) {
  if (cfg.workers !== "auto") {
    const n = parseInt(cfg.workers, 10);
    if (!isFinite(n) || n < 1) die(`--workers must be a positive integer or "auto" (got "${cfg.workers}")`);
    return n;
  }
  if (cfg.dryRun) return 1;
  const cpus = Math.max(1, os.cpus().length);
  if (cfg.maxRate) return Math.max(1, Math.min(cpus - 1, 4));
  return Math.max(1, Math.min(cpus, Math.ceil(cfg.eps / 20000)));
}

function banner(cfg, out, extra = {}) {
  const tgt = cfg.targets.map((t) => `${t.host}:${t.port}`).join(", ");
  const rate = cfg.maxRate ? "unpaced (--max-rate)" : `${num(cfg.eps)} EPS${cfg.profile !== "constant" ? ` (${cfg.profile})` : ""}`;
  out(`target      ${cfg.dryRun ? "stdout (--dry-run)" : `${tgt}  ${cfg.proto.toUpperCase()}`}`);
  out(`rate        ${rate}${extra.workers > 1 ? `  across ${extra.workers} workers` : ""}`);
  out(`duration    ${fmtDuration(cfg.duration)}${isFinite(cfg.maxEvents) ? `  or ${num(cfg.maxEvents)} events` : ""}`);
  out(`content     ${num(extra.corpusCount ?? 0)} corpus lines + ${num(extra.builtinCount ?? 0)} built-in templates` +
      `  · mutate=${cfg.mutate} · attack-rate=${cfg.attackRate}`);
  out(`malformed   ${cfg.malformedRate > 0 ? `${(cfg.malformedRate * 100).toFixed(1)}% of events, kinds: ${(cfg.malformedKinds ?? ALL_MALFORMED).join(",")}` : "off"}`);
  if (extra.poolSize) out(`pool        ${num(extra.poolSize)} pre-rendered events, rolled every ${cfg.poolTtl}s`);
  out(`seed        ${cfg.seed}`);
  if (!cfg.dryRun && cfg.targets.some((t) => t.port === 514)) {
    out(`note        port 514 — ExSIEM's own listener defaults to 5514 (SYSLOG_PORT).`);
    out(`            If nothing lands, run --check, or drop --port to use 5514.`);
  }
}

async function main() {
  const cfg = parseArgs(process.argv.slice(2));

  // Output plumbing: everything human-facing goes to stderr so --dry-run's
  // event stream on stdout stays pipeable.
  let logStream = null;
  if (cfg.logFile) {
    logStream = fs.createWriteStream(cfg.logFile, { flags: "a" });
  }
  const out = (msg) => {
    const line = `[mock_seclogs] ${msg}`;
    if (!cfg.quiet) console.error(line);
    logStream?.write(line + "\n");
  };

  // ── listings ──────────────────────────────────────────────────────────────
  if (cfg.listMalformed) {
    console.log("Malformed kinds (--malformed-kinds a,b,c):\n");
    for (const k of ALL_MALFORMED) console.log(`  ${k.padEnd(18)} ${MALFORMED_KINDS[k].doc}`);
    return;
  }
  if (cfg.listFamilies || cfg.listFormats || cfg.listParsers) {
    const corpus = loadCorpus(cfg, () => {});
    const all = [...corpus, ...TEMPLATES];
    if (cfg.listFamilies) {
      const counts = new Map();
      for (const e of all) counts.set(e.family, (counts.get(e.family) ?? 0) + 1);
      console.log("Families (--families a,b,c):\n");
      for (const [f, n] of [...counts].sort((a, b) => b[1] - a[1])) console.log(`  ${f.padEnd(12)} ${String(n).padStart(5)} sources`);
    }
    if (cfg.listFormats) {
      const counts = new Map();
      for (const e of all) counts.set(e.format, (counts.get(e.format) ?? 0) + 1);
      console.log("\nFormats (--formats a,b,c):\n");
      for (const [f, n] of [...counts].sort((a, b) => b[1] - a[1])) console.log(`  ${f.padEnd(12)} ${String(n).padStart(5)} sources`);
    }
    if (cfg.listParsers) {
      console.log("\nSources (--parsers <substring>):\n");
      for (const e of all) console.log(`  ${e.family.padEnd(11)} ${e.format.padEnd(7)} ${e.label}`);
      console.log(`\n  ${all.length} sources total (${corpus.length} corpus, ${TEMPLATES.length} built-in)`);
    }
    return;
  }
  if (cfg.printSystemd) {
    process.stdout.write(systemdUnit(cfg, cfg.printSystemd));
    return;
  }
  if (cfg.check) {
    out(`preflight: ${cfg.targets.length} target(s), ${cfg.proto.toUpperCase()}`);
    const ok = await preflight(cfg, (m) => console.error(m));
    process.exit(ok ? 0 : 1);
  }

  // ── child worker ──────────────────────────────────────────────────────────
  if (cfg.childIndex != null) return runChild(cfg);

  if (cfg.pidFile) {
    fs.writeFileSync(cfg.pidFile, `${process.pid}\n`);
    const rm = () => { try { fs.unlinkSync(cfg.pidFile); } catch {} };
    process.on("exit", rm);
  }

  // ── sample mode ───────────────────────────────────────────────────────────
  if (cfg.sample) {
    const ctx = makeContext(cfg, mulberry32(cfg.seed));
    const source = buildSource(cfg, ctx, out);
    const malformer = makeMalformer(cfg, ctx);
    for (let i = 0; i < cfg.sample; i++) {
      const { value, kind } = malformer.maybe(source.render());
      const text = Buffer.isBuffer(value) ? value.toString("binary") : value;
      process.stdout.write((kind ? `[malformed:${kind}] ` : "") + text + "\n");
    }
    return;
  }

  const workers = resolveWorkers(cfg);
  const startedAt = Date.now();

  // ── single process ────────────────────────────────────────────────────────
  if (workers === 1) {
    const engine = await runEngine(cfg, { quiet: cfg.quiet });
    banner(cfg, out, { workers, corpusCount: engine.source.corpusCount, builtinCount: engine.source.builtinCount, poolSize: engine.poolSize });
    out("running — Ctrl-C to stop");
    let last = { sent: 0, bytes: 0, t: Date.now() };
    const statsTimer = cfg.statsInterval > 0 ? setInterval(() => {
      const s = engine.stats;
      const now = Date.now();
      const dt = (now - last.t) / 1000;
      printStats(cfg, out, {
        elapsed: (now - startedAt) / 1000,
        eps: dt > 0 ? (s.sent - last.sent) / dt : 0,
        target: cfg.maxRate ? null : targetEps(cfg, (now - startedAt) / 1000, Math.random),
        stats: s,
      });
      last = { sent: s.sent, bytes: s.bytes, t: now };
    }, cfg.statsInterval * 1000) : null;
    statsTimer?.unref?.();

    installSignals(() => engine.stop("interrupted"));
    const { stats, reason, elapsed } = await engine.done;
    if (statsTimer) clearInterval(statsTimer);
    summarise(cfg, out, stats, elapsed, reason, workers);
    return;
  }

  // ── multi-process ─────────────────────────────────────────────────────────
  const children = [];
  const agg = newStats();
  const childStats = new Map();

  for (let i = 0; i < workers; i++) {
    const args = [];
    // Rebuild a clean argv for the child: it must NOT re-split the work.
    for (const [k, v] of Object.entries({
      "--proto": cfg.proto, "--framing": cfg.framing, "--balance": cfg.balance,
      "--connections": cfg.connections, "--mtu": cfg.mtu, "--tick-ms": cfg.tickMs,
      "--profile": cfg.profile, "--jitter": cfg.jitter, "--wave-min": cfg.waveMin,
      "--wave-period": cfg.wavePeriod, "--burst-every": cfg.burstEvery,
      "--burst-for": cfg.burstFor, "--burst-mult": cfg.burstMult,
      "--malformed-rate": cfg.malformedRate, "--malformed-size": cfg.malformedSize,
      "--attack-rate": cfg.attackRate, "--hosts": cfg.hosts, "--users": cfg.users,
      "--mutate": cfg.mutate, "--wrap": cfg.wrap, "--facility": cfg.facility,
      "--severity": cfg.severity, "--builtin-weight": cfg.builtinWeight,
      "--pool-ttl": cfg.poolTtl, "--max-inflight": cfg.maxInflight,
      "--seed": (cfg.seed + i * 7919) >>> 0,
      "--eps": cfg.maxRate ? 1 : Math.max(1, cfg.eps / workers),
      "--duration": isFinite(cfg.duration) ? cfg.duration : "forever",
      "--workers": 1, "--stats-interval": 0, "--_child": i,
    })) args.push(k, String(v));
    if (cfg.maxRate) args.push("--max-rate");
    if (cfg.rampTo != null) args.push("--ramp-to", String(cfg.rampTo / workers));
    if (cfg.rampTime != null) args.push("--ramp-time", String(cfg.rampTime));
    if (cfg.steps !== DEFAULTS.steps) args.push("--steps", String(cfg.steps));
    if (isFinite(cfg.maxEvents)) args.push("--max-events", String(Math.ceil(cfg.maxEvents / workers)));
    if (cfg.malformedKinds) args.push("--malformed-kinds", cfg.malformedKinds.join(","));
    if (cfg.malformedOnly) args.push("--malformed-only");
    if (cfg.families) args.push("--families", cfg.families.join(","));
    if (cfg.excludeFamilies) args.push("--exclude-families", cfg.excludeFamilies.join(","));
    if (cfg.formats) args.push("--formats", cfg.formats.join(","));
    if (cfg.parserFilter) args.push("--parsers", cfg.parserFilter.join(","));
    if (cfg.corpusDir) args.push("--corpus", cfg.corpusDir);
    if (cfg.noCorpus) args.push("--no-corpus");
    if (cfg.keepMultiline) args.push("--keep-multiline");
    if (cfg.pool) args.push("--pool", String(cfg.pool));
    if (cfg.wrapRate != null) args.push("--wrap-rate", String(cfg.wrapRate));
    for (const t of cfg.targets) args.push("--target", `${t.host}:${t.port}`);

    const child = fork(SELF, args, { stdio: ["ignore", "inherit", "inherit", "ipc"] });
    children.push(child);
    childStats.set(child.pid, { sent: 0, bytes: 0, dSent: 0, dBytes: 0 });
    child.on("message", (m) => childStats.set(child.pid, m));
  }

  banner(cfg, out, { workers, corpusCount: cfg.noCorpus ? 0 : countCorpusQuick(cfg), builtinCount: TEMPLATES.length });
  out(`running — ${workers} worker processes, Ctrl-C to stop`);

  const total = () => {
    const t = newStats();
    for (const s of childStats.values()) {
      t.attempted += s.attempted ?? 0; t.sent += s.sent ?? 0; t.bytes += s.bytes ?? 0; t.errors += s.errors ?? 0;
      t.dropped += s.dropped ?? 0; t.malformed += s.malformed ?? 0;
      t.truncated += s.truncated ?? 0; t.reconnects += s.reconnects ?? 0;
      if (s.lastError) t.lastError = s.lastError;
    }
    return t;
  };

  let lastTotal = 0, lastT = Date.now();
  const statsTimer = cfg.statsInterval > 0 ? setInterval(() => {
    const t = total();
    const now = Date.now();
    const dt = (now - lastT) / 1000;
    printStats(cfg, out, {
      elapsed: (now - startedAt) / 1000,
      eps: dt > 0 ? (t.sent - lastTotal) / dt : 0,
      target: cfg.maxRate ? null : targetEps(cfg, (now - startedAt) / 1000, Math.random),
      stats: t,
      workers,
    });
    lastTotal = t.sent; lastT = now;
  }, cfg.statsInterval * 1000) : null;
  statsTimer?.unref?.();

  const stopAll = () => { for (const c of children) { try { c.send("stop"); } catch {} } };
  installSignals(stopAll);
  if (isFinite(cfg.duration)) setTimeout(stopAll, cfg.duration * 1000 + 500).unref?.();

  await Promise.all(children.map((c) => new Promise((res) => c.once("exit", res))));
  if (statsTimer) clearInterval(statsTimer);
  Object.assign(agg, total());
  summarise(cfg, out, agg, (Date.now() - startedAt) / 1000, "workers finished", workers);
}

function countCorpusQuick(cfg) {
  try { return loadCorpus(cfg, () => {}).length; } catch { return 0; }
}

function printStats(cfg, out, { elapsed, eps, target, stats, workers }) {
  if (cfg.jsonStats) {
    const rec = {
      ts: new Date().toISOString(), elapsed_sec: Math.round(elapsed), eps: Math.round(eps),
      target_eps: target == null ? null : Math.round(target), attempted: stats.attempted, sent: stats.sent, bytes: stats.bytes,
      malformed: stats.malformed, errors: stats.errors, dropped: stats.dropped,
      truncated: stats.truncated, reconnects: stats.reconnects, workers: workers ?? 1,
      last_error: stats.lastError ?? null,
    };
    console.log(JSON.stringify(rec));
    return;
  }
  const parts = [
    fmtDuration(elapsed),
    `${num(eps)} eps${target != null ? `/${num(target)}` : ""}`,
    `sent ${num(stats.sent)}`,
    fmtBytes(stats.bytes),
  ];
  if (stats.malformed) parts.push(`malformed ${num(stats.malformed)}`);
  if (stats.truncated) parts.push(`mtu-clipped ${num(stats.truncated)}`);
  if (stats.dropped) parts.push(`dropped ${num(stats.dropped)}`);
  if (stats.reconnects) parts.push(`reconnects ${num(stats.reconnects)}`);
  if (stats.errors) parts.push(`errors ${num(stats.errors)}${stats.lastError ? ` (${stats.lastError})` : ""}`);
  out(parts.join("  "));
}

function summarise(cfg, out, stats, elapsed, reason, workers) {
  out(`stopped — ${reason}`);
  const avg = elapsed > 0 ? stats.sent / elapsed : 0;
  if (cfg.jsonStats) {
    console.log(JSON.stringify({
      ts: new Date().toISOString(), summary: true, elapsed_sec: Math.round(elapsed),
      attempted: stats.attempted, sent: stats.sent, bytes: stats.bytes, avg_eps: Math.round(avg), malformed: stats.malformed,
      errors: stats.errors, dropped: stats.dropped, truncated: stats.truncated,
      reconnects: stats.reconnects, workers, reason,
    }));
    return;
  }
  out(`  ran for      ${fmtDuration(elapsed)}`);
  out(`  events sent  ${num(stats.sent)}   (${num(avg)} EPS average)`);
  if (stats.attempted > stats.sent) {
    out(`  attempted    ${num(stats.attempted)}   (${num(stats.attempted - stats.sent)} the socket would not accept)`);
  }
  out(`  bytes sent   ${fmtBytes(stats.bytes)}`);
  if (stats.malformed) out(`  malformed    ${num(stats.malformed)} (${((stats.malformed / Math.max(1, stats.sent)) * 100).toFixed(1)}%)`);
  if (stats.truncated) out(`  mtu-clipped  ${num(stats.truncated)}`);
  if (stats.dropped) out(`  dropped      ${num(stats.dropped)} (local backpressure — the SIEM never saw these)`);
  if (stats.reconnects) out(`  reconnects   ${num(stats.reconnects)}`);
  if (stats.errors) out(`  errors       ${num(stats.errors)}${stats.lastError ? ` (last: ${stats.lastError})` : ""}`);
  if (/ECONNREFUSED/.test(stats.lastError ?? "")) {
    out("  hint         the target refused these datagrams — nothing is listening on");
    out("               that host:port. Check the port (ExSIEM's own default is 5514)");
    out("               and the firewall, then re-run with --check.");
  }
}

function installSignals(stop) {
  let hits = 0;
  const handler = () => {
    hits++;
    if (hits > 1) process.exit(130);
    stop();
  };
  process.on("SIGINT", handler);
  process.on("SIGTERM", handler);
  process.on("SIGHUP", handler);
}

main().catch((err) => {
  console.error(`mock_seclogs: ${err?.stack || err}`);
  process.exit(1);
});
