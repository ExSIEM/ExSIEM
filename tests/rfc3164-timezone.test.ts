/**
 * RFC3164 timestamps: deterministic UTC interpretation.
 *
 * Classic BSD-syslog timestamps ("Jul 21 14:30:00") carry no timezone. The old
 * code parsed them via `new Date(...)` — V8 interprets that in the SERVER's
 * local timezone, so the same device stream landed at different absolute times
 * depending on where the SIEM ran (every non-UTC server skewed all RFC3164
 * events by its UTC offset). Now: _parseRfc3164Utc interprets as UTC by
 * default, with SYSLOG_TZ_OFFSET_MINUTES for device fleets sending local time.
 *
 * Tests 3–4 run in subprocesses with TZ=America/New_York to prove the result
 * no longer depends on the server timezone.
 *
 * Run: npx tsx tests/rfc3164-timezone.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { spawnSync } from "child_process";
import { fileURLToPath } from "url";
import { _parseRfc3164Utc, parseLogLine } from "../server/logParsers";

const THIS_FILE = fileURLToPath(import.meta.url);
let passed = 0, failed = 0;
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅ " + m); } else { failed++; console.log("  ❌ " + m); } };

// A yearless stamp means its most recent occurrence: read before that day has
// come round this year, "Jul 21" is LAST July (the parser's rule, _yearlessUtcMs).
// These checks assumed the current year and failed from 1 January to 20 July.
const yearOfLatest = (mon: number, day: number) => {
  const y = new Date().getUTCFullYear();
  return Date.UTC(y, mon, day) - Date.now() > 24 * 3600 * 1000 ? y - 1 : y;
};
const YEAR = yearOfLatest(6, 21);

// ── Child modes ──────────────────────────────────────────────────────────────
if (process.env.TZ_TEST_CHILD === "utc-default") {
  // Running with TZ=America/New_York: the parse must STILL be UTC.
  const d = _parseRfc3164Utc("Jul 21 14:30:00");
  const expect = `${YEAR}-07-21T14:30:00.000Z`;
  if (d?.toISOString() !== expect) { console.error(`child: expected ${expect}, got ${d?.toISOString()} (TZ=${process.env.TZ})`); process.exit(1); }
  const p: any = parseLogLine("<34>Jul 21 14:30:00 host-A sshd[777]: Failed password for invalid user root from 203.0.113.77 port 4242 ssh2");
  const ts = p.timestamp instanceof Date ? p.timestamp.toISOString() : String(p.timestamp);
  if (!ts.startsWith(`${YEAR}-07-21T14:30:00`)) { console.error(`child: parseLogLine timestamp not UTC-deterministic: ${ts}`); process.exit(1); }
  process.exit(0);
}
if (process.env.TZ_TEST_CHILD === "offset") {
  // SYSLOG_TZ_OFFSET_MINUTES=-420: device sends US-Pacific local time → +7h to UTC.
  const d = _parseRfc3164Utc("Jul 21 14:30:00");
  const expect = `${YEAR}-07-21T21:30:00.000Z`;
  if (d?.toISOString() !== expect) { console.error(`child: expected ${expect} with -420 offset, got ${d?.toISOString()}`); process.exit(1); }
  process.exit(0);
}

function runChild(mode: string, env: Record<string, string>): { status: number | null; out: string } {
  const r = spawnSync("npx", ["tsx", THIS_FILE], {
    env: { ...process.env, TZ_TEST_CHILD: mode, ...env },
    encoding: "utf8", timeout: 120_000,
  });
  return { status: r.status, out: (r.stdout || "") + (r.stderr || "") };
}

function main() {
  console.log("\n── 1. UTC interpretation in this process ──");
  {
    const d = _parseRfc3164Utc("Jul 21 14:30:00");
    ok(d?.toISOString() === `${YEAR}-07-21T14:30:00.000Z`, "Jul 21 14:30:00 → 14:30 UTC exactly");
    ok(_parseRfc3164Utc("Xyz 21 14:30:00") === null, "garbage month token → null (never Invalid Date)");
    ok(_parseRfc3164Utc("not a timestamp") === null, "non-timestamp → null");
  }

  console.log("\n── 2. Single-digit day + all months resolve ──");
  {
    const d = _parseRfc3164Utc("Mar  5 03:04:05");
    ok(d?.toISOString() === `${yearOfLatest(2, 5)}-03-05T03:04:05.000Z`, "double-space single-digit day parses");
  }

  console.log("\n── 3. Server timezone independence (subprocess TZ=America/New_York) ──");
  {
    const r = runChild("utc-default", { TZ: "America/New_York" });
    ok(r.status === 0, "same UTC result under a non-UTC server timezone" + (r.status === 0 ? "" : " — " + r.out.slice(-400)));
  }

  console.log("\n── 4. Device-local offset override (subprocess SYSLOG_TZ_OFFSET_MINUTES=-420) ──");
  {
    const r = runChild("offset", { SYSLOG_TZ_OFFSET_MINUTES: "-420", TZ: "America/New_York" });
    ok(r.status === 0, "-420 offset shifts device-local time to UTC correctly" + (r.status === 0 ? "" : " — " + r.out.slice(-400)));
  }

  console.log("\n═══════════════════════════════════════════");
  console.log(`  rfc3164-timezone: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════");
  process.exit(failed > 0 ? 1 : 0);
}

main();
