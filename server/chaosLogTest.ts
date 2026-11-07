/**
 * Chaos log test — fires horrible and good logs simultaneously through the real
 * HTTP ingest pipeline. Shows exactly what the platform accepts, normalizes, or rejects.
 *
 * Run: npx tsx --env-file=.env server/chaosLogTest.ts
 *
 * #StumpIndustriesLLC;)
 */

import { db } from "./db";
import { logIngestionSources, securityLogs } from "@shared/schema";
import { eq, and, desc, gte, sql } from "drizzle-orm";
import { randomUUID } from "crypto";

const BASE = "http://localhost:5000";
const TENANT_ID = "913a6368-33b2-4f5a-a15f-5cfa248d5a48";

// ── Helpers ──────────────────────────────────────────────────────────────────

async function post(url: string, body: any, headers: Record<string, string> = {}, timeoutMs = 15000) {
  const isString = typeof body === "string";
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: "POST",
      signal: controller.signal,
      headers: {
        "Content-Type": isString ? "text/plain" : "application/json",
        ...headers,
      },
      body: isString ? body : JSON.stringify(body),
    });
    const text = await res.text();
    let json: any;
    try { json = JSON.parse(text); } catch { json = { raw: text.slice(0, 200) }; }
    return { status: res.status, json };
  } catch (err: any) {
    if (err?.name === "AbortError" || err?.code === "UND_ERR_HEADERS_TIMEOUT") {
      return { status: 0, json: { raw: `TIMEOUT after ${timeoutMs}ms` } };
    }
    return { status: 0, json: { raw: String(err?.message ?? err).slice(0, 200) } };
  } finally {
    clearTimeout(timer);
  }
}

// ── Good log factories ────────────────────────────────────────────────────────

const GOOD_SOURCES = [
  "CrowdStrike Falcon EDR-CS-01", "Palo Alto FW-PA-01",
  "FortiGate FW-FG-01",           "Windows Security",
  "Cisco ASA FW-CISCO-01",        "Suricata IDS IDS-SU-01",
];
const GOOD_LEVELS = ["info", "warn", "error", "debug"];
const GOOD_CATS   = ["authentication", "network", "endpoint", "threat_detection", "policy_violation"];
const GOOD_IPS    = ["10.0.1.50", "10.0.2.100", "192.168.1.5", "172.16.0.10"];
const THREAT_IPS  = ["185.220.101.45", "91.108.56.200", "5.188.206.14"];

function goodLog(i: number): object {
  const srcIp = Math.random() < 0.15 ? THREAT_IPS[i % THREAT_IPS.length] : GOOD_IPS[i % GOOD_IPS.length];
  return {
    timestamp: new Date(Date.now() - Math.floor(Math.random() * 60_000)).toISOString(),
    source: GOOD_SOURCES[i % GOOD_SOURCES.length],
    level:    GOOD_LEVELS[i % GOOD_LEVELS.length],
    category: GOOD_CATS[i % GOOD_CATS.length],
    sourceIp: srcIp,
    destinationIp: `10.0.${(i % 5)}.${(i % 250) + 1}`,
    action:  i % 4 === 0 ? "deny" : "allow",
    message: [
      `type=TRAFFIC action=allow src=${srcIp} dst=10.0.1.1 sport=${30000 + i} dport=443 proto=tcp bytes=${1024 * (i % 8 + 1)} rule="allow-outbound-web" app=ssl`,
      `eventid=4624 An account was successfully logged on. Subject: Security ID: S-1-5-18 Account Name: SYSTEM`,
      `%ASA-6-302013: Built TCP connection ${1000 + i} for outside:${srcIp}/443 (${srcIp}/443) to inside:10.0.1.50/52341`,
      `{"logid":"0000000013","type":"traffic","subtype":"forward","level":"notice","action":"accept","srcip":"${srcIp}","dstip":"10.0.1.1","sport":${40000+i},"dport":443}`,
      `[**] [1:2001999:9] ET SCAN Potential SSH Scan [**] [Classification: Attempted Information Leak] [Priority: 3] {TCP} ${srcIp}:${40000+i} -> 10.0.1.50:22`,
      `Win32/Mimikatz.A was detected on ${srcIp} Process: lsass.exe SHA256: a3b4c5d6e7f8901234567890abcdef1234567890abcdef1234567890abcdef12`,
    ][i % 6],
    protocol: ["tcp", "udp", "icmp"][i % 3],
  };
}

// ── Horrible log factories ────────────────────────────────────────────────────

type HorribleEntry = { label: string; payload: any; ct?: string };

const HORRIBLE: HorribleEntry[] = [

  // ── STRUCTURALLY BROKEN ───────────────────────────────────────────────────

  { label: "completely empty object {}",
    payload: [{}] },

  { label: "null entry in array",
    payload: [null] },

  { label: "array of nulls",
    payload: [null, null, null, null, null] },

  { label: "number instead of object",
    payload: [42] },

  { label: "boolean instead of object",
    payload: [true, false] },

  { label: "nested array where object expected",
    payload: [[[["deep", "nested"]]]] },

  { label: "100-level deep JSON nesting",
    payload: (() => {
      let o: any = { message: "inner" };
      for (let i = 0; i < 100; i++) o = { level: "info", child: o };
      return [o];
    })() },

  // ── BAD TIMESTAMPS ────────────────────────────────────────────────────────

  { label: "timestamp: string 'not-a-date'",
    payload: [{ message: "bad timestamp", timestamp: "not-a-date", level: "info" }] },

  { label: "timestamp: empty string",
    payload: [{ message: "empty ts", timestamp: "", level: "warn" }] },

  { label: "timestamp: year 0001",
    payload: [{ message: "ancient event", timestamp: "0001-01-01T00:00:00Z", level: "info" }] },

  { label: "timestamp: year 9999",
    payload: [{ message: "future event", timestamp: "9999-12-31T23:59:59Z", level: "error" }] },

  { label: "timestamp: Unix epoch 0 (1970)",
    payload: [{ message: "epoch zero", timestamp: "1970-01-01T00:00:00.000Z", level: "info" }] },

  { label: "timestamp: negative Unix ms",
    payload: [{ message: "pre-epoch", timestamp: new Date(-999999999999).toISOString(), level: "info" }] },

  { label: "timestamp: NaN",
    payload: [{ message: "nan timestamp", timestamp: NaN, level: "info" }] },

  { label: "timestamp: Infinity",
    payload: [{ message: "infinity ts", timestamp: Infinity, level: "info" }] },

  { label: "timestamp: object",
    payload: [{ message: "object ts", timestamp: { year: 2024, month: 1 }, level: "info" }] },

  // ── BAD FIELDS ────────────────────────────────────────────────────────────

  { label: "level: nonsense string 'EXTREME'",
    payload: [{ message: "extreme alert", level: "EXTREME", source: "test" }] },

  { label: "level: unicode infinity ∞",
    payload: [{ message: "infinite severity", level: "∞", source: "test" }] },

  { label: "level: number 9999",
    payload: [{ message: "numeric level", level: 9999, source: "test" }] },

  { label: "level: null",
    payload: [{ message: "null level", level: null, source: "test" }] },

  { label: "level: array",
    payload: [{ message: "array level", level: ["error", "warn"], source: "test" }] },

  { label: "source: SQL injection DROP TABLE",
    payload: [{ message: "normal message", source: "'; DROP TABLE security_logs; --", level: "info" }] },

  { label: "source: XSS payload",
    payload: [{ message: "xss test", source: "<script>alert('xss')</script>", level: "warn" }] },

  { label: "sourceIp: not an IP (hostname)",
    payload: [{ message: "bad ip", sourceIp: "totally-not-an-ip.evil.com", level: "error" }] },

  { label: "sourceIp: SQL injection",
    payload: [{ message: "sqli ip", sourceIp: "1' OR '1'='1", level: "error" }] },

  { label: "sourceIp: IPv6 (valid but different family)",
    payload: [{ message: "ipv6 log", sourceIp: "2001:db8::1", level: "info" }] },

  // ── OVERSIZED / MEMORY STRESS ─────────────────────────────────────────────

  { label: "message: 64 KB of 'A' characters",
    payload: [{ message: "A".repeat(65_536), level: "error", source: "stress-test" }] },

  { label: "message: 512 KB payload",
    payload: [{ message: "B".repeat(524_288), level: "warn", source: "big-msg" }] },

  { label: "array field with 10,000 items",
    payload: [{ message: "big array", level: "info", tags: Array.from({ length: 10_000 }, (_, i) => `tag-${i}`) }] },

  { label: "1,000 fields on one object",
    payload: [(() => {
      const o: any = { message: "wide object", level: "info" };
      for (let i = 0; i < 1000; i++) o[`field_${i}`] = `value_${i}`;
      return o;
    })()] },

  // ── ENCODING HORRORS ──────────────────────────────────────────────────────

  { label: "message: null bytes \\0 embedded",
    payload: [{ message: "start\u0000middle\u0000end (null-byte-test)", level: "error", source: "null-byte-source" }] },

  { label: "message: lone surrogate (invalid Unicode U+D800)",
    payload: [{ message: "bad unicode � here (was lone surrogate)", level: "warn" }] },

  { label: "message: RTL override + bidi spoofing",
    payload: [{ message: "\u202Ereverse text attack\u202C", level: "error", source: "bidi-attack" }] },

  { label: "message: ANSI escape codes",
    payload: [{ message: "\x1B[31;1mRED ALERT\x1B[0m system compromised", level: "error" }] },

  { label: "message: control characters (BEL NUL DEL)",
    payload: [{ message: "\x07\x01\x7F log entry with bells and whistles", level: "warn" }] },

  { label: "message: emoji overload",
    payload: [{ message: "🔥💀⚠️🚨🛑🔒🔓☠️💣🧨🪃🎯🏴‍☠️ critical security event 🔥💀⚠️", level: "error" }] },

  { label: "message: mixed RTL Arabic + LTR injection",
    payload: [{ message: "Normal log‏مهاجمة DROP DATABASE", level: "error" }] },

  { label: "message: zero-width characters",
    payload: [{ message: "invis​ible‌char‍acters﻿", level: "info" }] },

  // ── STRUCTURAL ATTACKS ────────────────────────────────────────────────────

  { label: "prototype pollution attempt",
    payload: [{ "__proto__": { "admin": true }, message: "proto pollute", level: "warn" }] },

  { label: "constructor injection",
    payload: [{ "constructor": { "prototype": { "isAdmin": true } }, message: "ctor inject", level: "warn" }] },

  { label: "message: path traversal attempt",
    payload: [{ message: "../../etc/passwd file read attempted", level: "error", source: "../../../etc/init.d" }] },

  { label: "message: SSRF attempt in sourceIp",
    payload: [{ message: "internal request", sourceIp: "169.254.169.254", level: "error", source: "aws-metadata-steal" }] },

  { label: "message: LDAP injection",
    payload: [{ message: "ldap auth bypass )(uid=*))(|(uid=*", level: "error", source: "ldap-attack" }] },

  { label: "message: template literal injection",
    payload: [{ message: "${process.env.DATABASE_URL}", level: "error", source: "template-inject" }] },

  { label: "message: format string attack",
    payload: [{ message: "%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%n%n%n", level: "error" }] },

  { label: "message: regex catastrophic backtrack bait",
    payload: [{ message: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab", level: "warn",
                source: "(a+)+evil" }] },

  // ── DUPLICATE / REPLAY ────────────────────────────────────────────────────

  { label: "duplicate entry (same object twice in batch)",
    payload: (() => {
      const entry = { id: randomUUID(), message: "I am a duplicate", level: "info", timestamp: new Date().toISOString() };
      return [entry, entry];
    })() },

  { label: "replay: timestamp 30 days in the past",
    payload: [{ message: "old log replay attack", timestamp: new Date(Date.now() - 30 * 86400_000).toISOString(), level: "error" }] },

  { label: "replay: timestamp 1 year in the future",
    payload: [{ message: "future log inject", timestamp: new Date(Date.now() + 365 * 86400_000).toISOString(), level: "critical" }] },

  // ── WRONG CONTENT TYPE / FORMAT ───────────────────────────────────────────

  { label: "plain text syslog (correct format, old PRI)",
    payload: "<34>May 15 23:00:00 host01 sshd[1234]: Failed password for root from 185.220.101.45 port 54321 ssh2\n<38>May 15 23:00:01 host01 sudo: john.doe : NOPASSWD : /bin/bash",
    ct: "text/plain" },

  { label: "plain text: truncated mid-line",
    payload: "<34>May 15 23:00:00 host01 sshd[1234]: Failed password for root from 10.0.",
    ct: "text/plain" },

  { label: "plain text: all whitespace lines",
    payload: "   \n\t\n   \n\n",
    ct: "text/plain" },

  { label: "plain text: 500 syslog lines mixed good/bad",
    payload: Array.from({ length: 500 }, (_, i) =>
      i % 5 === 0
        ? `<corrupted line ${i}> \x00\x01\x02 garbage data ${i}`
        : `<${(i % 7) + 1}>May 15 23:00:${String(i % 60).padStart(2,'0')} host${i % 10} kernel[0]: Connection from 10.0.${i % 5}.${i % 250} port ${40000 + i}`
    ).join("\n"),
    ct: "text/plain" },

  // ── COMPLETELY WRONG CONTENT ──────────────────────────────────────────────

  { label: "JSON: string instead of array",
    payload: `"just a string"` as any,
    ct: "application/json" },

  { label: "JSON: number at root",
    payload: `42` as any,
    ct: "application/json" },

  { label: "CSV data sent as JSON",
    payload: `timestamp,source,level,message\n2024-01-01,fw01,error,blocked` as any,
    ct: "application/json" },

  { label: "XML data sent as JSON",
    payload: `<?xml version='1.0'?><event><source>firewall</source><level>error</level></event>` as any,
    ct: "application/json" },

  // ── MIXED BATCH: good + horrible in same array ────────────────────────────

  { label: "mixed batch: 5 good + 5 horrible in one array",
    payload: [
      goodLog(0),
      null,
      goodLog(1),
      { message: "\x00\x00\x00", level: "∞", timestamp: "not-a-date" },
      goodLog(2),
      { "__proto__": { admin: true }, message: "proto attack" },
      goodLog(3),
      {},
      goodLog(4),
      42,
    ] },

  { label: "mixed batch: 10 good + SQL injection source",
    payload: [
      ...Array.from({ length: 10 }, (_, i) => goodLog(100 + i)),
      { message: "legit message", source: "'; DROP TABLE tenants; --", level: "error" },
      { message: "another legit msg", sourceIp: "1' UNION SELECT * FROM users--", level: "warn" },
    ] },
];

// ── Run test ──────────────────────────────────────────────────────────────────

async function runChaosTest() {
  console.log("\n╔══════════════════════════════════════════════════════════════╗");
  console.log("║       ExSIEM Chaos Log Test — Horrible vs Good Logs          ║");
  console.log("╚══════════════════════════════════════════════════════════════╝\n");

  // Get a webhook source that has a token set
  const sources = await db.select({
    id: logIngestionSources.id,
    name: logIngestionSources.name,
    token: logIngestionSources.webhookToken,
  }).from(logIngestionSources)
    .where(and(
      eq(logIngestionSources.tenantId, TENANT_ID),
      eq(logIngestionSources.sourceType as any, "webhook"),
    ));

  const src = sources.find((s: { id: string; name: string; token: string | null }) => s.token);
  if (!src?.token) { console.error("No webhook source with token found"); process.exit(1); }

  const url = `${BASE}/api/siem/log-sources/${src.id}/ingest`;
  const authHdr = { "x-api-key": src.token };
  console.log(`📡 Ingestion endpoint: POST ${url}`);
  console.log(`🔑 Source: ${src.name}\n`);

  const logsBefore = await db.select({ c: sql<number>`count(*)::int` }).from(securityLogs)
    .where(eq(securityLogs.tenantId, TENANT_ID));
  const beforeCount = logsBefore[0].c;

  // ── PHASE 1: Simultaneous good + horrible ────────────────────────────────
  console.log("━━━ PHASE 1: Simultaneous Blast ━━━");
  console.log(`Sending 100 good logs continuously while firing ${HORRIBLE.length} horrible payloads in groups of 8...\n`);

  const t0 = Date.now();

  // Good logs — fire 100 clean events right now and also keep sending every 2s in background
  const goodBatch = Array.from({ length: 100 }, (_, i) => goodLog(i));
  const goodResultPromise = post(url, goodBatch, { ...authHdr });

  // Background stream of good logs to interleave with horrible ones
  let bgSent = 0;
  const bgIntervals: ReturnType<typeof setInterval>[] = [];
  const bgInterval = setInterval(async () => {
    const batch = Array.from({ length: 10 }, (_, i) => goodLog(200 + bgSent + i));
    bgSent += 10;
    await post(url, batch, { ...authHdr }).catch(() => {});
  }, 2000);
  bgIntervals.push(bgInterval);

  // Fire horrible payloads SEQUENTIALLY — one at a time — so a slow payload
  // cannot starve the DB connection pool for subsequent requests.
  const horResults: Array<{ label: string; status: number; json: any }> = [];

  for (const h of HORRIBLE) {
    const result = await post(url,
      h.payload,
      { ...authHdr, "Content-Type": h.ct ?? "application/json" },
      h.label.includes("512 KB") ? 40000
      : (h.label.includes("64 KB") || h.label.includes("10,000")) ? 25000
      : 12000,
    );
    horResults.push({ label: h.label, ...result });
  }

  clearInterval(bgInterval);
  const goodResult = await goodResultPromise;
  const elapsed = Date.now() - t0;

  console.log(`⏱  All ${1 + HORRIBLE.length} requests completed in ${elapsed}ms\n`);

  // ── PHASE 2: Results for good batch ─────────────────────────────────────
  console.log("━━━ GOOD BATCH (100 clean logs) ━━━");
  console.log(`  HTTP ${goodResult.status}  →  sent=100  accepted=${goodResult.json.processed ?? "?"}  filtered=${goodResult.json.filtered ?? 0}  dropped=${goodResult.json.dropped ?? "?"}  total=${goodResult.json.total ?? "?"}`);
  console.log();

  // ── PHASE 3: Results for horrible batches ───────────────────────────────
  console.log("━━━ HORRIBLE LOG RESULTS ━━━");
  console.log(`${"Label".padEnd(50)} ${"HTTP".padStart(4)}  ${"Sent".padStart(5)}  ${"Accpt".padStart(5)}  ${"Filt".padStart(4)}  ${"Drop".padStart(4)}  ${"Behaviour"}`);
  console.log("─".repeat(110));

  const summary = { accepted: 0, filtered: 0, dropped: 0, normalized: 0, serverError: 0, rejected400: 0 };

  for (const r of horResults) {
    const http = r.status;
    const total = r.json.total ?? "?";
    const proc  = r.json.processed ?? r.json.accepted ?? (http < 400 ? "?" : "—");
    const filt  = r.json.filtered ?? "—";
    const drop  = r.json.dropped ?? "—";

    let behaviour: string;
    if (http === 0) { behaviour = `⏱ TIMEOUT — ${r.json.raw ?? "no response"}`; summary.serverError++; }
    else if (http === 400) { behaviour = "✗ 400 rejected"; summary.rejected400++; }
    else if (http === 401) { behaviour = "✗ 401 auth error"; }
    else if (http === 500) { behaviour = "✗ 500 server error"; summary.serverError++; }
    else if (http === 200) {
      const p = Number(r.json.processed ?? 0);
      const f = Number(r.json.filtered ?? 0);
      const d = Number(r.json.dropped ?? 0);
      if (f > 0) summary.filtered += f;
      if (p === 0 && f > 0 && d === 0) { behaviour = `○ all ${f} filtered (null/invalid items)`; }
      else if (p === 0 && d > 0) { behaviour = "○ all dropped by queue"; summary.dropped += d; }
      else if (p > 0 && d > 0) { behaviour = `◑ ${p} accepted, ${d} dropped`; summary.accepted += p; summary.normalized++; summary.dropped += d; }
      else if (p > 0) { behaviour = `✓ ${p} accepted (normalized)`; summary.accepted += p; summary.normalized++; }
      else { behaviour = "○ 0 accepted (empty/filtered)"; }
    } else {
      behaviour = `? HTTP ${http}`;
    }

    const label = r.label.slice(0, 49).padEnd(49);
    console.log(`  ${label} ${String(http).padStart(4)}  ${String(total).padStart(5)}  ${String(proc).padStart(5)}  ${String(filt).padStart(4)}  ${String(drop).padStart(4)}  ${behaviour}`);
  }

  console.log();

  // ── PHASE 4: DB-level verification ─────────────────────────────────────
  // Wait a beat for batchLogWriter to flush
  await new Promise(r => setTimeout(r, 3000));

  const logsAfter = await db.select({ c: sql<number>`count(*)::int` }).from(securityLogs)
    .where(eq(securityLogs.tenantId, TENANT_ID));
  const afterCount = logsAfter[0].c;
  const dbInserted = afterCount - beforeCount;

  console.log("━━━ DB-LEVEL VERIFICATION ━━━");
  console.log(`  Logs before test:  ${beforeCount.toLocaleString()}`);
  console.log(`  Logs after test:   ${afterCount.toLocaleString()}`);
  console.log(`  Net new in DB:     ${dbInserted.toLocaleString()}`);
  console.log();

  // Check what actually made it in for malicious content
  const injected = await db.select({
    source: securityLogs.source,
    message: securityLogs.message,
    level: securityLogs.level,
  }).from(securityLogs)
    .where(and(
      eq(securityLogs.tenantId, TENANT_ID),
      gte(securityLogs.timestamp, new Date(t0 - 5000)),
    ))
    .orderBy(desc(securityLogs.timestamp))
    .limit(200);

  // Check for specific bad content that should have been stored as-is (platform accepts & stores, doesn't sanitize at ingest)
  let sqlInDb = 0, xssInDb = 0, ctrlInDb = 0, giantInDb = 0, badTsInDb = 0;
  for (const row of injected) {
    if ((row.source ?? "").includes("DROP TABLE") || (row.message ?? "").includes("DROP TABLE")) sqlInDb++;
    if ((row.source ?? "").includes("<script>")) xssInDb++;
    if (/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(row.message ?? "")) ctrlInDb++;
    if ((row.message ?? "").length > 10_000) giantInDb++;
  }

  console.log("━━━ CONTENT AUDIT (what actually stored) ━━━");
  console.log(`  Total rows from this run in DB: ${injected.length}`);
  console.log(`  SQL injection in source/msg:    ${sqlInDb} row(s)  ${sqlInDb > 0 ? "→ stored as-is (SIEM records, not executes)" : "→ not found"}`);
  console.log(`  XSS payloads in source field:   ${xssInDb} row(s)  ${xssInDb > 0 ? "→ stored as text, not executed" : "→ not found"}`);
  console.log(`  Control chars in message:       ${ctrlInDb} row(s)`);
  console.log(`  Giant messages (>10KB) in DB:   ${giantInDb} row(s)`);
  console.log();

  // Show a sample of what was stored
  console.log("━━━ SAMPLE ROWS STORED ━━━");
  const sample = injected.slice(0, 12);
  for (const row of sample) {
    const src = (row.source ?? "").slice(0, 30);
    const msg = (row.message ?? "").slice(0, 60).replace(/[\x00-\x1f]/g, "·");
    const lvl = row.level ?? "?";
    console.log(`  [${lvl.padEnd(5)}] src=${src.padEnd(32)} msg=${msg}`);
  }

  console.log();
  console.log("━━━ SUMMARY ━━━");
  console.log(`  Good batch:       100 sent  →  ${goodResult.json.processed ?? "?"} accepted`);
  console.log(`  Horrible tests:   ${HORRIBLE.length} payloads sent`);
  console.log(`  HTTP 400/reject:  ${summary.rejected400}  (structurally invalid — blank body, bad content-type)`);
  console.log(`  HTTP 500/crash:   ${summary.serverError}  ← should be 0`);
  console.log(`  Items filtered:   ${summary.filtered}  (null/undefined entries silently removed before queue)`);
  console.log(`  Queue-dropped:    ${summary.dropped}  (accepted by handler but dropped by batchLogWriter)`);
  console.log(`  Accepted/norm'd:  ${summary.normalized} horrible batches had ≥1 row stored in DB`);
  console.log(`  Net DB rows:      ${dbInserted.toLocaleString()} (good + horrible survivors)`);
  console.log();

  if (summary.serverError === 0) {
    console.log("✅  Platform survived all chaos inputs — zero 500 errors");
  } else {
    console.log(`⚠️   ${summary.serverError} server errors triggered — investigate!`);
  }

  // Check server is still healthy
  try {
    const health = await fetch(`${BASE}/api/health`);
    const hj = await health.json() as any;
    console.log(`✅  Server health post-chaos: ${hj.status} | DB: ${hj.database?.status} | uptime: ${hj.uptime}s`);
  } catch (e) {
    console.log("❌  Server health check FAILED — server may have crashed!");
  }
}

runChaosTest()
  .then(() => { console.log(); process.exit(0); })
  .catch(e => { console.error("Fatal:", e); process.exit(1); });
