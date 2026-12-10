/**
 * "All systems healthy" has to mean something was measured.
 *
 * A clean Build 60 deployment — zero events ever ingested, no AI model, no
 * ClickHouse, no TLS certificate at the path the same page displayed — reported
 * ALL SYSTEMS HEALTHY, before and after an explicit "Run checks now", with Log
 * ingestion, AI model health, ClickHouse connectivity, database backups and TLS
 * certificate every one of them listed OK. Two independent Build 60 documents
 * rated it critical and raised it twice: process and database liveness were
 * being presented as deployment readiness.
 *
 * It was two bugs stacked, and either alone reproduces the screenshot.
 *
 *   THE PROBES read the absence of evidence as evidence of health. `0 logs in
 *   the last 10 min` returned ok because the stall rule needs prior traffic to
 *   compare against. `No backups recorded yet` returned ok because there was no
 *   failed backup to find. `no recent inferences` returned ok because zero of
 *   zero inferences errored. `No SSL_CERT_PATH set` returned ok on the assumption
 *   that TLS is terminated externally — an assumption this process cannot check.
 *   Measured live on a clean database, eight of nine probes said ok.
 *
 *   THE PAGE never saw a probe status at all. maintenance_alerts only ever held
 *   PROBLEMS, so each tile was derived from "is there an open alert for this
 *   key?" — which renders green for ok, for not_verified and for disabled alike.
 *   ClickHouse already returned "disabled" and still showed a green OK tile,
 *   which is the proof that fixing the probes alone would not have been enough.
 *
 * So the vocabulary now separates the three things the auditor asked to see
 * separated — unavailable optional service, unconfigured integration, verified
 * operating capability — the last probe result is persisted per check and shipped
 * to the page, and "healthy" requires evidence from every enabled check rather
 * than the absence of complaints.
 *
 * Paired measurement on the same clean database, same environment:
 *
 *   check         before        after
 *   ingestion     ok            not_verified   "No log has ever been ingested."
 *   ai_failures   ok            disabled       "No AI model is configured or enabled"
 *   backups       ok            not_verified   "No backup has ever been taken"
 *   certificate   ok            disabled       "SSL_CERT_PATH is not set"
 *   clickhouse    disabled      disabled       (was green in the UI regardless)
 *   banner        All systems healthy  →  Operating — 2 of 9 checks not verified
 *
 * Usage: npx tsx tests/health-status-truthfulness.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { randomBytes } from "crypto";
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

/** Every `catch (…) { … }` body in a source file, by brace matching. */
function catchBodies(src: string): string[] {
  const out: string[] = [];
  const re = /catch\s*\([^)]*\)\s*\{/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(src))) {
    let depth = 1, i = m.index + m[0].length;
    for (; i < src.length && depth > 0; i++) {
      if (src[i] === "{") depth++;
      else if (src[i] === "}") depth--;
    }
    out.push(src.slice(m.index, i));
  }
  return out;
}

async function main(): Promise<void> {
  const monitor = read("server/maintenanceMonitor.ts");
  const page = read("client/src/pages/system-health.tsx");
  const routes = readRouteSource();
  const mod: any = await import("../server/maintenanceMonitor");

  console.log("\n=== the vocabulary distinguishes the three things that are not faults ===");
  {
    // The auditor's exact ask: "no distinction between unavailable optional
    // services, unconfigured integrations, and verified operating capability".
    ok(/type Status = [^;]*"not_verified"/.test(monitor), 'Status carries "not_verified" — expected here, never demonstrated');
    ok(/type Status = [^;]*"disabled"/.test(monitor), '…and "disabled" — optional, intentionally not configured here');
    ok(/type Status = [^;]*"unknown"/.test(monitor), '…and "unknown" — the probe itself failed');
    ok(typeof mod.isVerified === "function" && mod.isVerified("ok") === true,
      '…and only "ok" counts as verified');
    for (const s of ["not_verified", "disabled", "unknown", "warning", "critical", ""]) {
      ok(mod.isVerified(s) === false, `    isVerified("${s}") is false`);
    }
  }

  console.log("\n=== no probe reports health it did not measure ===");
  {
    // The single shape this whole file exists to prevent: a broken probe and a
    // healthy system rendering identically.
    const bad = catchBodies(monitor).filter((b) => /status:\s*"ok"/.test(b));
    ok(bad.length === 0,
      `no catch block returns status "ok"${bad.length ? ` — found ${bad.length}: ${bad[0].slice(0, 110)}…` : ""}`);

    // The license probe was the last survivor of that pattern; every sibling had
    // already been moved to "unknown" and it was missed.
    const license = monitor.slice(monitor.indexOf('key: "license"'), monitor.indexOf('key: "certificate"'));
    ok(/status: "unknown", title: "License check failed"/.test(license),
      "a license lookup that throws is 'check failed', not a green tile");
  }

  console.log("\n=== …and the specific zero-evidence branches say so ===");
  {
    const probe = (key: string, next: string) =>
      monitor.slice(monitor.indexOf(`key: "${key}"`), monitor.indexOf(`key: "${next}"`));

    const ingestion = probe("ingestion", "ai_failures");
    ok(/status: "not_verified"[\s\S]{0,120}No event has ever reached this platform/.test(ingestion),
      "an install that has never ingested an event is 'unproven', not OK");
    ok(/if \(c > 0\)[\s\S]{0,200}status: "ok"/.test(ingestion) &&
       ingestion.indexOf("SELECT timestamp AS last_at") > ingestion.indexOf("if (c > 0)"),
      "…and the extra evidence query runs only when the ten-minute window is empty");
    ok(/lastAt && ageH !== null && ageH <= 24[\s\S]{0,200}status: "ok"/.test(ingestion),
      "…while a quiet install with a real event inside 24h still reads OK, so low volume is not a false alarm");
    ok(/p >= 10 && c === 0[\s\S]{0,140}status: "warning"/.test(ingestion),
      "…and a genuine stall is still a warning");

    const ai = probe("ai_failures", "db_pool");
    ok(/enabled === 0[\s\S]{0,160}status: "disabled"/.test(ai),
      "no AI model configured is 'not configured', not 'AI models OK'");
    ok(/status: "not_verified", title: "AI models unproven"[\s\S]{0,400}no inference has ever run/.test(ai),
      "…and a configured model that has never been called is 'unproven'");
    ok(/no inference in the last 15 min[\s\S]{0,120}not currently demonstrated/.test(ai),
      "…as is one that has gone quiet, naming when it last answered");

    const backups = probe("backups", "license");
    ok(/history\.length === 0[\s\S]{0,260}status: "not_verified"/.test(backups),
      "no backup ever taken is 'recovery undemonstrated', not OK");

    const cert = monitor.slice(monitor.indexOf('key: "certificate"'));
    ok(/if \(!certPath\)[\s\S]{0,700}status: "disabled"/.test(cert),
      "an unset SSL_CERT_PATH is 'this platform terminates no TLS', not a verified certificate");
    ok(/e\?\.code === "ENOENT"[\s\S]{0,120}status: "critical"/.test(cert),
      "…and a set-but-missing certificate is still critical");
  }

  console.log("\n=== the certificate probe, run for real (no database needed) ===");
  {
    const probes: any[] = [...(mod.MAINTENANCE_PROBES ?? [])];
    const cert = probes.find((p) => p.key === "certificate");
    ok(!!cert, "the probe list is exported, so a verdict can be asserted directly");

    const saved = process.env.SSL_CERT_PATH;
    try {
      delete process.env.SSL_CERT_PATH;
      const r = await cert.run();
      // Unset, the probe falls back to the default path System → Certificates
      // writes (tests/certificates-warn-before-they-expire.test.ts). Only with
      // nothing there is this process terminating no TLS.
      const { resolveCertPaths } = await import("../server/tlsCert");
      const { existsSync } = await import("node:fs");
      if (!existsSync(resolveCertPaths().certPath)) {
        ok(r.status === "disabled", `unset SSL_CERT_PATH, nothing at the default path → "${r.status}" (was "ok", which is what made the tile green)`);
        ok(!mod.isVerified(r.status), "…so it is not counted as a verified capability");
      } else {
        ok(r.status !== "disabled" && r.details?.path === resolveCertPaths().certPath,
          `unset SSL_CERT_PATH with a certificate at the default path → that certificate is judged  [${r.status}]`);
      }

      process.env.SSL_CERT_PATH = join(ROOT, "no", "such", "certificate.pem");
      const missing = await cert.run();
      ok(missing.status === "critical", `SSL_CERT_PATH set but absent → "${missing.status}"`);
    } finally {
      if (saved === undefined) delete process.env.SSL_CERT_PATH;
      else process.env.SSL_CERT_PATH = saved;
    }
  }

  console.log("\n=== a non-alerting status is still not a healthy one ===");
  {
    ok(/const NON_ALERTING: ReadonlySet<Status> = new Set<Status>\(\["ok", "not_verified", "disabled"\]\)/.test(monitor),
      "not_verified and disabled open no alert — a first-day install is not broken");
    ok(/if \(NON_ALERTING\.has\(r\.status\)\)/.test(monitor),
      "…reconcile takes the resolve branch for all three");
    ok(/CREATE TABLE IF NOT EXISTS maintenance_check_state/.test(monitor),
      "…and the measured status is persisted separately, because alerting and health are different questions");
    ok(/await recordCheckState\(probe\.key, result\);/.test(monitor),
      "…on every cycle, for every probe, alerting or not");
    ok(/DELETE FROM maintenance_check_state WHERE check_key/.test(monitor),
      "…and muting a check drops its state rather than freezing a stale reading as fact");
    ok(/status: "not_verified",\s*title: c\.label,\s*message: "This check has not run yet/.test(monitor),
      "a check that has not run yet reports 'not verified', so a page loaded before the first cycle cannot show green");
  }

  console.log("\n=== the page is told the status, instead of inferring it from silence ===");
  {
    ok(/status: states\[c\.key\]\?\.status \?\? "not_verified"/.test(routes),
      "the config route ships each check's measured status");
    ok(/message: states\[c\.key\]\?\.message \?\? ""/.test(routes),
      "…and its message, so the operator is told what to do next");
    ok((routes.match(/status: states\[c\.key\]/g) ?? []).length >= 2,
      "…on the mute/unmute response too, so a toggle does not blank the statuses");

    ok(/const statusForCheck = \(c: CheckConfig\): CheckStatus/.test(page),
      "the page's per-check status takes the CHECK, not just a key");
    ok(/return c\.status \?\? "not_verified";/.test(page),
      "…and with no open alert it reports what was measured, defaulting to unverified");
    ok(!/return open \? open\.status : "ok";/.test(page),
      "…never 'no alert, therefore OK', which is the line that painted ClickHouse green while the probe said disabled");
    ok(/queryKey: \["\/api\/maintenance-alerts\/config"\] \}\);\s*\n\s*toast\(\{ title: "Checks run"/.test(page.replace(/\/\/[^\n]*\n/g, "")),
      "…and 'Run checks now' refetches the statuses, so the button does not show the answer from before it was pressed");
  }

  console.log("\n=== 'healthy' requires evidence from every enabled check ===");
  {
    ok(/unverifiedChecks\.length > 0 \|\| enabledChecks\.length === 0 \? "unverified"/.test(page),
      "one unverified check is enough to withhold the healthy banner");
    ok(/statusForCheck\(c\) === "ok"\).length/.test(page),
      "…and the verified count is the count of measured-OK checks");
    ok(/\$\{unverifiedChecks\.length\} of \$\{enabledChecks\.length\} checks not verified/.test(page),
      "…the banner says how many, rather than a single word");
    ok(/not a production-readiness signal/.test(page),
      "…and says plainly that no fault detected is not readiness");
    ok(/It is not\s*\n?\s*a go-live gate/.test(page),
      "…and that service health is not a go-live gate, which is the claim the audit called critical");

    // The old string is gone in the sense that matters: it can no longer be
    // reached while anything is unmeasured.
    const healthyBranch = page.slice(page.indexOf('overall === "healthy"\n'), page.indexOf('overall === "healthy"\n') + 400);
    ok(!/All systems healthy/.test(healthyBranch),
      "…and the green headline no longer claims whole-system health, only that the checks verified");

    ok(/statusBadge = \(status: CheckStatus\)/.test(page) &&
      /status === "not_verified"\) return <Badge[\s\S]{0,180}Not verified/.test(page) &&
      /status === "disabled"\) return <Badge[\s\S]{0,180}Not configured/.test(page),
      "each status has its own badge — Verified, Not verified, Not configured — not one green OK for all three");
    ok(/status === "unknown"\) return <Badge[\s\S]{0,180}Check failed/.test(page),
      "…including the broken-probe case, which would otherwise render as a bare warning");
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} health-status-truthfulness: ${passed} passed, ${failed} failed`);
  if (failed) {
    console.log("FAILURES:\n - " + fails.join("\n - "));
    console.log("\nA health page that cannot say 'I have not measured this' will say 'healthy'.");
  }
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
