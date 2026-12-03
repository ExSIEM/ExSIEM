#!/usr/bin/env node
// Which shipped rules does the benign corpus actually REACH?
//
// Two questions, one measurement, and the second one was a surprise.
//
//   1. HOW BROAD IS THE NOISE CLAIM. tools/bench-false-positives.ts and
//      tools/bench-threshold-false-positives.ts both report "0". That is only as
//      strong as the fraction of the library the corpus put traffic in front of.
//      A rule never given a chance to misbehave has not been shown to behave.
//
//   2. WHICH RULES ARE DEAD. This fell out of the first. A corpus template
//      written to model real traffic for a technique, which exercises NOTHING,
//      is evidence that the rule claiming to cover that technique cannot match
//      it. That is how "SSH Tunneling for Internal Pivoting" was caught: it
//      wanted `ssh.*-L.*port.*forward`, three terms in a fixed order, while real
//      OpenSSH logs say "Local forwarding listening on 127.0.0.1 port 5432".
//      A template that matches nothing is as informative as one matching too much.
//
// So the per-template column is not decoration. A zero there is a lead.
//
// Run: DATABASE_URL=… npx tsx tools/rule-coverage-probe.mjs [--json]

import { runUnderTsx } from "./lib/run-under-tsx.mjs";
runUnderTsx(import.meta.url); // the rule library is TypeScript: under plain `node` this re-runs under tsx
import { randomBytes } from "node:crypto";

// ── Runner shim (B36 audit T-01) ──────────────────────────────────────────────
// This launcher imports TypeScript implementation modules, which plain `node`
// cannot load (ERR_UNKNOWN_FILE_EXTENSION). Probe for a TS-capable loader and,
// when absent, re-exec through the project's tsx runner — so `node tools/….mjs`
// and `pnpm exec tsx tools/….mjs` both work identically.
try {
  await import("./lib/ts-probe.ts");
} catch (e) {
  if (e?.code === "ERR_UNKNOWN_FILE_EXTENSION" || e?.code === "ERR_MODULE_NOT_FOUND"
      || /Unknown file extension|Cannot find module/i.test(String(e?.message ?? e))) {
    const { spawnSync } = await import("node:child_process");
    const r = spawnSync("npx", ["--no-install", "tsx", process.argv[1], ...process.argv.slice(2)], {
      stdio: "inherit", shell: process.platform === "win32",
    });
    process.exit(r.status ?? 1);
  }
  throw e;
}

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

const JSON_OUT = process.argv.includes("--json");
const TENANT = process.env.BENCH_TENANT ?? "default";

const expand = (line, i) =>
  line.replace(/\{i\}/g, String(i))
      .replace(/\{ip\}/g, `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`)
      .replace(/\{user\}/g, `user${i % 250}`)
      .replace(/\{host\}/g, `HOST-${i % 120}`)
      .replace(/\{port\}/g, String(1024 + (i % 60000)));

async function main() {
  if (!process.env.DATABASE_URL) {
    console.log("⚠️  DATABASE_URL not set — skipping rule coverage probe.");
    return;
  }
  const rp = await import("../server/realtimePipeline.ts");
  const { parseLogLine } = await import("../server/logParsers.ts");
  const { BENIGN_TEMPLATES } = await import("../tests/fixtures/benign-corpus.ts");

  // Measure the SOURCE tree, not a stale database (see bench-false-positives).
  if (!/^(1|true|yes)$/i.test(process.env.BENCH_NO_RESEED ?? "")) {
    const { seedOutOfBoxRules } = await import("../server/outOfBoxRules.ts");
    const { seedCloudDetectionRules } = await import("../server/cloudDetectionRules.ts");
    await seedOutOfBoxRules();
    await seedCloudDetectionRules(TENANT);
  }
  if (!(await rp.ensureRulesLoaded(60_000))) {
    console.log("  ❌ rules did not load — is the DB seeded?"); process.exit(1);
  }

  const all = rp._compiledRulesSnapshot().filter((r) => (r.tenantId || "") === TENANT);
  const byId = new Map(all.map((r) => [r.id, r]));
  const perTemplate = [];
  const reached = new Set();

  for (const t of BENIGN_TEMPLATES) {
    const hits = new Set();
    // A few indices: the expansions vary user/ip/port, and a rule can key on any.
    for (let i = 0; i < 5; i++) {
      const raw = expand(t.line, i);
      const p = parseLogLine(raw);
      const ev = {
        tenantId: TENANT, source: p?.source ?? "unknown", level: p?.level ?? "info",
        category: p?.category ?? "general", message: p?.message ?? "",
        sourceIp: p?.sourceIp, destinationIp: p?.destinationIp, user: p?.user,
        action: p?.action, protocol: p?.protocol, hostname: p?.hostname, port: p?.port,
        rawPayload: { raw }, timestamp: new Date(),
      };
      for (const id of rp._fullScanMatchIds(ev)) { hits.add(id); reached.add(id); }
    }
    perTemplate.push({
      id: t.id, bucket: t.bucket, rules: hits.size,
      names: [...hits].map((i) => byId.get(i)?.name).filter(Boolean),
    });
  }

  const thresholdRules = all.filter((r) => (r.threshold ?? 1) > 1);
  const report = {
    rules: all.length,
    reached: reached.size,
    thresholdRules: thresholdRules.length,
    thresholdReached: thresholdRules.filter((r) => reached.has(r.id)).length,
    templates: perTemplate.length,
    silentTemplates: perTemplate.filter((t) => t.rules === 0).map((t) => t.id),
  };
  if (JSON_OUT) { console.log(JSON.stringify({ ...report, perTemplate }, null, 2)); return; }

  console.log("═══════════════════════════════════════════════════════════════");
  console.log("  Rule coverage probe — what does the benign corpus actually reach?");
  console.log("═══════════════════════════════════════════════════════════════");
  console.log(`  rules in library : ${report.rules}   reached by the corpus: ${report.reached} ` +
    `(${((report.reached / report.rules) * 100).toFixed(1)}%)`);
  console.log(`  threshold rules  : ${report.thresholdRules}   reached: ${report.thresholdReached} ` +
    `(${((report.thresholdReached / report.thresholdRules) * 100).toFixed(1)}%)`);
  console.log("───────────────────────────────────────────────────────────────");
  console.log("  TEMPLATES THAT REACH NOTHING  (each is a lead, not a gap to shrug at:");
  console.log("  either the corpus models traffic no rule covers, or the rule that");
  console.log("  claims to cover it cannot match a real log)");
  const silent = perTemplate.filter((t) => t.rules === 0);
  if (!silent.length) console.log("    none — every template puts traffic in front of at least one rule");
  for (const t of silent) console.log(`    [${t.bucket}] ${t.id}`);
  console.log("───────────────────────────────────────────────────────────────");
  console.log("  Read before quoting: a HIGH reach percentage is not a goal. The");
  console.log("  corpus is routine traffic; most of the library targets attacks it");
  console.log("  deliberately does not contain. The number bounds how broad the");
  console.log("  '0 false positives' claim is, and nothing more.");
}

main().then(() => process.exit(0)).catch((e) => { console.error("crash:", e); process.exit(2); });
