#!/usr/bin/env node
// Audit the ONE thing no gate has ever checked: whether a threshold rule's
// groupBy/uniqueField can actually be RESOLVED off a real log, and whether its
// threshold/window pair is reachable.
//
// Why this matters more than a bad regex: fireIfThresholdMet does
//     const groupVal = resolveGroupKey(log, rule.groupByField);
//     if (!groupVal) return;                       // FAIL CLOSED
// so a threshold rule grouped by a field the resolver cannot reach NEVER FIRES.
// Not "fires late", not "fires noisily" — never. Same silent-blackout class as
// the ReDoS-guard rejections, and equally invisible: the rule shows "enabled"
// in the UI forever.
//
// Run: node tools/rule-threshold-audit.mjs [--json]

import { readFileSync, readdirSync } from "node:fs";

// The rule definitions were mechanically split out of server/outOfBoxRules.ts
// into server/rules/packNN-*.ts; scan the barrel plus every pack.
const src = ["server/outOfBoxRules.ts",
  ...readdirSync("server/rules").filter((f) => /^pack\d+.*\.ts$/.test(f)).sort().map((f) => `server/rules/${f}`)]
  .map((f) => readFileSync(f, "utf8")).join("\n");

// ── Mirror the resolver's reachable-field surface (server/realtimePipeline.ts) ──
const GROUPBY_FIELD_ALIASES = {
  src_ip: "sourceIp", source_ip: "sourceIp", srcip: "sourceIp", src: "sourceIp",
  dst_ip: "destinationIp", destination_ip: "destinationIp", dstip: "destinationIp",
  userid: "user", user_id: "user", username: "user", user_name: "user",
  account_name: "user", admin_user: "user", account: "user",
};
const SECURITY_LOG_COLUMNS = new Set([
  "source", "sourceIp", "destinationIp", "user", "category", "level",
]);
const PAYLOAD_FIELDS = new Set([
  "host", "hostname", "dst_host", "process_name", "image_name", "url", "src_mac",
  "command_line", "parent_process", "event_id", "logon_type", "http_status",
  "http_method", "user_agent", "file_path", "file_name", "target_user",
  "dns_query", "rule_name", "cloud_provider", "cloud_account",
  "cve", "vulnerability_id",
  "port", "dst_port", "destination_port", "src_port", "source_port",
]);

const own = (o, k) => (Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined);
function normalize(gb) {
  if (!gb) return null;
  return own(GROUPBY_FIELD_ALIASES, gb) ?? own(GROUPBY_FIELD_ALIASES, gb.toLowerCase()) ?? gb;
}
function resolvable(field) {
  if (!field) return "n/a";
  const m = normalize(field);
  if (SECURITY_LOG_COLUMNS.has(m)) return "column";
  if (PAYLOAD_FIELDS.has(field) || PAYLOAD_FIELDS.has(m)) return "payload";
  // The resolver's last two fallbacks are a flat rawPayload key and an ECS
  // `labels` entry of the same spelling. Both are real, but neither is
  // GUARANTEED: they resolve only when the vendor happened to emit that exact
  // attribute (as a JSON key, or as a k=v pair the residual harvest caught).
  // Report these as CONDITIONAL rather than dead — a rule resting on one works
  // for the vendors that emit it and silently does nothing for the rest, which
  // is worth knowing but is not the guaranteed blackout the "column"/"payload"
  // tiers rule out.
  return "conditional";
}

// ── Extract each rule object literal by brace matching from `name:` anchors ──
function extractRules(text) {
  const out = [];
  const re = /^\s{2}\{\n\s{4}name: "/gm;
  let m;
  while ((m = re.exec(text))) {
    const start = text.indexOf("{", m.index);
    let depth = 0, i = start, inStr = null, esc = false;
    for (; i < text.length; i++) {
      const c = text[i];
      if (inStr) {
        if (esc) { esc = false; continue; }
        if (c === "\\") { esc = true; continue; }
        if (c === inStr) inStr = null;
        continue;
      }
      if (c === '"' || c === "'" || c === "`") { inStr = c; continue; }
      if (c === "/" && text[i + 1] === "/") { i = text.indexOf("\n", i); if (i < 0) break; continue; }
      if (c === "{") depth++;
      else if (c === "}") { depth--; if (depth === 0) break; }
    }
    const body = text.slice(start, i + 1);
    const line = text.slice(0, start).split("\n").length;
    const g = (k, pat) => { const mm = body.match(pat); return mm ? mm[1] : null; };
    out.push({
      line,
      name: g("name", /\n\s*name: "((?:[^"\\]|\\.)*)"/),
      ruleType: g("ruleType", /\n\s*ruleType: "([^"]*)"/),
      severity: g("sev", /\n\s*outputSeverity: "([^"]*)"/),
      windowMin: Number(g("win", /\n\s*timeWindowMinutes: (\d+)/) ?? NaN),
      threshold: Number(g("thr", /threshold: (\d+)/) ?? NaN),
      groupBy: g("gb", /groupBy: "([^"]*)"/),
      uniqueField: g("uf", /uniqueField: "([^"]*)"/),
      enabled: !/isEnabled: false/.test(body),
      conditionCount: (body.match(/\{ field:/g) || []).length,
    });
  }
  return out;
}

const rules = extractRules(src);
const enabled = rules.filter((r) => r.enabled);

// ── Defect classes ──────────────────────────────────────────────────────────
const deadGroupBy = [];   // threshold>1 + groupBy the resolver cannot reach → NEVER fires
const deadUnique = [];    // uniqueField the resolver cannot reach
const condGroupBy = [];   // resolves only if the vendor emits that attribute
const condUnique = [];
const windowless = [];    // threshold>1 but no/zero window
const rateAbsurd = [];    // threshold implies an implausible event rate for the window
const thresholdOne = [];  // threshold<=1 on a rule typed "threshold" (window is inert)

for (const r of enabled) {
  const thr = Number.isFinite(r.threshold) ? r.threshold : 1;
  if (thr > 1 && r.groupBy) {
    const t = resolvable(r.groupBy);
    if (t === "unreachable") deadGroupBy.push(r);
    else if (t === "conditional") condGroupBy.push(r);
  }
  if (r.uniqueField) {
    const t = resolvable(r.uniqueField);
    if (t === "unreachable") deadUnique.push(r);
    else if (t === "conditional") condUnique.push(r);
  }
  if (thr > 1 && (!Number.isFinite(r.windowMin) || r.windowMin <= 0)) windowless.push(r);
  if (thr > 1 && Number.isFinite(r.windowMin) && r.windowMin > 0) {
    // Events-per-minute the rule demands sustained across the window.
    const epm = thr / r.windowMin;
    if (epm > 20) rateAbsurd.push({ ...r, epm: Number(epm.toFixed(1)) });
  }
  if (r.ruleType === "threshold" && thr <= 1) thresholdOne.push(r);
}

const section = (title, arr, fmt) => {
  console.log(`\n── ${title}: ${arr.length} ──`);
  for (const r of arr.slice(0, 60)) console.log(`  L${r.line}  ${fmt(r)}`);
  if (arr.length > 60) console.log(`  … and ${arr.length - 60} more`);
};

if (process.argv.includes("--json")) {
  console.log(JSON.stringify({ deadGroupBy, deadUnique, condGroupBy, condUnique, windowless, rateAbsurd, thresholdOne }, null, 2));
  process.exit(0);
}

console.log("═══════════════════════════════════════════════════");
console.log(`  Threshold/window audit over ${rules.length} rules (${enabled.length} enabled)`);
console.log("═══════════════════════════════════════════════════");

section("DEAD: threshold>1 grouped by an UNREACHABLE field (never fires)", deadGroupBy,
  (r) => `groupBy="${r.groupBy}" thr=${r.threshold}/${r.windowMin}m  ${r.name}`);
section("DEAD: uniqueField the resolver cannot reach", deadUnique,
  (r) => `uniqueField="${r.uniqueField}"  ${r.name}`);
section("CONDITIONAL: groupBy resolves only via rawPayload/labels (vendor-dependent)", condGroupBy,
  (r) => `groupBy="${r.groupBy}" thr=${r.threshold}/${r.windowMin}m  ${r.name}`);
section("CONDITIONAL: uniqueField resolves only via rawPayload/labels (vendor-dependent)", condUnique,
  (r) => `uniqueField="${r.uniqueField}"  ${r.name}`);
section("threshold>1 with no time window", windowless,
  (r) => `thr=${r.threshold} win=${r.windowMin}  ${r.name}`);
section("implausible sustained rate (>20 events/min demanded)", rateAbsurd,
  (r) => `${r.threshold}/${r.windowMin}m = ${r.epm}/min  ${r.name}`);
section("ruleType=threshold but threshold<=1 (window is inert)", thresholdOne,
  (r) => `thr=${r.threshold} win=${r.windowMin}m sev=${r.severity}  ${r.name}`);

const dead = deadGroupBy.length + deadUnique.length + windowless.length;
console.log("\n═══════════════════════════════════════════════════");
console.log(`  Silently-never-fires: ${dead}   vendor-conditional: ${condGroupBy.length + condUnique.length}   suspicious: ${rateAbsurd.length + thresholdOne.length}`);
console.log("═══════════════════════════════════════════════════");
