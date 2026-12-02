#!/usr/bin/env node
/**
 * exsiem-detections — keep an ExSIEM tenant's detection rules in git.
 *
 * Run from the repository that holds the rules (Sigma YAML, one or more rules
 * per file, each with a stable `id`). The server parses the files, runs every
 * rule's own test lines through the production evaluator, and either reports
 * what would change (plan) or changes it (apply). See docs/DETECTION_AS_CODE.md.
 *
 *   node exsiem-detections.mjs plan  --server https://siem.example.com --dir rules
 *   node exsiem-detections.mjs apply --server https://siem.example.com --dir rules
 *
 *   --source NAME   the repository's name, recorded on every rule it manages and
 *                   in each rule's version history (default: github.com/$GITHUB_REPOSITORY)
 *   --enable-new    rules the sync creates are enabled (default: created disabled)
 *   --no-retire     do not disable rules this repository created and no longer holds
 *
 * Authentication: an API key with the manage:rules scope in EXSIEM_API_KEY.
 * A server with a private CA: NODE_EXTRA_CA_CERTS=/path/to/ca.pem.
 *
 * Exit status: 0 clean; 1 a test failed, a file is wrong, or apply was refused;
 * 2 usage or connection problems.
 *
 * Zero dependencies: Node 18+ (global fetch). Copy this one file into the rules
 * repository, or run it from an ExSIEM checkout.
 */
import { readdirSync, readFileSync, statSync, appendFileSync } from "node:fs";
import { join, relative } from "node:path";

function usage(msg) {
  if (msg) console.error(`error: ${msg}`);
  console.error("usage: exsiem-detections.mjs <plan|apply> --server URL --dir DIR [--source NAME] [--enable-new] [--no-retire]");
  process.exit(2);
}

const [cmd, ...rest] = process.argv.slice(2);
if (cmd !== "plan" && cmd !== "apply") usage(cmd ? `unknown command "${cmd}"` : "a command is required");
const opt = { enableNew: false, retire: true };
for (let i = 0; i < rest.length; i++) {
  const a = rest[i];
  if (a === "--server") opt.server = rest[++i];
  else if (a === "--dir") opt.dir = rest[++i];
  else if (a === "--source") opt.source = rest[++i];
  else if (a === "--enable-new") opt.enableNew = true;
  else if (a === "--no-retire") opt.retire = false;
  else usage(`unknown option "${a}"`);
}
if (!opt.server) usage("--server is required");
if (!opt.dir) usage("--dir is required");
opt.source ??= process.env.GITHUB_REPOSITORY ? `github.com/${process.env.GITHUB_REPOSITORY}` : undefined;
if (!opt.source) usage("--source is required outside GitHub Actions (e.g. github.com/acme/detections)");
const key = process.env.EXSIEM_API_KEY;
if (!key) usage("EXSIEM_API_KEY must hold an API key with the manage:rules scope");

function collect(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    if (name.startsWith(".") || name === "node_modules") continue;
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) out.push(...collect(p));
    else if (/\.ya?ml$/i.test(name)) out.push(p);
  }
  return out;
}
let paths;
try { paths = collect(opt.dir).sort(); } catch (e) { usage(`cannot read ${opt.dir}: ${e.message}`); }
if (paths.length === 0) usage(`no .yml or .yaml files under ${opt.dir}`);
const files = paths.map((p) => ({ path: relative(opt.dir, p), yaml: readFileSync(p, "utf8") }));

const url = `${opt.server.replace(/\/+$/, "")}/api/siem/detections/${cmd}`;
let res, body;
try {
  res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-API-Key": key },
    body: JSON.stringify({ source: opt.source, files, enableNew: opt.enableNew, retire: opt.retire }),
  });
  body = await res.json().catch(() => ({}));
} catch (e) {
  console.error(`error: could not reach ${url}: ${e.cause?.message ?? e.message}`);
  process.exit(2);
}
if (res.status !== 200 && res.status !== 422) {
  console.error(`error: ${url} answered ${res.status}: ${body?.error ?? body?.message ?? JSON.stringify(body).slice(0, 300)}`);
  process.exit(2);
}

const plan = cmd === "apply" ? body.plan : body;
const s = plan.summary;
const lines = [];
const say = (l = "") => { console.log(l); lines.push(l); };
say(`${cmd === "apply" ? (body.applied ? "Applied" : "NOT applied") : "Plan"} — ${files.length} file(s) from ${opt.source}`);
say(`  ${s.create} to create · ${s.update} to update · ${s.retire} to retire · ${s.unchanged} unchanged · tests ${s.testsPassed} passed, ${s.testsFailed} failed · ${s.errors} error(s)`);
for (const e of plan.errors) say(`  ✗ ${e}`);
for (const i of plan.items) {
  if (i.action === "unchanged" && i.tests.every((t) => t.ok)) continue;
  const mark = { create: "+", update: "~", retire: "-", unchanged: "=" }[i.action];
  say(`  ${mark} ${i.title}${i.path ? `  (${i.path})` : ""}${i.changed.length && i.action === "update" ? `  [${i.changed.join(", ")}]` : ""}`);
  for (const t of i.tests.filter((x) => !x.ok)) say(`      ✗ expected ${t.expect === "match" ? "a MATCH" : "NO match"}: ${t.line.slice(0, 160)}`);
  if (i.note) say(`      · ${i.note}`);
}
if (cmd === "apply" && !body.applied) say(`  ${body.refused}`);

if (process.env.GITHUB_STEP_SUMMARY) {
  try { appendFileSync(process.env.GITHUB_STEP_SUMMARY, "### ExSIEM detections\n\n```\n" + lines.join("\n") + "\n```\n"); } catch { /* best effort */ }
}
const failed = cmd === "apply" ? !body.applied : (s.errors > 0 || s.testsFailed > 0);
process.exit(failed ? 1 : 0);
