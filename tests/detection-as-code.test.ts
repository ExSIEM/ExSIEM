/** ExSIEM — release regression test. */
/**
 * Detection as code: a repository of Sigma rules is planned and applied, each
 * rule's own test lines run through the production evaluator first.
 *
 * WHAT WAS MISSING. Rules exported to Sigma and backed up to git, and Sigma
 * imported — but import skips a sigma id it already has, so a rule edited in
 * the repository never reached the server, and nothing ran a rule's examples
 * before it went live. server/detectionSync.ts adds plan / apply.
 *
 * WHAT THIS DRIVES. The real route handlers (registerRoutes) against a real
 * database, as a content developer (allowed) and an analyst (refused):
 *   create → re-run is a no-op → edit updates (live enable state kept, version
 *   recorded) → a removed file retires (disabled, not deleted) → a failing
 *   test refuses the whole apply and changes nothing → a missing or duplicate
 *   id is an error. Then tools/exsiem-detections.mjs against a stand-in server:
 *   what it sends, what it prints, and its exit codes.
 *
 * Run: DATABASE_URL=… npx tsx tests/detection-as-code.test.ts
 */
import express from "express";
import pg from "pg";
import { createServer } from "node:http";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFile } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { purgeTenant } from "./_tenant-cleanup";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error("DATABASE_URL must be set — this gate drives the real route handlers against a real database."); process.exit(1); }
process.env.SESSION_SECRET ||= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
const S = randomUUID().slice(0, 8);
const tenant = `dac-${S}`;
const dev = randomUUID();
const analyst = randomUUID();
const SOURCE = `github.com/acme/detections-${S}`;
const ID_A = randomUUID(), ID_B = randomUUID();
let SESSION: Record<string, any> | null = null;

const ruleA = (title: string, level: string, tests: { match?: string[]; nomatch?: string[] }) => `title: ${title}
id: ${ID_A}
status: test
level: ${level}
logsource: { product: windows }
detection:
  keywords:
    - 'evil-powershell-${S}'
  condition: keywords
x-exsiem-tests:
${tests.match ? `  match:\n${tests.match.map((l) => `    - '${l}'`).join("\n")}\n` : ""}${tests.nomatch ? `  nomatch:\n${tests.nomatch.map((l) => `    - '${l}'`).join("\n")}\n` : ""}`;
const ruleB = `title: Shadow copy deletion ${S}
id: ${ID_B}
level: critical
logsource: { product: windows }
detection:
  keywords:
    - 'vssadmin-delete-${S}'
  condition: keywords
x-exsiem-tests:
  match:
    - 'host2 cmd: vssadmin-delete-${S} shadows /all'
`;
const goodA = ruleA(`Encoded PowerShell ${S}`, "high", { match: [`host1 cmd: evil-powershell-${S} -enc AAA`], nomatch: ["host1 ordinary login"] });

async function main() {
  const app = express();
  app.use(express.json({ limit: "10mb" }));
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const api = async (who: string, path: string, body: unknown) => {
    SESSION = { nativeUserId: who, loginAt: Date.now() };
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method: "POST", headers: { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" }, body: JSON.stringify(body),
    });
    return { status: res.status, body: (await res.json().catch(() => ({}))) as any };
  };
  const sync = (cmd: "plan" | "apply", files: Array<{ path: string; yaml: string }>, extra: Record<string, unknown> = {}) =>
    api(dev, `/api/siem/detections/${cmd}`, { source: SOURCE, files, ...extra });
  const rowFor = async (sigmaId: string) =>
    (await pool.query(`SELECT * FROM correlation_rules WHERE tenant_id = $1 AND rule_logic->>'sigmaId' = $2`, [tenant, sigmaId])).rows;
  const versions = async (ruleId: string) =>
    (await pool.query(`SELECT action FROM correlation_rule_versions WHERE rule_id = $1 ORDER BY created_at`, [ruleId])).rows.map((r) => r.action);

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, `Detection as code gate ${S}`, `${tenant}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Content','Dev',$3,'content_developer')`, [dev, `dac-dev-${S}@example.test`, tenant]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'An','Alyst',$3,'analyst')`, [analyst, `dac-an-${S}@example.test`, tenant]);
    const repo = [{ path: "windows/powershell.yml", yaml: goodA }, { path: "windows/vss.yml", yaml: ruleB }];

    console.log("\n── 1. plan, then apply, a new repository ──");
    const denied = await api(analyst, "/api/siem/detections/apply", { source: SOURCE, files: repo });
    ok(denied.status === 403, `an analyst cannot apply  [${denied.status}]`);
    const p1 = await sync("plan", repo);
    ok(p1.status === 200 && p1.body.summary?.create === 2 && p1.body.summary.errors === 0, `plan: 2 to create, no errors  [${p1.status} ${JSON.stringify(p1.body.summary)}]`);
    ok(p1.body.summary?.testsPassed === 3 && p1.body.summary.testsFailed === 0, "…and every test line passes in the production evaluator (2 match, 1 no-match)");
    ok((await rowFor(ID_A)).length === 0, "plan changes nothing");
    const a1 = await sync("apply", repo, { enableNew: true });
    ok(a1.status === 200 && a1.body.applied === true, `apply creates them  [${a1.status} ${a1.body.refused ?? ""}]`);
    const [rowA] = await rowFor(ID_A);
    ok(rowA?.is_enabled === true && rowA.rule_logic?.managedBy === SOURCE, "the rule is live, and marked as managed by the repository");
    ok(rowA && (await versions(rowA.id)).includes("created"), "…and its version history opens with the sync");

    console.log("\n── 2. a re-run is a no-op ──");
    const p2 = await sync("plan", repo);
    ok(p2.body.summary?.unchanged === 2 && p2.body.summary.create === 0 && p2.body.summary.update === 0, `the same repository plans as unchanged  [${JSON.stringify(p2.body.summary)}]`);
    const before = rowA.updated_at?.toISOString?.() ?? String(rowA.updated_at);
    await sync("apply", repo);
    const [rowA2] = await rowFor(ID_A);
    ok(String(rowA2.updated_at?.toISOString?.() ?? rowA2.updated_at) === before, "…and applying it writes nothing");

    console.log("\n── 3. an edit in the repository updates the rule; the SOC's switch is kept ──");
    await pool.query(`UPDATE correlation_rules SET is_enabled = false WHERE id = $1`, [rowA.id]);
    const editedA = ruleA(`Encoded PowerShell ${S} (v2)`, "critical", { match: [`host1 cmd: evil-powershell-${S} -enc AAA`] });
    const repo3 = [{ path: "windows/powershell.yml", yaml: editedA }, repo[1]];
    const p3 = await sync("plan", repo3);
    const itemA = p3.body.items?.find((i: any) => i.sigmaId === ID_A);
    ok(itemA?.action === "update" && itemA.changed.includes("name") && itemA.changed.includes("outputSeverity"), `plan names what changed  [${itemA?.action} ${itemA?.changed?.join(",")}]`);
    const a3 = await sync("apply", repo3);
    const [rowA3] = await rowFor(ID_A);
    ok(a3.body.applied && rowA3.name === `Encoded PowerShell ${S} (v2)` && rowA3.output_severity === "critical", "apply updates the rule in place (same row)");
    ok(rowA3.id === rowA.id && rowA3.is_enabled === false, "…keeping the SOC's decision to switch it off");
    ok((await versions(rowA.id)).filter((a) => a === "updated").length === 1, "…and records the update in its version history");

    console.log("\n── 4. a file removed from the repository retires its rule ──");
    const repo4 = [repo3[0]];
    const p4 = await sync("plan", repo4);
    ok(p4.body.summary?.retire === 1 && p4.body.items.find((i: any) => i.action === "retire")?.sigmaId === ID_B, "plan: the rule only the removed file defined is to retire");
    await sync("apply", repo4);
    const rowsB = await rowFor(ID_B);
    ok(rowsB.length === 1 && rowsB[0].is_enabled === false, "apply disables it — and does not delete it (its alerts keep their rule)");
    ok((await versions(rowsB[0].id)).includes("disabled"), "…recorded as disabled by the sync");
    const keep = await sync("plan", repo4, { retire: false });
    ok(keep.body.summary?.retire === 0, "retire: false leaves rules the repository no longer holds alone");

    console.log("\n── 5. a failing test refuses the apply, and nothing changes ──");
    const broken = ruleA(`Encoded PowerShell ${S} (v3)`, "low", { match: ["this line does not contain the keyword"] });
    const p5 = await sync("plan", [{ path: "windows/powershell.yml", yaml: broken }]);
    const failing = p5.body.items?.find((i: any) => i.sigmaId === ID_A)?.tests?.find((t: any) => !t.ok);
    ok(p5.body.summary?.testsFailed === 1 && failing?.expect === "match" && failing.matched === false, "plan reports the test line that does not match");
    const a5 = await sync("apply", [{ path: "windows/powershell.yml", yaml: broken }]);
    const [rowA5] = await rowFor(ID_A);
    ok(a5.status === 422 && a5.body.applied === false && /test line/.test(a5.body.refused ?? ""), `apply is refused  [${a5.status} ${a5.body.refused}]`);
    ok(rowA5.name === `Encoded PowerShell ${S} (v2)` && rowA5.output_severity === "critical", "…and the live rule is exactly as it was");

    console.log("\n── 6. a rule without an id, or with another's id, is an error ──");
    const noId = goodA.replace(`id: ${ID_A}\n`, "");
    const p6 = await sync("plan", [{ path: "noid.yml", yaml: noId }]);
    ok(p6.body.summary?.errors === 1 && /no `id`/.test(p6.body.errors?.[0] ?? ""), "a rule with no id is an error (it could only ever be added, never updated)");
    const p7 = await sync("plan", [{ path: "a.yml", yaml: goodA }, { path: "copy.yml", yaml: goodA }]);
    ok(p7.body.summary?.errors === 1 && /also defined in a\.yml/.test(p7.body.errors?.[0] ?? ""), "two files with one id is an error naming both");
    const bad = await api(dev, "/api/siem/detections/plan", { source: "not a repo name!", files: repo });
    ok(bad.status === 400, `a source that is not a repository name is refused  [${bad.status}]`);
  } finally {
    server.close();
    try { await purgeTenant(pool, tenant); } catch { /* best effort */ }
  }
}

// ── the CLI, against a stand-in server ───────────────────────────────────────
async function cli() {
  console.log("\n── 7. tools/exsiem-detections.mjs ──");
  let seen: any = null;
  let answer: { status: number; body: any } = { status: 200, body: {} };
  const fake = createServer((req, res) => {
    let raw = ""; req.on("data", (c) => (raw += c)); req.on("end", () => {
      seen = { url: req.url, key: req.headers["x-api-key"], body: JSON.parse(raw || "{}") };
      res.writeHead(answer.status, { "Content-Type": "application/json" }); res.end(JSON.stringify(answer.body));
    });
  });
  await new Promise<void>((r) => fake.listen(0, "127.0.0.1", () => r()));
  const url = `http://127.0.0.1:${(fake.address() as any).port}`;
  const dir = mkdtempSync(join(tmpdir(), "exsiem-dac-"));
  mkdirSync(join(dir, "windows"));
  writeFileSync(join(dir, "windows", "a.yml"), goodA);
  writeFileSync(join(dir, "README.md"), "not a rule");
  const run = (args: string[], env: Record<string, string> = {}) => new Promise<{ code: number; out: string }>((resolve) => {
    execFile(process.execPath, ["tools/exsiem-detections.mjs", ...args], { env: { ...process.env, GITHUB_REPOSITORY: "", EXSIEM_API_KEY: "k-123", ...env } }, (err: any, stdout, stderr) =>
      resolve({ code: err ? (err.code ?? 1) : 0, out: String(stdout) + String(stderr) }));
  });
  const summary = (o: Record<string, number>) => ({ create: 0, update: 0, unchanged: 0, retire: 0, testsPassed: 0, testsFailed: 0, errors: 0, ...o });
  try {
    answer = { status: 200, body: { source: "s", items: [{ title: "Encoded PowerShell", path: "windows/a.yml", action: "create", changed: [], tests: [{ expect: "match", line: "x", matched: true, ok: true }], note: null }], errors: [], summary: summary({ create: 1, testsPassed: 1 }) } };
    const r1 = await run(["plan", "--server", url, "--dir", dir, "--source", "github.com/acme/rules"]);
    ok(r1.code === 0 && seen?.url === "/api/siem/detections/plan" && seen.key === "k-123", `plan posts to the server with the API key, exit 0  [${r1.code} ${seen?.url}]`);
    ok(seen?.body?.files?.length === 1 && seen.body.files[0].path === "windows/a.yml" && seen.body.source === "github.com/acme/rules" && seen.body.retire === true,
      "…sending each .yml under --dir by its relative path (not README.md), with the source");
    ok(/1 to create/.test(r1.out) && /\+ Encoded PowerShell/.test(r1.out), "…and prints what would change");

    answer = { status: 200, body: { ...answer.body, items: [{ title: "Encoded PowerShell", path: "windows/a.yml", action: "update", changed: ["name"], tests: [{ expect: "match", line: "the line that failed", matched: false, ok: false }], note: null }], summary: summary({ update: 1, testsFailed: 1 }) } };
    const r2 = await run(["plan", "--server", url, "--dir", dir, "--source", "github.com/acme/rules"]);
    ok(r2.code === 1 && /expected a MATCH: the line that failed/.test(r2.out), "a failing test line is printed and the exit status is 1");

    answer = { status: 422, body: { applied: false, refused: "1 test line(s) failed; nothing was changed", plan: answer.body } };
    const r3 = await run(["apply", "--server", url, "--dir", dir, "--source", "github.com/acme/rules", "--enable-new", "--no-retire"]);
    ok(r3.code === 1 && /NOT applied/.test(r3.out) && seen.body.enableNew === true && seen.body.retire === false, "a refused apply exits 1; --enable-new and --no-retire reach the server");

    const r4 = await run(["plan", "--server", url, "--dir", dir, "--source", "github.com/acme/rules"], { EXSIEM_API_KEY: "" });
    ok(r4.code === 2 && /EXSIEM_API_KEY/.test(r4.out), "no API key: usage error, exit 2");
    const r5 = await run(["plan", "--server", url, "--dir", dir], { GITHUB_REPOSITORY: "acme/rules" });
    ok(r5.code === 1 && seen.body.source === "github.com/acme/rules", "in GitHub Actions the source defaults to github.com/$GITHUB_REPOSITORY");
  } finally {
    fake.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

main()
  .then(cli)
  .catch((e) => { failed++; failures.push(String(e?.stack ?? e)); console.error(e); })
  .finally(async () => {
    await pool.end().catch(() => {});
    console.log(`\n${failed === 0 ? "✅" : "❌"} detection-as-code: ${passed} passed, ${failed} failed`);
    if (failed) { for (const f of failures) console.log(`  - ${f.split("\n")[0]}`); process.exit(1); }
    process.exit(0);
  });
