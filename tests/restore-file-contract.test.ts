/**
 * restore_file: one signed payload, and it is the one the endpoint can execute.
 *
 * The server accepted `{ artifactId }` or `{ path }`, signed it, stored it, and
 * handed it to the agent verbatim. The agent looked for `quarantinePath` or
 * `sha256` to locate the quarantined copy and treated `path` as the DESTINATION.
 * So neither form the server would sign gave the endpoint a locator, and every
 * restore failed closed — an artifact id means nothing on the endpoint, and a
 * bare path is where the file goes, not where it is. The feature's own
 * justification ("every quarantine engine eventually quarantines something it
 * should not have") had no working path.
 *
 * The contract this gate pins:
 *
 *   CONSOLE → SERVER   `{ artifactId }` (the quarantine record: the
 *                      agent_artifacts row a completed quarantine_file wrote,
 *                      or that action's own id) OR `{ sha256, path }`. Never a
 *                      mix, never `{ path }` alone, never `{}`.
 *   SERVER             resolves either into `{ sha256, path, quarantinePath? }`
 *                      from a record THIS tenant's THIS agent produced, and
 *                      signs THAT. Resolution precedes the signature in the
 *                      source, because a signature over a shape the agent
 *                      cannot act on is a tamper-evident way of failing.
 *   SERVER ← AGENT     a completed quarantine_file result becomes an
 *                      agent_artifacts row (the schema always described it;
 *                      nothing wrote it), and a completed restore closes it.
 *   AGENT              locates the copy by sha256 under its quarantine
 *                      directory (or by the recorded quarantinePath), and
 *                      refuses: a copy outside that directory, a symlink, a
 *                      relative or '..' destination, and a destination the
 *                      machine needs in order to boot — the same list
 *                      quarantine_file refuses to take FROM. Only the endpoint
 *                      can check these, so it does, with an injected fs here.
 *
 * Usage: npx tsx tests/restore-file-contract.test.ts
 */
process.env.SESSION_SECRET ||= "9f2c7a1e4b8d3f6a0c5e2b7d9a4f1c8e6b3d0a7f5c2e9b4d1a8f6c3e0b7d5a2f";

import { createRequire } from "module";
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { validateAction, canonicalRestoreParams, quarantineRecordFromResult } from "../server/activeResponse";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const files = createRequire(import.meta.url)("../agent/exsiem-files.js");
const stripComments = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/[^\n]*/g, "$1");

const SHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const UUID = "550e8400-e29b-41d4-a716-446655440000";

// ───────────────────────── 1. what the console may send
console.log("\n1. the two forms the console may send, and nothing else");
{
  const byId = validateAction("restore_file", { artifactId: UUID });
  ok(byId.ok && JSON.stringify(byId.params) === JSON.stringify({ artifactId: UUID }), "{ artifactId } is accepted");
  const direct = validateAction("restore_file", { sha256: SHA, path: "/home/jane/evil.exe" });
  ok(direct.ok && direct.params!.sha256 === SHA && direct.params!.path === "/home/jane/evil.exe", "{ sha256, path } is accepted");
  ok(validateAction("restore_file", { sha256: SHA, path: "C:\\Users\\jane\\evil.exe" }).ok, "…with a Windows path too");

  const pathOnly = validateAction("restore_file", { path: "/home/jane/evil.exe" });
  ok(!pathOnly.ok, "{ path } alone is refused — it is the destination and locates nothing in quarantine");
  ok(!pathOnly.ok && /sha256/.test(pathOnly.error ?? ""), "…and the error says what is missing");
  ok(!validateAction("restore_file", { sha256: SHA }).ok, "{ sha256 } alone is refused — the copy can be found but there is nowhere to put it");
  ok(!validateAction("restore_file", {}).ok, "{} is refused");
  ok(!validateAction("restore_file", { artifactId: UUID, sha256: SHA, path: "/a/b" }).ok, "a mix of both forms is refused");
  ok(!validateAction("restore_file", { artifactId: UUID, path: "/a/b" }).ok, "…including the old { artifactId, path } pair");
  ok(!validateAction("restore_file", { sha256: SHA.toUpperCase(), path: "/a/b" }).ok, "an uppercase sha256 is refused — the value becomes a path component, exactly as the agent writes it");
  ok(!validateAction("restore_file", { sha256: SHA.slice(0, 63) + "g", path: "/a/b" }).ok, "a non-hex sha256 is refused");
  ok(!validateAction("restore_file", { sha256: "../../etc/shadow".padEnd(64, "0"), path: "/a/b" }).ok, "a traversal dressed as a checksum is refused");
  ok(!validateAction("restore_file", { sha256: SHA, path: "home/jane/evil.exe" }).ok, "a relative destination is refused");
  ok(!validateAction("restore_file", { sha256: SHA, path: "/home/../etc/shadow" }).ok, "a '..' destination is refused");
  ok(!validateAction("restore_file", { artifactId: "not-a-uuid" }).ok, "artifactId must be a uuid");
  ok(!validateAction("restore_file", { sha256: SHA, path: "/a/b", quarantinePath: "/x" }).ok,
    "the console cannot send quarantinePath — the endpoint's locator is the SERVER's to resolve from the record, not the caller's to assert");
}

// ───────────────────────── 2. what gets signed
console.log("\n2. the canonical payload is built from the record, field by field");
{
  const agentResult = { message: "quarantined /home/jane/evil.exe (sha256 …)", quarantinePath: `/opt/exsiem-agent/quarantine/${SHA}.quarantined`,
    sourcePath: "/home/jane/evil.exe", sha256: SHA, size: 18, filename: "evil.exe", stdout: "", stderr: "", exitCode: null, commands: [] };
  const rec = quarantineRecordFromResult(agentResult);
  ok(!!rec && rec.sha256 === SHA && rec.sourcePath === "/home/jane/evil.exe" && rec.quarantinePath === agentResult.quarantinePath,
    "the agent's quarantine_file result (exactly what agent/exsiem-agent.js reports) reads as a record");
  ok(!!rec && rec.size === 18 && rec.filename === "evil.exe", "…with the size and filename the artifact row needs");
  ok(quarantineRecordFromResult({ message: "quarantined", stdout: "" }) === null, "a result without sha256 + sourcePath is not a record");
  ok(quarantineRecordFromResult({ sha256: SHA.toUpperCase(), sourcePath: "/x/y" }) === null, "a record with a malformed sha256 is not a record");
  ok(quarantineRecordFromResult({ sha256: SHA, sourcePath: "x/y" }) === null, "…nor one with a relative original path");
  ok(quarantineRecordFromResult({ sha256: SHA, sourcePath: "/x/y", quarantinePath: "../q" }) === null, "…nor one whose recorded locator is relative");
  ok(quarantineRecordFromResult("not an object") === null && quarantineRecordFromResult(null) === null, "non-objects are not records");

  const canon = canonicalRestoreParams(rec!);
  ok(canon.ok && JSON.stringify(canon.params) === JSON.stringify({ sha256: SHA, path: "/home/jane/evil.exe", quarantinePath: agentResult.quarantinePath }),
    "canonical params are { sha256, path, quarantinePath } and nothing else — message, stdout, size do not ride into the signature");
  const noLocator = canonicalRestoreParams({ sha256: SHA, sourcePath: "/home/jane/evil.exe" });
  ok(noLocator.ok && !("quarantinePath" in noLocator.params), "a record without a locator signs { sha256, path } — the agent derives <quarantine>/<sha256>");
  ok(!canonicalRestoreParams({ sha256: "nope", sourcePath: "/x" }).ok, "a stored record is re-validated: a bad sha256 is refused even from the database");
  ok(!canonicalRestoreParams({ sha256: SHA, sourcePath: "/x/../etc/shadow" }).ok, "…and so is a '..' original path");
}

// ───────────────────────── 3. the route resolves BEFORE it signs
console.log("\n3. the enqueue route resolves the record before computeActionSignature, and the result route writes the record");
{
  const routes = readRouteSource();
  const enq = routes.slice(routes.indexOf('app.post("/api/agents/:id/actions"'));
  const body = stripComments(enq.slice(0, enq.indexOf('app.get("/api/agents/:id/actions"')));

  const iResolve = body.indexOf("canonicalRestoreParams(");
  const iSign = body.indexOf("computeActionSignature(");
  ok(iResolve > 0 && iSign > 0 && iResolve < iSign, "canonicalRestoreParams() runs before computeActionSignature() in POST /api/agents/:id/actions");
  ok(/validated\.actionType === "restore_file"/.test(body), "…for restore_file specifically");
  const signCall = body.slice(iSign, body.indexOf("});", iSign));
  ok(/params: signedParams/.test(signCall) && !/validated\.params/.test(signCall), "the signature is computed over the RESOLVED params, not the console's");
  const createCall = body.slice(body.indexOf("storage.createAgentAction("), body.indexOf("} as any);", body.indexOf("storage.createAgentAction(")));
  ok(/params: signedParams/.test(createCall) && !/validated\.params/.test(createCall), "…and the same resolved params are what is stored, so the pending poll hands the agent exactly what was signed");
  ok(/row\.agentId === agent\.id && row\.tenantId === \(agent as any\)\.tenantId/.test(body),
    "a record is only usable when it belongs to THIS agent in THIS tenant");
  ok(/status\(404\)\.json\(\{ message: "No quarantine record with that id on this agent" \}\)/.test(body) &&
     /status\(404\)\.json\(\{ message: "No completed quarantine with that id on this agent" \}\)/.test(body),
    "a foreign or missing id is a 404 either way — an id is not an oracle for other tenants' rows");
  ok(/art\.status !== "quarantined"/.test(body) && /status\(400\)/.test(body), "an already-restored record is refused (400), not signed a second time");
  ok(/art\.kind !== "quarantine"/.test(body), "a collected-file artifact is not a quarantine and cannot be 'restored'");
  ok(/qa!\.actionType !== "quarantine_file" \|\| qa!\.status !== "completed"/.test(body),
    "falling back to the quarantine action, it must be a COMPLETED quarantine_file");
  ok(/signedParams = \{ sha256: p\.sha256!, path: p\.path! \}/.test(body), "the direct form is rebuilt field by field, so nothing else rides along");

  const res = routes.slice(routes.indexOf('app.post("/api/agents/actions/:actionId/result"'));
  const resBody = stripComments(res.slice(0, res.indexOf('app.post("/api/agents/artifacts"')));
  ok(/quarantineRecordFromResult\(result\)/.test(resBody) && /kind: "quarantine"/.test(resBody) && /status: "quarantined"/.test(resBody),
    "a completed quarantine_file result is written to agent_artifacts as a quarantine record");
  ok(/storagePath: null/.test(resBody), "…with no server storage path: nothing was uploaded, the file stayed on the endpoint");
  ok(/wasInFlight = \["pending", "sent", "acknowledged"\]\.includes\(String\(action\.status\)\)/.test(resBody) && /wasInFlight && status === "completed" && action\.actionType === "quarantine_file"/.test(resBody),
    "…only when the action was still in flight — a replayed result must not mint a second record");
  ok(/action\.actionType === "restore_file"/.test(resBody) && /updateAgentArtifactStatus\(r\.id, "restored"\)/.test(resBody),
    "a completed restore closes the record, so the same id cannot sign a second restore of a copy that is gone");

  const pending = routes.slice(routes.indexOf('app.get("/api/agents/actions/pending"'));
  ok(/params: action\.params \?\? \{\}/.test(pending.slice(0, 1500)), "the pending poll returns the stored params verbatim — what was signed is what the agent gets");
}

// ───────────────────────── 4. the endpoint, with an injected filesystem
console.log("\n4. the endpoint refuses what only it can see");

/** An in-memory fs with the handful of calls restoreFile makes. `links` maps a
 *  directory to what it really is, for the realpath the endpoint resolves
 *  through before the protected-prefix check. */
function fakeFs(seed: Record<string, { content?: string; symlink?: string; dir?: true }>, links?: Record<string, string>) {
  const entries = new Map(Object.entries(seed));
  const enoent = (op: string, p: string) => { const e: any = new Error(`ENOENT: no such file or directory, ${op} '${p}'`); e.code = "ENOENT"; return e; };
  const realpathSync = (p: string) => {
    for (const [from, to] of Object.entries(links || {})) { if (p === from || p.startsWith(from + "/")) return to + p.slice(from.length); }
    if (!entries.has(p)) throw enoent("realpath", p);
    return p;
  };
  return {
    entries,
    ...(links ? { realpathSync } : {}),
    lstatSync(p: string) {
      const f = entries.get(p);
      if (!f) throw enoent("lstat", p);
      return { isSymbolicLink: () => !!f.symlink, isFile: () => !f.symlink && !f.dir, isDirectory: () => !!f.dir, size: (f.content ?? "").length };
    },
    existsSync(p: string) { return entries.has(p); },
    readFileSync(p: string, enc?: string) {
      const f = entries.get(p);
      if (!f) throw enoent("open", p);
      return enc ? String(f.content ?? "") : Buffer.from(f.content ?? "");
    },
    writeFileSync(p: string, data: any) { entries.set(p, { content: String(data) }); },
    renameSync(a: string, b: string) { const f = entries.get(a); if (!f) throw enoent("rename", a); entries.delete(a); entries.set(b, f); },
    mkdirSync(p: string) { entries.set(p, { dir: true }); },
    rmSync(p: string) { entries.delete(p); },
  };
}

const INSTALL = "/opt/exsiem-agent";
const QDIR = files.quarantineDir(INSTALL);
const QPATH = join(QDIR, `${SHA}.quarantined`);
/** Exactly how agent/exsiem-agent.js derives the locator from { sha256 }. */
const derive = (sha: string) => join(files.quarantineDir(INSTALL), `${sha}.quarantined`);

{
  // The canonical direct form: { sha256, path }. The agent derives the locator.
  const fs = fakeFs({ [QDIR]: { dir: true }, [QPATH]: { content: "MZ-pretend-malware" }, "/home/jane": { dir: true } });
  const r = files.restoreFile({ quarantinePath: derive(SHA), originalPath: "/home/jane/evil.exe", installDir: INSTALL, platform: "linux", fs });
  ok(r.ok && r.restoredTo === "/home/jane/evil.exe", `restore from { sha256, path } succeeds — ${r.reason ?? "ok"}`);
  ok(fs.entries.get("/home/jane/evil.exe")?.content === "MZ-pretend-malware" && !fs.entries.has(QPATH), "…the bytes are back where they came from and gone from quarantine");
}
{
  // The recorded locator form: { sha256, path, quarantinePath }.
  const fs = fakeFs({ [QDIR]: { dir: true }, [QPATH]: { content: "x" }, "/home/jane": { dir: true } });
  const r = files.restoreFile({ quarantinePath: QPATH, originalPath: "/home/jane/evil.exe", installDir: INSTALL, platform: "linux", fs });
  ok(r.ok, "restore from the recorded quarantinePath succeeds");
}
{
  // A symlink in the quarantine directory is not something this agent put there.
  const fs = fakeFs({ [QDIR]: { dir: true }, [QPATH]: { symlink: "/etc/shadow" }, "/etc/shadow": { content: "root:x" }, "/home/jane": { dir: true } });
  const r = files.restoreFile({ quarantinePath: QPATH, originalPath: "/home/jane/evil.exe", installDir: INSTALL, platform: "linux", fs });
  ok(!r.ok && /symlink/.test(r.reason), `a symlinked quarantine entry is refused — ${r.reason}`);
  ok(fs.entries.has("/etc/shadow") && !fs.entries.has("/home/jane/evil.exe"), "…and nothing moved");
}
{
  // Quarantine paths that are not inside the quarantine directory.
  const fs = fakeFs({ [QDIR]: { dir: true }, "/etc/shadow": { content: "root:x" }, "/opt/exsiem-agent/quarantine-evil/x.quarantined": { content: "x" }, "/home/jane": { dir: true } });
  const escapes = [
    "/etc/shadow",
    `${QDIR}/../../../etc/shadow`,
    "/opt/exsiem-agent/quarantine-evil/x.quarantined",
    QDIR,
  ];
  for (const q of escapes) {
    const r = files.restoreFile({ quarantinePath: q, originalPath: "/home/jane/shadow", installDir: INSTALL, platform: "linux", fs });
    ok(!r.ok && /not inside/.test(r.reason), `a quarantine path escaping ${QDIR} is refused: ${q}`);
  }
  ok(fs.entries.has("/etc/shadow") && !fs.entries.has("/home/jane/shadow"), "…and nothing moved");
  const noInstall = files.restoreFile({ quarantinePath: QPATH, originalPath: "/home/jane/evil.exe", platform: "linux", fs });
  ok(!noInstall.ok && /install directory/.test(noInstall.reason), "without an install directory there is no containment to measure, so the restore is refused rather than guessed");
}
{
  // Destinations the machine needs in order to boot, or that the agent needs.
  const seed = () => fakeFs({ [QDIR]: { dir: true }, [QPATH]: { content: "x" }, "/usr/bin": { dir: true }, "/home/jane": { dir: true } });
  const cases: Array<[string, string, RegExp]> = [
    ["/usr/bin/ls", "linux", /refusing to restore into/],
    ["/boot/vmlinuz", "linux", /refusing to restore into/],
    ["/opt/exsiem-agent/exsiem-agent.js", "linux", /refusing to restore into/],
    ["home/jane/evil.exe", "linux", /absolute/],
    ["/home/jane/../../etc/cron.d/evil", "linux", /absolute path free of/],
  ];
  for (const [dest, platform, why] of cases) {
    const fs = seed();
    const r = files.restoreFile({ quarantinePath: QPATH, originalPath: dest, installDir: INSTALL, platform, fs });
    ok(!r.ok && why.test(r.reason), `a restore into ${dest} is refused — ${r.reason}`);
    ok(fs.entries.has(QPATH), "…and the quarantined copy stays where it is");
  }
  // Windows, with the platform's own rules: case-insensitive, either slash.
  const wInstall = "C:\\Program Files\\ExSIEM Agent";
  const wQ = `${wInstall}\\quarantine\\${SHA}.quarantined`;
  const wfs = fakeFs({ [wQ]: { content: "x" }, "C:\\Users\\jane": { dir: true } });
  const w = files.restoreFile({ quarantinePath: wQ, originalPath: "c:/windows/system32/evil.dll", installDir: wInstall, platform: "win32", fs: wfs });
  ok(!w.ok && /refusing to restore into/.test(w.reason), `Windows: a restore into System32 is refused, whatever the case or slashes — ${w.reason}`);
  const wok = files.restoreFile({ quarantinePath: wQ, originalPath: "C:\\Users\\jane\\evil.exe", installDir: wInstall, platform: "win32", fs: wfs });
  ok(wok.ok, `Windows: a restore into a user profile succeeds — ${wok.reason ?? "ok"}`);
}
{
  // The destination is checked as what it RESOLVES to. "/home/jane" spelled
  // outside every protected prefix, but a symlink to /usr/bin, would have put
  // the quarantined copy INTO /usr/bin — the lexical check let it through.
  const fs = fakeFs({ [QDIR]: { dir: true }, [QPATH]: { content: "x" }, "/home/jane": { symlink: "/usr/bin" }, "/usr/bin": { dir: true } }, { "/home/jane": "/usr/bin" });
  const r = files.restoreFile({ quarantinePath: QPATH, originalPath: "/home/jane/evil.exe", installDir: INSTALL, platform: "linux", fs });
  ok(!r.ok && /refusing to restore into/.test(r.reason) && /resolves to \/usr\/bin\/evil\.exe/.test(r.reason),
    `a destination under a symlinked parent is refused for what it resolves to — ${r.reason}`);
  ok(fs.entries.has(QPATH), "…and the quarantined copy stays where it is");

  // The same for the copy itself: a symlinked directory INSIDE quarantine/
  // would let a lexically-inside path name a file anywhere on the disk.
  const inner = `${QDIR}/sub/shadow.quarantined`;
  const fs2 = fakeFs({ [QDIR]: { dir: true }, [`${QDIR}/sub`]: { symlink: "/etc" }, [inner]: { content: "root:x" }, "/etc/shadow": { content: "root:x" }, "/home/jane": { dir: true } }, { [`${QDIR}/sub`]: "/etc", [INSTALL]: INSTALL });
  const r2 = files.restoreFile({ quarantinePath: inner, originalPath: "/home/jane/shadow", installDir: INSTALL, platform: "linux", fs: fs2 });
  ok(!r2.ok && /resolves to \/etc\/shadow\.quarantined/.test(r2.reason) && /from nowhere else/.test(r2.reason),
    `a quarantine path that resolves outside the quarantine directory is refused — ${r2.reason}`);
  ok(!fs2.entries.has("/home/jane/shadow"), "…and nothing moved");
}
{
  // The sidecar is a file on disk, not a fact: it is held to the same rules.
  const fs = fakeFs({ [QDIR]: { dir: true }, [QPATH]: { content: "x" }, [`${QPATH}.json`]: { content: JSON.stringify({ originalPath: "/usr/bin/ls" }) }, "/usr/bin": { dir: true } });
  const r = files.restoreFile({ quarantinePath: QPATH, installDir: INSTALL, platform: "linux", fs });
  ok(!r.ok && /refusing to restore into/.test(r.reason), "a sidecar naming a protected destination is refused like any other");
}
{
  // The dispatcher: hex before it becomes a path component, and the containment
  // arguments always passed.
  const agentJs = stripComments(readFileSync(join(ROOT, "agent", "exsiem-agent.js"), "utf8"));
  const at = agentJs.indexOf('action.actionType === "restore_file"');
  const block = agentJs.slice(at, agentJs.indexOf("collect_diagnostics", at));
  ok(/\/\^\[0-9a-f\]\{64\}\$\/\.test\(sha256\)/.test(block), "the dispatcher checks the sha256 is 64-hex BEFORE joining it into the quarantine path");
  const iHex = block.indexOf("[0-9a-f]{64}"), iJoin = block.indexOf(".quarantined`");
  ok(iHex > 0 && iJoin > 0 && iHex < iJoin, "…in that order");
  ok(/restoreFile\(\{ quarantinePath: qPath, originalPath: String\(p\.path \|\| ""\), installDir: INSTALL_DIR, platform: PLATFORM \}\)/.test(block),
    "restoreFile is called with installDir and platform, so containment is measured against this agent's own directory");
  ok(/quarantineDir\(INSTALL_DIR\), `\$\{sha256\}\.quarantined`/.test(block), "without a recorded locator the copy is looked for at <quarantine>/<sha256>.quarantined — where quarantine_file puts it");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} restore-file-contract: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log("   - " + f); process.exit(1); }
