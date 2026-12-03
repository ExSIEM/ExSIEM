/**
 * Agent Live Query Tests
 *
 * Exercises agent/exsiem-livequery.js — the on-demand READ-ONLY endpoint
 * interrogation executor — with fully injected collectors + fs + exec so no
 * live host is touched:
 *  - each query type executes and shapes rows correctly
 *  - the allowlist rejects an unknown queryType
 *  - a TTL-expired query is refused (structural validation)
 *  - the row cap is enforced
 *  - file hashing + missing-file handling + oversized-file skip
 *  - find_file honours depth / match / (glob) bounds
 *  - an executor that throws reports status 'failed' (never crashes)
 *  - structural validation of param shapes (path/name/dir)
 *  - the Ed25519 verdict (verifyQueryEd25519) the agent core takes before
 *    execute(): bound to the agent's own id, refusing unsigned / other-key /
 *    tampered / other-agent queries, never throwing. The server side of the
 *    same contract and a real agent process are in
 *    tests/agent-signed-queries-config.test.ts.
 *
 * Same standalone style as tests/agent-actions.test.ts.
 */

import { createRequire } from "module";
import { createHash, generateKeyPairSync, sign as edSign } from "crypto";

const requireCjs = createRequire(import.meta.url);
const {
  createLiveQuery,
  QUERY_TYPES,
  isSafeName,
  isSafePath,
  isAbsPath,
  isSafeNamePattern,
  globToRegExp,
  validateStructure,
  canonicalizeQueryParams,
  canonicalQueryPayload,
  verifyQueryEd25519,
} = requireCjs("../agent/exsiem-livequery.js");

let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

const nowIso = () => new Date().toISOString();
const mk = (queryType: string, params: any = {}) =>
  ({ id: "q1", queryType, params, createdAt: nowIso(), ttlSecs: 300 });

// ── Injected collector fakes ───────────────────────────────────────────────────
function fakeDeps(overrides: any = {}) {
  const files: Record<string, { size: number; mode: number; mtime: Date; content: string; dir?: boolean }> = {
    "/etc/hostname": { size: 5, mode: 0o644, mtime: new Date("2026-01-01T00:00:00Z"), content: "host\n" },
    "/etc/big.bin": { size: 999999999, mode: 0o600, mtime: new Date("2026-01-01T00:00:00Z"), content: "x" },
  };
  const dirs: Record<string, string[]> = {
    "/etc": ["hostname", "app.conf", "sub"],
    "/etc/sub": ["nested.conf", "readme.txt"],
  };
  const fakeFs = {
    statSync: (p: string) => {
      if (dirs[p]) return { isFile: () => false, isDirectory: () => true, size: 0, mode: 0o755, mtime: new Date() };
      const f = files[p];
      if (!f) { const e: any = new Error("ENOENT"); e.code = "ENOENT"; throw e; }
      return { isFile: () => !f.dir, isDirectory: () => !!f.dir, size: f.size, mode: f.mode, mtime: f.mtime };
    },
    readdirSync: (p: string, _opts?: any) => {
      const names = dirs[p];
      if (!names) { const e: any = new Error("ENOENT"); e.code = "ENOENT"; throw e; }
      return names.map((n) => ({
        name: n,
        isFile: () => !dirs[`${p}/${n}`],
        isDirectory: () => !!dirs[`${p}/${n}`],
      }));
    },
    readFileSync: (p: string) => {
      const f = files[p];
      if (!f) { const e: any = new Error("ENOENT"); e.code = "ENOENT"; throw e; }
      return Buffer.from(f.content);
    },
    existsSync: (p: string) => !!files[p] || !!dirs[p],
  };
  return {
    platform: "linux",
    log: () => {},
    fs: fakeFs,
    listProcesses: () => [{ pid: 1, cmd: "/sbin/init" }, { pid: 42, cmd: "node server.js" }],
    enumerateConnections: () => [
      { proto: "tcp", localIp: "10.0.0.2", localPort: 55000, remoteIp: "203.0.113.5", remotePort: 443, state: "ESTABLISHED", direction: "outbound", pid: 42, process: "node" },
    ],
    collectListeningPorts: () => [{ port: 22, protocol: "tcp" }, { port: 53, protocol: "udp" }],
    collectUsers: () => [{ name: "root", uid: 0, isAdmin: true }, { name: "alice", uid: 1000, isAdmin: false }],
    collectPackages: () => [{ name: "openssl", version: "3.0.2" }, { name: "openssl-libs", version: "3.0.2" }, { name: "bash", version: "5.2" }],
    hashFile: (p: string) => "sha256:" + p,
    exec: (cmd: string) => {
      if (/systemctl is-active -- cron/.test(cmd)) return { code: 0, stdout: "active\n", stderr: "" };
      if (/systemctl is-active -- ghost/.test(cmd)) return { code: 3, stdout: "inactive\n", stderr: "" };
      return { code: 1, stdout: "", stderr: "unknown" };
    },
    ...overrides,
  };
}

async function main() {
  // ── Pure helpers ───────────────────────────────────────────────────────────
  section("Pure helpers + allowlist");
  assert(Array.isArray(QUERY_TYPES) && QUERY_TYPES.length === 9, "QUERY_TYPES has 9 allowlisted types");
  assert(isSafeName("openssl") && !isSafeName("bad name; rm"), "isSafeName rejects shell metacharacters");
  assert(isSafePath("/etc/passwd") && !isSafePath("/etc/pa\nss"), "isSafePath rejects newlines");
  assert(isAbsPath("/etc") && !isAbsPath("etc"), "isAbsPath requires an absolute path");
  assert(isSafeNamePattern("*.conf") && !isSafeNamePattern("../x"), "isSafeNamePattern rejects path separators");
  assert(globToRegExp("*.conf").test("app.conf") && !globToRegExp("*.conf").test("app.txt"), "globToRegExp matches * wildcard");
  assert(globToRegExp("a?.log").test("ab.log") && !globToRegExp("a?.log").test("abc.log"), "globToRegExp matches ? wildcard");

  // ── Structural validation ────────────────────────────────────────────────────
  section("Structural validation");
  assert(validateStructure(mk("processes"), Date.now()).ok, "processes structure ok");
  assert(!validateStructure(mk("nope"), Date.now()).ok, "unknown queryType rejected (allowlist)");
  assert(!validateStructure(mk("file", {}), Date.now()).ok, "file without path rejected");
  assert(!validateStructure(mk("installed_package", { name: "bad;rm" }), Date.now()).ok, "installed_package rejects unsafe name");
  assert(!validateStructure(mk("find_file", { dir: "relative", namePattern: "*.c" }), Date.now()).ok, "find_file rejects relative dir");
  assert(!validateStructure(mk("find_file", { dir: "/etc", namePattern: "a/b" }), Date.now()).ok, "find_file rejects namePattern with separator");
  const expired = { id: "q", queryType: "processes", params: {}, createdAt: new Date(Date.now() - 999_000).toISOString(), ttlSecs: 60 };
  assert(!validateStructure(expired, Date.now()).ok, "TTL-expired query rejected");
  // Fail-closed: a query that cannot be TTL-bounded (missing/bogus createdAt) is refused.
  assert(!validateStructure({ id: "q", queryType: "processes", params: {}, ttlSecs: 300 }, Date.now()).ok, "query without createdAt rejected");
  assert(!validateStructure({ id: "q", queryType: "processes", params: {}, createdAt: "nope", ttlSecs: 300 }, Date.now()).ok, "query with unparseable createdAt rejected");
  assert(!validateStructure({ id: "q", queryType: "processes", params: {}, createdAt: new Date(Date.now() + 3_600_000).toISOString(), ttlSecs: 300 }, Date.now()).ok, "query with future createdAt rejected");

  // ── Execute each query type ──────────────────────────────────────────────────
  section("Query execution (injected collectors)");
  const lq = createLiveQuery(fakeDeps());

  const proc = lq.execute(mk("processes"));
  assert(proc.status === "completed" && proc.rowCount === 2 && proc.rows[0].pid === 1 && typeof proc.rows[0].cmd === "string", "processes returns {pid,cmd} rows");

  const conn = lq.execute(mk("connections"));
  assert(conn.status === "completed" && conn.rows[0].remoteIp === "203.0.113.5" && conn.rows[0].state === "ESTABLISHED", "connections returns netmon-shaped rows");

  const ports = lq.execute(mk("listening_ports"));
  assert(ports.status === "completed" && ports.rowCount === 2 && ports.rows[0].protocol === "tcp", "listening_ports returns {port,protocol}");

  const users = lq.execute(mk("users"));
  assert(users.status === "completed" && users.rows[0].name === "root" && users.rows[0].isAdmin === true, "users returns account rows");

  const pkgHit = lq.execute(mk("installed_package", { name: "bash" }));
  assert(pkgHit.status === "completed" && pkgHit.rows[0].present === true && pkgHit.rows[0].version === "5.2", "installed_package present -> version");

  const pkgMiss = lq.execute(mk("installed_package", { name: "nosuchpkg" }));
  assert(pkgMiss.status === "completed" && pkgMiss.rows[0].present === false, "installed_package absent -> present:false");

  const pkgExact = lq.execute(mk("installed_package", { name: "openssl" }));
  assert(pkgExact.rowCount === 1 && pkgExact.rows[0].name === "openssl", "installed_package prefers exact name match");
  const pkgFuzzy = lq.execute(mk("installed_package", { name: "openss" }));
  assert(pkgFuzzy.rowCount >= 2 && pkgFuzzy.rows.some((r: any) => r.name === "openssl-libs"), "installed_package fuzzy-matches related names when no exact hit");

  const svcUp = lq.execute(mk("service_status", { name: "cron" }));
  assert(svcUp.status === "completed" && svcUp.rows[0].running === true && svcUp.rows[0].state === "active", "service_status active -> running:true");
  const svcDown = lq.execute(mk("service_status", { name: "ghost" }));
  assert(svcDown.rows[0].running === false, "service_status inactive -> running:false");

  const km = lq.execute(mk("kernel_modules"));
  assert(km.status === "completed", "kernel_modules executes (empty/note ok when /proc/modules absent)");

  // ── file hashing + missing + oversized ───────────────────────────────────────
  section("file query");
  const fileHit = lq.execute(mk("file", { path: "/etc/hostname" }));
  assert(fileHit.status === "completed" && fileHit.rows[0].exists === true && fileHit.rows[0].sha256 === "sha256:/etc/hostname" && fileHit.rows[0].mode === "644", "file present -> size+sha256+mode");
  const fileMiss = lq.execute(mk("file", { path: "/no/such/file" }));
  assert(fileMiss.status === "completed" && fileMiss.rows[0].exists === false, "file missing -> exists:false");
  const bigFile = lq.execute(mk("file", { path: "/etc/big.bin" }));
  assert(bigFile.rows[0].exists === true && bigFile.rows[0].sha256 === null && typeof bigFile.rows[0].note === "string", "oversized file -> sha256 skipped with note");

  // ── find_file bounds ─────────────────────────────────────────────────────────
  section("find_file");
  const found = lq.execute(mk("find_file", { dir: "/etc", namePattern: "*.conf" }));
  assert(found.status === "completed" && found.rows.some((r: any) => r.path === "/etc/app.conf") && found.rows.some((r: any) => r.path === "/etc/sub/nested.conf"), "find_file recurses and matches glob");
  assert(found.rows.every((r: any) => r.path.endsWith(".conf")), "find_file only returns matching names");
  const depthBounded = createLiveQuery(fakeDeps({ findMaxDepth: 0 }));
  const shallow = depthBounded.execute(mk("find_file", { dir: "/etc", namePattern: "*.conf" }));
  assert(shallow.rows.every((r: any) => r.path.indexOf("/etc/sub/") === -1), "find_file respects findMaxDepth (no recursion into subdir)");
  const matchBounded = createLiveQuery(fakeDeps({ findMaxMatches: 1 }));
  const capped = matchBounded.execute(mk("find_file", { dir: "/etc", namePattern: "*.conf" }));
  assert(capped.rowCount === 1 && capped.truncated === true, "find_file respects findMaxMatches (bounded + flagged)");

  // ── Row cap ──────────────────────────────────────────────────────────────────
  section("Row cap");
  const many = Array.from({ length: 20 }, (_, i) => ({ pid: i, cmd: `p${i}` }));
  const capLq = createLiveQuery(fakeDeps({ maxRows: 5, listProcesses: () => many }));
  const capped2 = capLq.execute(mk("processes"));
  assert(capped2.rowCount === 5 && capped2.truncated === true, "row cap truncates + flags truncated");

  // ── Executor throws -> failed, never crash ───────────────────────────────────
  section("Fault isolation");
  const boomLq = createLiveQuery(fakeDeps({ listProcesses: () => { throw new Error("boom"); } }));
  const boom = boomLq.execute(mk("processes"));
  assert(boom.status === "failed" && /boom/.test(boom.error) && boom.rowCount === 0, "collector throw -> status failed (no crash)");
  const unknown = lq.execute(mk("shell_exec", { cmd: "rm -rf /" }));
  assert(unknown.status === "failed" && /unknown queryType/.test(unknown.error), "unknown queryType at execute -> failed (allowlist enforced)");
  const ttlFail = lq.execute(expired);
  assert(ttlFail.status === "failed" && /expired/.test(ttlFail.error), "TTL-expired at execute -> failed");

  // ── Ed25519 verdict (what the core checks BEFORE execute) ────────────────────
  section("Ed25519 query verification (agent side, pure)");
  const keyOf = () => {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const publicKeyBase64 = publicKey.export({ type: "spki", format: "der" }).toString("base64");
    return { publicKeyBase64, keyId: createHash("sha256").update(Buffer.from(publicKeyBase64, "base64")).digest("hex").slice(0, 8),
      sign: (c: string) => edSign(null, Buffer.from(c, "utf8"), privateKey).toString("base64") };
  };
  const server = keyOf(), impostor = keyOf();
  const q = mk("find_file", { namePattern: "*.conf", dir: "/etc" });
  assert(canonicalizeQueryParams({ namePattern: "*.conf", dir: "/etc" }) === '{"dir":"/etc","namePattern":"*.conf"}', "params canonicalize with top-level keys sorted");
  assert(canonicalQueryPayload(q, "agent-1") === `agent-1|find_file|{"dir":"/etc","namePattern":"*.conf"}|${q.createdAt}|300`,
    "the canonical payload is agentId|queryType|params|createdAt|ttlSecs, createdAt as sent");
  // The agent requires the version-2 signature (agent/exsiem-actions.js
  // canonicalCommandPayloadV2): it binds the query's id and a signed expiry.
  const { canonicalCommandPayloadV2 } = requireCjs("../agent/exsiem-actions.js");
  const qv2 = { ...q, expiresAt: new Date(new Date(q.createdAt).getTime() + 300_000).toISOString() };
  const signed = { ...qv2, sigEd25519: server.sign(canonicalQueryPayload(q, "agent-1")), sigEd25519V2: server.sign(canonicalCommandPayloadV2("query", qv2, "agent-1")) };
  const v = verifyQueryEd25519(signed, "agent-1", server.publicKeyBase64);
  assert(v.ok === true && v.keyId === server.keyId, "a query signed by the pinned key for this agent verifies, naming the key");
  assert(!verifyQueryEd25519({ ...signed, params: { namePattern: "*", dir: "/" } }, "agent-1", server.publicKeyBase64).ok, "tampered params -> refused");
  assert(!verifyQueryEd25519({ ...signed, ttlSecs: 3600 }, "agent-1", server.publicKeyBase64).ok, "widened TTL -> refused");
  assert(!verifyQueryEd25519({ ...signed, id: "q2" }, "agent-1", server.publicKeyBase64).ok, "presented under another query id -> refused");
  assert(!verifyQueryEd25519({ ...signed, sigEd25519V2: undefined }, "agent-1", server.publicKeyBase64).ok, "v1 signature only -> refused (no downgrade)");
  assert(!verifyQueryEd25519(signed, "agent-2", server.publicKeyBase64).ok, "signed for another agent -> refused here");
  assert(!verifyQueryEd25519({ ...qv2, sigEd25519V2: impostor.sign(canonicalCommandPayloadV2("query", qv2, "agent-1")) }, "agent-1", server.publicKeyBase64).ok, "signed by another key -> refused");
  const unsigned = verifyQueryEd25519(q, "agent-1", server.publicKeyBase64);
  assert(!unsigned.ok && /carries no Ed25519 signature/.test(unsigned.reason) && unsigned.reason.includes(server.keyId), "unsigned -> refused, naming the pinned key");
  assert(!verifyQueryEd25519(signed, null, server.publicKeyBase64).ok && /agent id/.test(verifyQueryEd25519(signed, null, server.publicKeyBase64).reason), "agent id unknown -> refused, saying why");
  assert(!verifyQueryEd25519(signed, "agent-1", "garbage").ok && /not a valid Ed25519 public key/.test(verifyQueryEd25519(signed, "agent-1", "garbage").reason), "unusable pinned key -> refused, naming the config problem");
  assert(!verifyQueryEd25519({ ...signed, sigEd25519V2: "!!" }, "agent-1", server.publicKeyBase64).ok && !verifyQueryEd25519(null, "agent-1", server.publicKeyBase64).ok, "malformed signature / non-object -> refused, never a throw");

  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  Live Query agent tests: ${passed} passed, ${failed} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
  console.log("\n✅ All live-query agent tests passed!");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(2); });
