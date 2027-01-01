/** ExSIEM — release regression test. */
/**
 * ExSIEMAgent.pkg — the macOS Installer package this server builds per agent
 * (server/agentPkg.ts) — is a real flat package, and installing it installs an
 * agent that connects.
 *
 * Apple's pkgbuild/productbuild only run on a Mac and the repository is private
 * during the beta, so the server writes the package itself: a xar archive
 * holding a Distribution and one component package (PackageInfo, Bom, an empty
 * Payload, and Scripts carrying the generated macOS install script plus a
 * postinstall that runs it). Nothing here takes the writer's word for its own
 * output:
 *
 *   1. the archive is read back by a reader written HERE (xar header, zlib TOC,
 *      the TOC checksum, every file's SHA-1, cpio) — not the writer's code;
 *   2. the BOM is compared, block for block, with a REAL Apple BOM
 *      (tests/fixtures/apple-python-applications.bom — the Applications BOM from
 *      Python.org's macOS installer, as carried in apple-bom's test data,
 *      MIT/Apache-2.0): the same variables at the same block numbers, the same
 *      tree block sizes, padded leaves, and the root ".", its file record and its
 *      path index byte for byte where Apple's are fixed;
 *   3. the Distribution declares x86_64 AND arm64 (without arm64 an Apple
 *      Silicon Mac asks to install Rosetta before running the script) and the
 *      startup disk only;
 *   4. the Scripts archive carries exactly the script the Terminal path serves,
 *      so the two Mac paths cannot drift;
 *   5. the postinstall is run the way Installer runs it — as root, with the
 *      package, install location, target volume and startup disk as $1..$4 —
 *      against a server using install.sh's self-signed certificate, and the
 *      agent it installed REGISTERS; a target other than the startup disk is
 *      refused;
 *   6. on macOS (platform-gates.yml's macos-latest lane) Apple's own tools read
 *      it — pkgutil --expand, installer -pkginfo — and, with
 *      EXSIEM_PKG_REAL_INSTALL=1, `sudo installer -pkg` installs it for real:
 *      the receipt is recorded, launchd runs the agent, and it registers.
 *
 * Also checked with tools that are not part of this repository (when the change
 * was made): apple-xar / apple-flat-package / apple-bom read every part of it,
 * and libarchive's bsdtar lists and extracts it.
 *
 * Run: npx tsx tests/a-mac-pkg-is-a-valid-installer-package.test.ts
 */
import { createServer as createHttpsServer } from "node:https";
import net from "node:net";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync, inflateSync } from "node:zlib";

for (const k of ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy", "EXSIEM_PROXY"]) delete process.env[k];
process.env.SESSION_SECRET ||= "test-session-secret-at-least-32-chars-long";

const { generateInstaller, installerFilename, INSTALLER_OS_LIST, AGENT_VERSION } = await import("../server/agentInstaller");
const { buildMacPkg, PKG_IDENTIFIER, PKG_INSTALL_LOCATION } = await import("../server/agentPkg");
const { resolveServerTrust, installerTrustFor } = await import("../server/lib/serverTrustAnchor");
const { AGENT_INSTALLER_OPTIONS, TRUST_CARRYING_INSTALLER_VARIANTS, capabilityOsFor } = await import("../shared/agentInstallers");

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const IN_CI = process.env.CI === "true" || process.env.GITHUB_ACTIONS === "true";
const IS_MAC = process.platform === "darwin";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
function notVerified(what: string) {
  if (IN_CI) ok(false, `${what} — CI must provide it; a missing prerequisite is a broken job, not a pass`);
  else console.log(`  NOT VERIFIED: ${what}`);
}
const sha1 = (b: Buffer) => createHash("sha1").update(b).digest("hex");
const tail = (s: string, n = 2) => s.trim().split("\n").filter(Boolean).slice(-n).join(" / ");

// ── an independent reader: xar, cpio (odc), BOM ───────────────────────────────
interface XarEntry { path: string; type: string; mode: string; data?: Buffer; sums?: { archived: string; extracted: string } }
function readXar(buf: Buffer) {
  const magic = buf.readUInt32BE(0), hsize = buf.readUInt16BE(4), version = buf.readUInt16BE(6);
  const zlen = Number(buf.readBigUInt64BE(8)), ulen = Number(buf.readBigUInt64BE(16)), alg = buf.readUInt32BE(24);
  const tocZ = buf.subarray(hsize, hsize + zlen);
  const toc = inflateSync(tocZ).toString("utf8");
  const heap = hsize + zlen;
  const ck = /<checksum style="sha1">\s*<offset>(\d+)<\/offset>\s*<size>(\d+)<\/size>/.exec(toc);
  const stored = ck ? buf.subarray(heap + Number(ck[1]), heap + Number(ck[1]) + Number(ck[2])).toString("hex") : "";
  // Walk the <file> elements in order with a stack, so nesting gives the path.
  // A file's own fields come before its children's <file> elements.
  const entries: XarEntry[] = [];
  const stack: string[] = [];
  let m: RegExpExecArray | null;
  const tok = /<file id="\d+">([\s\S]*?)(?=<file id=|<\/file>)|<\/file>/g;
  while ((m = tok.exec(toc))) {
    if (m[0] === "</file>") { stack.pop(); continue; }
    const body = m[1];
    const name = /<name>([^<]*)<\/name>/.exec(body)?.[1] ?? "?";
    const type = /<type>([^<]*)<\/type>/.exec(body)?.[1] ?? "?";
    const mode = /<mode>([^<]*)<\/mode>/.exec(body)?.[1] ?? "?";
    const path = [...stack, name].join("/");
    const e: XarEntry = { path, type, mode };
    const off = /<offset>(\d+)<\/offset>/.exec(body), size = /<size>(\d+)<\/size>/.exec(body);
    if (type === "file" && off && size) {
      e.data = buf.subarray(heap + Number(off[1]), heap + Number(off[1]) + Number(size[1]));
      e.sums = {
        archived: /<archived-checksum style="sha1">([0-9a-f]+)</.exec(body)?.[1] ?? "",
        extracted: /<extracted-checksum style="sha1">([0-9a-f]+)</.exec(body)?.[1] ?? "",
      };
    }
    entries.push(e);
    stack.push(name);
  }
  return { magic, hsize, version, alg, ulen, tocLen: Buffer.byteLength(toc), toc, tocOk: !!ck && stored === sha1(tocZ), entries };
}
interface CpioRecord { name: string; mode: number; uid: number; gid: number; data: Buffer }
function readCpio(buf: Buffer): CpioRecord[] {
  const out: CpioRecord[] = [];
  let o = 0;
  while (o < buf.length) {
    const h = buf.subarray(o, o + 76).toString("ascii");
    if (!h.startsWith("070707")) throw new Error(`bad cpio magic at ${o}`);
    const f = (a: number, b: number) => parseInt(h.slice(a, b), 8);
    const mode = f(18, 24), uid = f(24, 30), gid = f(30, 36), namesize = f(59, 65), filesize = f(65, 76);
    const name = buf.subarray(o + 76, o + 76 + namesize - 1).toString("utf8");
    const data = buf.subarray(o + 76 + namesize, o + 76 + namesize + filesize);
    o += 76 + namesize + filesize;
    if (name === "TRAILER!!!") break;
    out.push({ name, mode, uid, gid, data: Buffer.from(data) });
  }
  return out;
}
function readBom(buf: Buffer) {
  const magic = buf.subarray(0, 8).toString("ascii");
  const nBlocks = buf.readUInt32BE(12), ioff = buf.readUInt32BE(16), ilen = buf.readUInt32BE(20), voff = buf.readUInt32BE(24);
  const count = buf.readUInt32BE(ioff);
  const block = (i: number) => {
    const a = buf.readUInt32BE(ioff + 4 + 8 * i), l = buf.readUInt32BE(ioff + 8 + 8 * i);
    return buf.subarray(a, a + l);
  };
  const vars = new Map<string, number>();
  const vc = buf.readUInt32BE(voff);
  let o = voff + 4;
  for (let i = 0; i < vc; i++) {
    const idx = buf.readUInt32BE(o), len = buf.readUInt8(o + 4);
    vars.set(buf.subarray(o + 5, o + 5 + len).toString("ascii"), idx);
    o += 5 + len;
  }
  const freeAt = ioff + 4 + 8 * count;
  const free = freeAt + 4 <= ioff + ilen ? buf.readUInt32BE(freeAt) : -1;
  return { magic, nBlocks, count, vars, block, free };
}

// ── certificate + stand-in server (install.sh's own openssl command) ──────────
const work = mkdtempSync(join(tmpdir(), "exsiem-pkg-gate-"));
const KEY = "exs_pkggate_notasecret";
const OPENSSL = ["/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl"].find((p) => IS_MAC && existsSync(p)) ?? "openssl";
execFileSync(OPENSSL, ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "3650", "-subj", "/CN=exsiem-pkg-gate",
  "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", join(work, "k.pem"), "-out", join(work, "c.pem")], { stdio: "pipe" });
const seen: string[] = [];
const srv = createHttpsServer({ cert: readFileSync(join(work, "c.pem")), key: readFileSync(join(work, "k.pem")) }, (r, res) => {
  const path = (r.url ?? "").split("?")[0];
  seen.push(`${r.method} ${path} auth=${r.headers.authorization ? "yes" : "no"}`);
  r.on("data", () => { /* drain */ });
  const json = (code: number, o: unknown) => { res.writeHead(code, { "Content-Type": "application/json" }); res.end(JSON.stringify(o)); };
  if (path.startsWith("/downloads/agent/")) {
    const f = join(ROOT, "agent", path.slice("/downloads/agent/".length));
    if (!f.includes("..") && existsSync(f)) { res.writeHead(200); return res.end(readFileSync(f)); }
    return json(404, {});
  }
  if (path.startsWith("/api/agents/register")) return json(200, { agentId: "pkg-gate", status: "registered" });
  if (path.startsWith("/api/agents/actions/pending")) return json(200, { actions: [] });
  if (path.startsWith("/api/")) return json(200, {});
  return json(404, {});
});
await new Promise<void>((d) => srv.listen(0, "127.0.0.1", () => d()));
const url = `https://127.0.0.1:${(srv.address() as net.AddressInfo).port}`;
const registered = (from: number) => seen.slice(from).some((l) => l.startsWith("POST /api/agents/register") && l.endsWith("auth=yes"));
const runProc = (cmd: string, args: string[], opts: { env?: Record<string, string>; cwd?: string; until?: () => boolean; maxMs?: number } = {}) =>
  new Promise<{ out: string; code: number | null }>((resolve) => {
    const child = spawn(cmd, args, { cwd: opts.cwd, env: { ...process.env, ...opts.env }, stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    child.stdout.on("data", (d) => { out += d.toString(); });
    child.stderr.on("data", (d) => { out += d.toString(); });
    const timer = setTimeout(() => { try { child.kill("SIGKILL"); } catch { /* gone */ } }, opts.maxMs ?? 180_000);
    const poll = opts.until ? setInterval(() => { if (opts.until!()) { try { child.kill("SIGKILL"); } catch { /* gone */ } } }, 250) : null;
    child.on("close", (code) => { clearTimeout(timer); if (poll) clearInterval(poll); resolve({ out, code }); });
  });

try {
  const trust = await resolveServerTrust(url, { env: {} });
  const opts = { agentName: "pkg-gate", apiKey: KEY, baseUrl: url, serverTrust: trust as never };
  const pkg = generateInstaller("macos-pkg", opts, []);
  const command = generateInstaller("macos", opts, []).body;

  // ───────────────────────── 1. the archive
  console.log("\n1. a xar archive that reads back, every checksum intact");
  const x = readXar(pkg.body);
  ok(pkg.filename === "ExSIEMAgent.pkg" && installerFilename("macos-pkg") === pkg.filename, `served as ExSIEMAgent.pkg (${pkg.filename}, ${pkg.body.length} bytes)`);
  ok(x.magic === 0x78617221 && x.hsize === 28 && x.version === 1 && x.alg === 1 && x.ulen === x.tocLen,
    "header: 'xar!', 28 bytes, version 1, SHA-1, and the TOC inflates to the length it declares");
  ok(x.tocOk, "the TOC checksum at heap offset 0 is the SHA-1 of the compressed TOC");
  ok(x.entries.map((e) => e.path).join(",") === "Distribution,ExSIEMAgent.pkg,ExSIEMAgent.pkg/Bom,ExSIEMAgent.pkg/PackageInfo,ExSIEMAgent.pkg/Payload,ExSIEMAgent.pkg/Scripts",
    `a product archive: Distribution and one component package (${x.entries.map((e) => e.path).join(", ")})`);
  const files = x.entries.filter((e) => e.type === "file");
  ok(files.length === 5 && files.every((e) => e.data && sha1(e.data) === e.sums?.archived && sha1(e.data) === e.sums?.extracted),
    "every file's archived and extracted SHA-1 match its bytes");
  const get = (p: string) => x.entries.find((e) => e.path === p)?.data ?? Buffer.alloc(0);
  const w = new Date("2026-10-22T12:00:00Z");
  ok(buildMacPkg(command, AGENT_VERSION, w).equals(buildMacPkg(command, AGENT_VERSION, w)), "the same inputs give the same bytes");

  // ───────────────────────── 2. the Distribution and PackageInfo
  console.log("\n2. what Installer reads first");
  const dist = get("Distribution").toString("utf8");
  ok(/<installer-gui-script minSpecVersion="2">/.test(dist) && /hostArchitectures="x86_64,arm64"/.test(dist),
    "the Distribution declares x86_64 and arm64 — no Rosetta prompt on an Apple Silicon Mac");
  ok(/enable_localSystem="true"/.test(dist) && /enable_anywhere="false"/.test(dist) && /enable_currentUserHome="false"/.test(dist),
    "…installs to the startup disk only");
  ok(new RegExp(`<pkg-ref id="${PKG_IDENTIFIER}" version="${AGENT_VERSION.replace(/\./g, "\\.")}"[^>]*>#ExSIEMAgent\\.pkg</pkg-ref>`).test(dist),
    "…and refers to the component package inside the archive (#ExSIEMAgent.pkg)");
  const info = get("ExSIEMAgent.pkg/PackageInfo").toString("utf8");
  ok(new RegExp(`identifier="${PKG_IDENTIFIER}"`).test(info) && /auth="root"/.test(info) && new RegExp(`install-location="${PKG_INSTALL_LOCATION}"`).test(info) &&
     /format-version="2"/.test(info) && /<postinstall file="\.\/postinstall"\/>/.test(info) && /<payload numberOfFiles="1" installKBytes="0"\/>/.test(info),
    "PackageInfo: com.exsiem.agent, root, /opt/exsiem-agent, one postinstall, a one-entry payload");

  // ───────────────────────── 3. the BOM against Apple's
  console.log("\n3. the BOM, block for block against a real Apple BOM");
  const ours = readBom(get("ExSIEMAgent.pkg/Bom"));
  const apple = readBom(readFileSync(join(ROOT, "tests", "fixtures", "apple-python-applications.bom")));
  ok(ours.magic === "BOMStore" && apple.magic === "BOMStore", "both are BOMStore files");
  const varNames = ["BomInfo", "Paths", "HLIndex", "VIndex", "Size64"];
  ok(varNames.every((v) => ours.vars.get(v) === apple.vars.get(v)) && [...ours.vars.keys()].join() === [...apple.vars.keys()].join(),
    `the same five variables, in the same order, at the same blocks (${varNames.map((v) => `${v}=${ours.vars.get(v)}`).join(" ")})`);
  const treeOf = (b: ReturnType<typeof readBom>, i: number) => {
    const d = b.block(i);
    return d.subarray(0, 4).toString("ascii") === "tree" ? { paths: d.readUInt32BE(8), blockSize: d.readUInt32BE(12) } : null;
  };
  for (const v of ["Paths", "HLIndex", "Size64"]) {
    const a = treeOf(apple, apple.vars.get(v)!), o = treeOf(ours, ours.vars.get(v)!);
    ok(a && o && a.blockSize === o.blockSize && a.paths === o.paths && ours.block(o.paths).length === apple.block(a.paths).length,
      `${v}: a tree of block size ${o?.blockSize} whose leaf is padded to it, as Apple's (${ours.block(o?.paths ?? 0).length} bytes)`);
  }
  const vi = ours.block(ours.vars.get("VIndex")!), avi = apple.block(apple.vars.get("VIndex")!);
  ok(vi.equals(avi) && treeOf(ours, vi.readUInt32BE(4))?.blockSize === 128, "VIndex: byte for byte Apple's, pointing at a tree of block size 128");
  const rec = ours.block(11), arec = apple.block(11);
  ok(rec.subarray(0, 14).equals(arec.subarray(0, 14)) && rec.length === arec.length,
    `the root record: a directory, arch 15, mode 040755, root:wheel — Apple's bytes (${rec.subarray(0, 6).toString("hex")})`);
  ok(ours.block(12).equals(apple.block(12)) && ours.block(13).equals(apple.block(13)),
    "the root's file record (\".\", no parent) and its path index (id 1 → block 11): Apple's bytes exactly");
  const leaf = ours.block(3);
  ok(leaf.readUInt16BE(0) === 1 && leaf.readUInt16BE(2) === 1 && leaf.readUInt32BE(12) === 13 && leaf.readUInt32BE(16) === 12,
    "the Paths leaf lists the root: (path index 13, file 12), as Apple's first entry is");
  ok(ours.nBlocks === ours.count - 1 && ours.free >= 0, `the block index is followed by a free list, as Apple's is (${ours.free} slot(s))`);

  // ───────────────────────── 4. Payload and Scripts
  console.log("\n4. the Payload creates the agent directory; Scripts carry the Terminal path's own script");
  const payload = readCpio(gunzipSync(get("ExSIEMAgent.pkg/Payload")));
  ok(payload.length === 1 && payload[0].name === "." && payload[0].mode === 0o040755 && payload[0].uid === 0 && payload[0].gid === 0,
    "Payload: a gzip'd odc cpio holding only \".\" — root:wheel 0755 — so Installer creates /opt/exsiem-agent and records a receipt");
  const scripts = readCpio(gunzipSync(get("ExSIEMAgent.pkg/Scripts")));
  const byName = new Map(scripts.map((s) => [s.name, s]));
  ok(byName.get("./postinstall")?.mode === 0o100755 && byName.get("./exsiem-agent-install-macos.command")?.mode === 0o100755,
    `Scripts: postinstall and the install script, both 0755 (${scripts.map((s) => s.name).join(", ")})`);
  ok(byName.get("./exsiem-agent-install-macos.command")?.data.equals(command),
    "the carried script is byte for byte the one the Terminal path serves — key, address and certificate included");
  ok(byName.get("./exsiem-agent-install-macos.command")?.data.includes(Buffer.from("EXSIEM_TRUST=\"anchor\"")), "…which carries the server's certificate");

  // ───────────────────────── 5. the postinstall, run as Installer runs it
  console.log("\n5. the postinstall, run as Installer runs it, installs an agent that registers");
  {
    const dir = join(work, "opt-exsiem-agent");
    mkdirSync(join(dir, "node", "bin"), { recursive: true });
    symlinkSync(process.execPath, join(dir, "node", "bin", "node"));
    // The script's trust test for a Node it will run as root is answered "yes":
    // this fixture's Node is a link in a temporary directory, which that test
    // rightly refuses (executed in removing-the-linux-agent-removes-it.test.ts).
    // /usr/local/bin is relocated so the launcher is not written to the real one.
    const relocatedText = command.toString("utf8").replaceAll("/opt/exsiem-agent", dir)
      .replaceAll("/Library/LaunchDaemons/com.exsiem.agent.plist", join(dir, "com.exsiem.agent.plist"))
      .replaceAll("/usr/local/bin", join(dir, "usr-local-bin"));
    if (!relocatedText.includes("\nensure_node\n")) throw new Error("the install script no longer calls ensure_node on a line of its own");
    // The install-path check is answered the same way, for the same reason (a
    // folder under the temporary directory): it is executed in
    // the-unix-installer-publishes-whole-files-to-a-path-only-root-controls.test.ts.
    const pathCheck = 'install_path_is_trusted "$INSTALL_DIR" || exit 1';
    if (!relocatedText.includes(pathCheck)) throw new Error("the install script no longer checks its install path the way this fixture expects");
    const relocated = Buffer.from(relocatedText.replace(pathCheck, ": # fixture: a temporary folder").replace("\nensure_node\n", "\nnode_is_trusted() { return 0; }\nensure_node\n"), "utf8");
    const scriptsDir = join(work, "scripts"); mkdirSync(scriptsDir);
    for (const s of readCpio(gunzipSync(readXar(buildMacPkg(relocated, AGENT_VERSION)).entries.find((e) => e.path === "ExSIEMAgent.pkg/Scripts")!.data!))) {
      if (s.name === ".") continue;
      writeFileSync(join(scriptsDir, s.name.slice(2)), s.data); chmodSync(join(scriptsDir, s.name.slice(2)), s.mode & 0o777);
    }
    const stubs = join(work, "stubs"); mkdirSync(stubs);
    writeFileSync(join(stubs, "launchctl"), `#!/bin/sh\necho "launchctl $*" >> "${work}/launchctl.log"\n`); chmodSync(join(stubs, "launchctl"), 0o755);
    writeFileSync(join(stubs, "id"), `#!/bin/sh\n[ "$1" = "-u" ] && { echo 0; exit 0; }\nexec /usr/bin/id "$@"\n`); chmodSync(join(stubs, "id"), 0o755);
    // The installer makes root the owner of what it installs; whoever runs this is not root.
    writeFileSync(join(stubs, "chown"), "#!/bin/sh\nexit 0\n"); chmodSync(join(stubs, "chown"), 0o755);
    const env = { PATH: `${stubs}:/usr/bin:/bin:/usr/sbin:/sbin` };
    const r = await runProc(IS_MAC ? "/bin/bash" : "bash", [join(scriptsDir, "postinstall"), join(work, "ExSIEMAgent.pkg"), PKG_INSTALL_LOCATION, "/", "/"], { env });
    const cfg = existsSync(join(dir, "agent-config.json")) ? JSON.parse(readFileSync(join(dir, "agent-config.json"), "utf8")) : null;
    ok(r.code === 0 && cfg?.serverCaPath === join(dir, "server-ca.pem") && cfg?.apiKey === KEY,
      `postinstall <package> <location> / / exits 0 and installs (${tail(r.out, 1)})`);
    ok(/launchctl load/.test(existsSync(join(work, "launchctl.log")) ? readFileSync(join(work, "launchctl.log"), "utf8") : ""), "…and loads the launchd daemon");
    const before = seen.length;
    await runProc(process.execPath, [join(dir, "exsiem-agent.js")], {
      cwd: dir, until: () => registered(before), maxMs: 30_000,
      env: { HEARTBEAT_INTERVAL: "2", ENABLE_FIM: "false", ENABLE_SCA: "false", ENABLE_INVENTORY: "false", ENABLE_ROOTCHECK: "false",
        ENABLE_NETWORK_MONITOR: "false", ENABLE_REMOTE_UPGRADE: "false", ENABLE_AUTO_UPGRADE: "false", EXSIEM_ALLOW_UNTRUSTED_INSTALL_DIR: "1" },
    });
    ok(registered(before), `the agent the package installed registers with the self-signed server over verified TLS (saw: ${seen.slice(before, before + 3).join(", ") || "nothing"})`);
    const other = await runProc(IS_MAC ? "/bin/bash" : "bash", [join(scriptsDir, "postinstall"), join(work, "ExSIEMAgent.pkg"), PKG_INSTALL_LOCATION, "/Volumes/Other", "/"], { env });
    ok(other.code !== 0 && /startup disk only/.test(other.out), `a target other than the startup disk is refused (${tail(other.out, 1)})`);
  }

  // ───────────────────────── 6. the wiring
  console.log("\n6. the Agents page, the routes, capabilities and docs");
  {
    const opt = AGENT_INSTALLER_OPTIONS.find((o) => o.os === "macos-pkg");
    ok(opt && opt.filename === installerFilename("macos-pkg") && INSTALLER_OS_LIST.includes("macos-pkg"),
      "the Agents page offers it, under the filename the server serves, and both installer routes accept it");
    ok(capabilityOsFor("macos-pkg") === "macos", "its capabilities are the Mac's — packaging is not a platform");
    // The stand-in server is this server, on PORT: the download probes only that (EXSIEM-109-012).
    const portBefore = process.env.PORT;
    process.env.PORT = new URL(url).port;
    ok((TRUST_CARRYING_INSTALLER_VARIANTS as string[]).includes("macos-pkg") && (await installerTrustFor({ setHeader: () => undefined }, "macos-pkg", url))?.mode === "anchor",
      "its download resolves the server's certificate like every other Node-agent installer");
    if (portBefore === undefined) delete process.env.PORT; else process.env.PORT = portBefore;
    const page = readFileSync(join(ROOT, "client", "src", "pages", "agents.tsx"), "utf8");
    ok(/data-testid="list-macos-pkg-steps"/.test(page) && /Open Anyway/.test(page) && /Control-click/.test(page),
      "the dialog walks through Gatekeeper on macOS 15 (Open Anyway) and 14 and earlier (Control-click → Open)");
    const docs = ["README.md", "GETTING_STARTED.md", "docs/CONFIGURATION.md", "docs/AGENT_SPECS.md"].map((d) => [d, readFileSync(join(ROOT, d), "utf8")] as const);
    ok(docs.every(([, t]) => /ExSIEMAgent\.pkg/.test(t)), `the documents name ExSIEMAgent.pkg (${docs.filter(([, t]) => !/ExSIEMAgent\.pkg/.test(t)).map(([d]) => d).join(", ") || "all"})`);
  }

  // ───────────────────────── 7. Apple's own tools
  console.log("\n7. on a Mac: Apple's own tools");
  if (!IS_MAC) {
    console.log("  (Linux: Apple's pkgutil and installer run in platform-gates.yml's macos-latest lane)");
  } else {
    const file = join(work, "ExSIEMAgent.pkg");
    writeFileSync(file, pkg.body);
    const expand = spawnSync("pkgutil", ["--expand", file, join(work, "expanded")], { encoding: "utf8" });
    ok(expand.status === 0 && existsSync(join(work, "expanded", "Distribution")) && existsSync(join(work, "expanded", "ExSIEMAgent.pkg", "Scripts")),
      `pkgutil --expand reads it (${(expand.stderr || expand.stdout).trim() || "ok"})`);
    const pi = spawnSync("installer", ["-pkginfo", "-pkg", file], { encoding: "utf8" });
    ok(pi.status === 0 && /ExSIEM Agent/.test(pi.stdout), `installer -pkginfo reads its Distribution (${pi.stdout.trim()})`);
    const sig = spawnSync("pkgutil", ["--check-signature", file], { encoding: "utf8" });
    ok(/no signature/i.test(sig.stdout + sig.stderr), `pkgutil --check-signature: unsigned, as documented (${tail(sig.stdout + sig.stderr, 1)})`);
    if (process.env.EXSIEM_PKG_REAL_INSTALL !== "1") {
      notVerified("a real `sudo installer -pkg` (set EXSIEM_PKG_REAL_INSTALL=1 on a disposable Mac — it installs a launchd daemon)");
    } else {
      const before = seen.length;
      // NOT spawnSync. The server this install registers with lives in THIS
      // process; a synchronous spawn stops the event loop for as long as
      // Installer runs, so the postinstall's first request met a listening
      // socket that never completed a TLS handshake ("curl: (28) SSL connection
      // timeout", install FAILED at step 2/6). The lane was red on that for
      // every run on record — a gate failing for a reason of its own.
      const inst = await runProc("sudo", ["-n", "installer", "-pkg", file, "-target", "/"], { maxMs: 600_000 });
      ok(inst.code === 0, `sudo installer -pkg ExSIEMAgent.pkg -target / succeeds (${tail(inst.out, 2)})`);
      const receipt = spawnSync("pkgutil", ["--pkg-info", PKG_IDENTIFIER], { encoding: "utf8" });
      ok(receipt.status === 0 && /opt\/exsiem-agent/.test(receipt.stdout), `the receipt is recorded (${receipt.stdout.trim().split("\n").join("; ")})`);
      const deadline = Date.now() + 120_000;
      while (!registered(before) && Date.now() < deadline) await new Promise((d) => setTimeout(d, 1000));
      ok(registered(before), "launchd runs the installed agent, and it registers with the self-signed server");
      // What the postinstall itself printed. Installer logs a script's output
      // under `package_script_service … ./postinstall:` — lines that need not
      // contain the product name, so a grep for it showed only PackageKit's
      // "an error occurred while running scripts" and never the reason.
      const log = spawnSync("sh", ["-c", "grep -iE 'package_script_service|postinstall|exsiem' /var/log/install.log | tail -40 | cut -c1-400"], { encoding: "utf8" });
      if (!registered(before)) console.log(`    install.log:\n${log.stdout.trim()}`);
      spawnSync("sudo", ["-n", "launchctl", "bootout", "system/com.exsiem.agent"]);
      spawnSync("sudo", ["-n", "rm", "-rf", "/opt/exsiem-agent", "/Library/LaunchDaemons/com.exsiem.agent.plist"]);
      spawnSync("sudo", ["-n", "pkgutil", "--forget", PKG_IDENTIFIER]);
    }
  }
} finally {
  srv.closeAllConnections(); srv.close();
  rmSync(work, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} a-mac-pkg-is-a-valid-installer-package: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`   - ${f}`); process.exit(1); }
process.exit(0);
