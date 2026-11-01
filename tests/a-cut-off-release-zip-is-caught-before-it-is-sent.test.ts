/** ExSIEM — release regression test. */
/**
 * A cut-off release zip is caught before it is sent.
 *
 * The 2.1399.0 assessment was run on a zip holding 2,138 of the tree's 2,701
 * files. GitHub's download of that commit was complete; the copy re-packed
 * before sending stopped part-way, so every file from
 * tests/offense-status-on-the-page.test.ts on — tools/, tsconfig.json,
 * vite.config.ts, uninstall.sh among them — was missing, and the assessor
 * learned it one failed command at a time. tools/check-release-zip.mjs reads a
 * zip without extracting it and says whether it is a whole release.
 *
 * Every case here starts from the zip `git archive` makes of HEAD (what
 * GitHub's Download ZIP is) and changes one thing, re-written by a small zip
 * writer — first shown to reproduce the original faithfully, so a failure
 * below comes from the change, not the writer.
 *
 * Usage: npx tsx tests/a-cut-off-release-zip-is-caught-before-it-is-sent.test.ts
 */
import { execFileSync, spawnSync } from "child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { crc32, deflateRawSync } from "zlib";
import { readZip, entryData, checkReleaseZip, windowsNameProblem } from "../tools/check-release-zip.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

interface OutEntry { name: string; method: number; crc: number; csize: number; usize: number; data: Buffer }

/** Write a zip: one local record per entry, then the central directory and the end record (zip64 form on request). */
function writeZip(entries: OutEntry[], { comment = "", zip64 = false }: { comment?: string; zip64?: boolean } = {}): Buffer {
  const parts: Buffer[] = [], cd: Buffer[] = [];
  let off = 0;
  for (const e of entries) {
    const name = Buffer.from(e.name, "utf8");
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(0x800, 6); lh.writeUInt16LE(e.method, 8);
    lh.writeUInt16LE(0, 10); lh.writeUInt16LE(0x21, 12); lh.writeUInt32LE(e.crc, 14); lh.writeUInt32LE(e.csize, 18); lh.writeUInt32LE(e.usize, 22);
    lh.writeUInt16LE(name.length, 26); lh.writeUInt16LE(0, 28);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(0x031e, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(0x800, 8); ch.writeUInt16LE(e.method, 10);
    ch.writeUInt16LE(0, 12); ch.writeUInt16LE(0x21, 14); ch.writeUInt32LE(e.crc, 16); ch.writeUInt32LE(e.csize, 20); ch.writeUInt32LE(e.usize, 24);
    ch.writeUInt16LE(name.length, 28); ch.writeUInt32LE(off, 42);
    parts.push(lh, name, e.data); cd.push(ch, name);
    off += 30 + name.length + e.data.length;
  }
  const cdBuf = Buffer.concat(cd), cmt = Buffer.from(comment, "utf8");
  const tail: Buffer[] = [];
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  if (zip64) {
    const rec = Buffer.alloc(56);
    rec.writeUInt32LE(0x06064b50, 0); rec.writeBigUInt64LE(44n, 4); rec.writeUInt16LE(45, 12); rec.writeUInt16LE(45, 14);
    rec.writeBigUInt64LE(BigInt(entries.length), 24); rec.writeBigUInt64LE(BigInt(entries.length), 32);
    rec.writeBigUInt64LE(BigInt(cdBuf.length), 40); rec.writeBigUInt64LE(BigInt(off), 48);
    const loc = Buffer.alloc(20);
    loc.writeUInt32LE(0x07064b50, 0); loc.writeBigUInt64LE(BigInt(off + cdBuf.length), 8); loc.writeUInt32LE(1, 16);
    tail.push(rec, loc);
    eocd.writeUInt16LE(0xffff, 8); eocd.writeUInt16LE(0xffff, 10); eocd.writeUInt32LE(0xffffffff, 12); eocd.writeUInt32LE(0xffffffff, 16);
  } else {
    eocd.writeUInt16LE(entries.length, 8); eocd.writeUInt16LE(entries.length, 10); eocd.writeUInt32LE(cdBuf.length, 12); eocd.writeUInt32LE(off, 16);
  }
  eocd.writeUInt16LE(cmt.length, 20);
  return Buffer.concat([...parts, cdBuf, ...tail, eocd, cmt]);
}

const deflated = (name: string, text: string | Buffer): OutEntry => {
  const raw = Buffer.isBuffer(text) ? text : Buffer.from(text, "utf8");
  const data = deflateRawSync(raw);
  return { name, method: 8, crc: crc32(raw) >>> 0, csize: data.length, usize: raw.length, data };
};

// ── The zip GitHub's Download ZIP would be for HEAD ──────────────────────────
const PREFIX = "ExSIEM-fixed-main/";
const head = execFileSync("git", ["archive", "--format=zip", `--prefix=${PREFIX}`, "HEAD"], { cwd: ROOT, maxBuffer: 1 << 30 });
const headSha = execFileSync("git", ["rev-parse", "HEAD"], { cwd: ROOT, encoding: "utf8" }).trim();
const parsed = readZip(head);
const original: OutEntry[] = parsed.entries.map((e: any) => ({ name: e.name, method: e.method, crc: e.crc, csize: e.csize, usize: e.usize, data: Buffer.from(head.subarray(e.dataStart, e.dataStart + e.csize)) }));
const rel = (e: OutEntry) => e.name.slice(PREFIX.length);
const rezip = (entries: OutEntry[], opts: { comment?: string; zip64?: boolean } = {}) => writeZip(entries, { comment: parsed.comment, ...opts });
const check = (buf: Buffer, opts: Record<string, unknown> = {}) => checkReleaseZip(buf, { repoDir: ROOT, ...opts });
const text = (r: { failures: string[] }) => r.failures.join("\n");

console.log("\n1. a whole release passes — as git archives it, and as this test's writer re-writes it");
{
  ok(parsed.comment.trim() === headSha, `git archive writes the commit as the zip comment (${parsed.comment.trim().slice(0, 12)})`);
  const r = check(head);
  ok(r.ok, `the zip of HEAD is a whole release${r.ok ? "" : ` — ${text(r)}`}`);
  ok(r.info.some((l: string) => l.startsWith(`compared with commit ${headSha.slice(0, 12)}`)), "…compared file by file with the commit named in its comment");
  const same = rezip(original);
  const r2 = check(same);
  ok(r2.ok, `re-written unchanged by the test's writer, it still passes${r2.ok ? "" : ` — ${text(r2)}`}`);
  const r3 = check(rezip(original, { zip64: true }));
  ok(r3.ok, `in zip64 form (as large-archive tools write it), it still passes${r3.ok ? "" : ` — ${text(r3)}`}`);
  const pkg = original.find((e) => rel(e) === "package.json")!;
  const pkgRaw = entryData(head, parsed.entries.find((e: any) => e.name === pkg.name));
  const stored = original.map((e) => e === pkg ? { ...pkg, method: 0, csize: pkgRaw.length, data: pkgRaw } : e);
  const r4 = check(rezip(stored));
  ok(r4.ok, "a stored (uncompressed) entry is read as well as a deflated one");
}

console.log("\n2. the 2.1399.0 shape: every file from tests/offense-status-on-the-page.test.ts on, in byte order, is gone");
{
  const CUT = "tests/offense-status-on-the-page.test.ts";
  const files = original.filter((e) => !e.name.endsWith("/"));
  const kept = original.filter((e) => e.name.endsWith("/") || Buffer.compare(Buffer.from(rel(e)), Buffer.from(CUT)) < 0);
  const dropped = files.length - kept.filter((e) => !e.name.endsWith("/")).length;
  ok(dropped > 400, `the cut drops ${dropped} of ${files.length} files, as the assessed archive lacked 563 of 2,701`);
  const cut = rezip(kept);
  const r = check(cut);
  ok(!r.ok && r.failures.some((f: string) => f.startsWith(`${dropped} of the commit's`)), `against its commit: "${dropped} of the commit's … files are not in the zip"`);
  ok(r.failures.some((f: string) => f.includes(CUT)), "…naming the first missing file, where the cut is");
  const n = check(cut, { useGit: false });
  ok(!n.ok, "with no clone to compare against, it still fails");
  const sentinel = n.failures.find((f: string) => f.startsWith("files every release holds are missing"));
  ok(!!sentinel && ["tools/db-push.cjs", "tsconfig.json", "vite.config.ts", "uninstall.sh", "tests/smoke.test.ts", "tests/security-regression.test.ts"].every((p) => sentinel.includes(p)),
    `…naming what the assessor found missing: tools/db-push.cjs, tsconfig.json, vite.config.ts, uninstall.sh, both gates${sentinel ? "" : ` (got: ${text(n)})`}`);
  ok(n.failures.some((f: string) => /file\(s\) the release's CI, package scripts or Dockerfiles run are not in the zip/.test(f)),
    "…and the files CI and the package scripts run that are gone");
}

console.log("\n3. one file short, one file changed, one file too many");
{
  const r = check(rezip(original.filter((e) => rel(e) !== "docs/EXNORM.md")));
  ok(!r.ok && r.failures.some((f: string) => f.startsWith("1 of the commit's") && f.includes("docs/EXNORM.md")), "a single document no contract names, missing, is still caught against the commit");
  const install = original.find((e) => rel(e) === "install.sh")!;
  const crlf = entryData(head, parsed.entries.find((e: any) => e.name === install.name)).toString("utf8").replace(/\n/g, "\r\n");
  const changed = rezip(original.map((e) => e === install ? deflated(install.name, crlf) : e));
  const rc = check(changed);
  ok(!rc.ok && rc.failures.some((f: string) => f.includes("differ from the commit") && f.includes("install.sh")), "install.sh checked out with Windows line endings differs from the commit");
  const rn = check(changed, { useGit: false });
  ok(!rn.ok && rn.failures.some((f: string) => f.startsWith("install.sh has Windows line endings")), "…and, with no commit to compare, its CRLF is caught on its own — bash would refuse it");
  const extra = check(rezip([...original, deflated(`${PREFIX}logs/audit-2026-10-26.log`, "{}\n")]));
  ok(!extra.ok && extra.failures.some((f: string) => f.includes("not in the commit") && f.includes("logs/audit-2026-10-26.log")), "a file the commit does not have (a working directory zipped) is caught");
}

console.log("\n4. a file that is not a whole zip");
{
  for (const frac of [0.8, 0.999]) {
    const r = check(head.subarray(0, Math.floor(head.length * frac)));
    ok(!r.ok && /cut off/.test(text(r)), `the first ${Math.round(frac * 1000) / 10}% of the bytes: "${text(r).slice(0, 70)}…"`);
  }
  // A copy that lost a stretch in the middle keeps its end record, which now
  // points past what is left — the shape of a transfer that dropped a block.
  const mid = Math.floor(head.length / 2);
  const holed = Buffer.concat([head.subarray(0, mid), head.subarray(mid + 1_000_000)]);
  const rh = check(holed);
  ok(!rh.ok && /runs past the end of the file — the zip is cut off/.test(text(rh)), `a megabyte missing from the middle: "${text(rh).slice(0, 70)}…"`);
  // A stored entry has no decompressor to trip over — only its CRC-32 says it changed.
  const pkgE = original.find((e) => rel(e) === "package.json")!;
  const pkgBytes = Buffer.from(entryData(head, parsed.entries.find((e: any) => e.name === pkgE.name)));
  pkgBytes[10] ^= 0x01;
  const rs = check(rezip(original.map((e) => e === pkgE ? { ...pkgE, method: 0, csize: pkgBytes.length, data: pkgBytes } : e)), { useGit: false });
  ok(!rs.ok && rs.failures.some((f: string) => f === `${PREFIX}package.json: its contents do not match their CRC-32 — the zip is damaged`), "a flipped byte in a stored (uncompressed) package.json is caught by its CRC-32");
  const pkg = parsed.entries.find((e: any) => e.name === `${PREFIX}package.json`);
  const damaged = Buffer.from(head);
  damaged[pkg.dataStart + 5] ^= 0xff;
  const r = check(damaged);
  ok(!r.ok && r.failures.some((f: string) => f.startsWith(`${PREFIX}package.json:`) && /damaged/.test(f)),
    `a damaged byte inside package.json is caught when its contents are read, naming it${r.ok ? "" : ` (${text(r).slice(0, 90)})`}`);
}

console.log("\n5. names that will not extract on Windows");
{
  ok(windowsNameProblem("docs/aux.md")?.includes("device name") && windowsNameProblem("tests/a:b.test.ts")?.includes("character") && windowsNameProblem("docs/x. ") !== null && windowsNameProblem("tests/ok-name.test.ts") === null,
    "reserved device names, forbidden characters and a trailing dot or space are named; an ordinary name is not");
  const withAux = check(rezip([...original, deflated(`${PREFIX}docs/aux.md`, "x")]), { useGit: false });
  ok(!withAux.ok && withAux.failures.some((f: string) => f.startsWith("docs/aux.md") && f.includes("device name")), "a zip holding docs/aux.md fails, naming it");
  const caseDup = check(rezip([...original, deflated(`${PREFIX}readme.md`, "x")]), { useGit: false });
  ok(!caseDup.ok && caseDup.failures.some((f: string) => f.includes("differ only by case")), "README.md beside readme.md fails: one overwrites the other on Windows and macOS");
}

console.log("\n6. a re-packed zip has no commit on it — say so, and take one");
{
  const bare = rezip(original, { comment: "" });
  const r = check(bare);
  ok(r.ok && r.warnings.some((w: string) => w.includes("names no commit") && w.includes("--commit")), "without a comment it is not compared file by file, and the warning says to pass --commit");
  const rc = check(bare, { commit: "HEAD" });
  ok(rc.ok && rc.info.some((l: string) => l.startsWith("compared with commit")), "with --commit HEAD it is compared, and passes");
}

console.log("\n7. the command line: exit 0 for a whole release, 1 for a cut one, 2 for a usage error");
{
  const dir = mkdtempSync(join(tmpdir(), "exsiem-zipcheck-"));
  try {
    writeFileSync(join(dir, "good.zip"), head);
    const CUT = "tests/offense-status-on-the-page.test.ts";
    writeFileSync(join(dir, "cut.zip"), rezip(original.filter((e) => e.name.endsWith("/") || Buffer.compare(Buffer.from(rel(e)), Buffer.from(CUT)) < 0)));
    const run = (...a: string[]) => spawnSync(process.execPath, [join(ROOT, "tools/check-release-zip.mjs"), ...a], { cwd: ROOT, encoding: "utf8" });
    const g = run(join(dir, "good.zip")), c = run(join(dir, "cut.zip")), u = run();
    ok(g.status === 0 && /^PASS: /m.test(g.stdout), `a whole zip → exit ${g.status}, PASS`);
    ok(c.status === 1 && /^FAIL: /m.test(c.stdout), `the cut zip → exit ${c.status}, FAIL`);
    ok(u.status === 2 && /usage:/.test(u.stderr), `no zip given → exit ${u.status}, usage`);
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

console.log("\n8. one set of rules, wired in");
{
  const gate = readFileSync(join(ROOT, "tests/every-file-ci-and-the-package-scripts-run-is-in-the-tree.test.ts"), "utf8");
  const tool = readFileSync(join(ROOT, "tools/check-release-zip.mjs"), "utf8");
  ok(/from "\.\.\/tools\/lib\/release-tree\.mjs"/.test(gate) && /from "\.\/lib\/release-tree\.mjs"/.test(tool),
    "the checkout gate and the zip check read the same rules (tools/lib/release-tree.mjs)");
  ok(/run: npx tsx tests\/a-cut-off-release-zip-is-caught-before-it-is-sent\.test\.ts/.test(readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8")), "ci.yml runs this gate");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) for (const f of fails) console.log(`  - ${f}`);
process.exit(failed ? 1 : 0);
