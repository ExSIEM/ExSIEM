/** ExSIEM — release regression test. */
/**
 * A deployed Java application's archives are read for the dependencies they
 * carry, so log4j-core-2.14.1.jar on disk is CVE-2021-44228 (Log4Shell) with
 * its fix.
 *
 * The endpoint dependency walk (agent/exsiem-deps.js) read lockfiles only.
 * Maven came only from gradle.lockfile, pom.xml was skipped as unpinned, and no
 * .jar, .war or .ear was ever opened — so a Java application as it is actually
 * deployed (jars in /opt/app/lib, a .war in Tomcat's webapps/, a Spring Boot
 * fat jar) was never inventoried, and the textbook test of a vulnerability
 * scanner reported nothing.
 *
 * Now the walk reads each archive's zip central directory with positioned
 * reads — never the whole file, nothing extracted, nothing executed — and
 * reports every META-INF/maven/<groupId>/<artifactId>/pom.properties as the
 * Maven dependency "groupId:artifactId", in nested archives too (WEB-INF/lib,
 * BOOT-INF/lib, an ear's lib/ and its wars), bounded against zip bombs and
 * skipping what it will not read. A jar without pom.properties is counted and
 * reported as nothing: a file name has no groupId. Each archive is recorded as
 * Maven evidence, so a deleted Java app's findings close.
 *
 * Every archive here is built by this test (stored, deflated, nested, shaded,
 * prefixed, sparse, damaged); nothing is downloaded.
 *
 * Run: npx tsx tests/java-archives-are-read-for-their-dependencies-and-log4shell-is-found.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
// The server section asks a mocked api.osv.dev; the mirror must not answer it from a database.
process.env.OSV_MIRROR_ENABLED = "false";

import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { tmpdir } from "os";
import { createRequire } from "module";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const require = createRequire(import.meta.url);
// The CommonJS module objects the walk itself uses, so the spies below see its calls.
const fs = require("fs");
const zlib = require("zlib");
const read = (p: string) => fs.readFileSync(join(ROOT, p), "utf8") as string;
const deps = require(join(ROOT, "agent/exsiem-deps.js"));
const { runDependencyScan, clearVulnCaches, APP_DEP_ECOSYSTEMS } = await import("../server/vulnScanner");
const { trimAdvisory } = await import("../server/osvMirrorStore");
const { advisoriesAffecting } = await import("../server/osvMirrorLookup");
const { schemeForEcosystem } = await import("../server/osvVersion");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// ───────────────────────── a small zip writer
// A layout is the bytes of an archive as chunks at offsets, so a stored entry
// can hold another archive in place and a large one can be a sparse hole.
type Layout = { size: number; chunks: Array<{ at: number; buf: Buffer }> };
type Entry = {
  name: string;
  data?: Buffer | Layout;     // the entry's content (a Layout: a nested archive)
  hole?: number;              // a stored entry of this many zero bytes, never written
  method?: number;            // 0 stored, 8 deflated (default), anything else as written
  flags?: number;             // general-purpose flags (bit 0: encrypted)
  usize?: number;             // a declared inflated size other than the real one
  raw?: Buffer;               // the compressed bytes as written, instead of deflating `data`
};
type ZipOptions = { prefix?: Buffer; total?: number; zip64Locator?: boolean; cdOffsetDelta?: number };

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
  return t;
})();
const crc32 = (b: Buffer) => { let c = 0xffffffff; for (const x of b) c = CRC_TABLE[(c ^ x) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
const isLayout = (d: unknown): d is Layout => !!d && typeof d === "object" && !Buffer.isBuffer(d) && Array.isArray((d as Layout).chunks);
function flatten(l: Layout): Buffer {
  const out = Buffer.alloc(l.size);
  for (const c of l.chunks) c.buf.copy(out, c.at);
  return out;
}

function zip(entries: Entry[], o: ZipOptions = {}): Layout {
  const chunks: Layout["chunks"] = [];
  const cds: Buffer[] = [];
  const base = o.prefix ? o.prefix.length : 0;   // a launch script in front, offsets NOT adjusted (cat script app.jar)
  if (o.prefix) chunks.push({ at: 0, buf: o.prefix });
  let off = 0;                                   // offset within the archive proper
  for (const e of entries) {
    const method = e.method ?? 8;
    const name = Buffer.from(e.name, "utf8");
    let comp: Buffer | null = null, nested: Layout | null = null, usize: number, csize: number, crc = 0;
    if (e.hole !== undefined) { usize = csize = e.hole; }
    else if (isLayout(e.data) && method === 0) { nested = e.data; usize = csize = e.data.size; }
    else {
      const data = isLayout(e.data) ? flatten(e.data) : (e.data ?? Buffer.alloc(0));
      comp = e.raw ?? (method === 8 ? zlib.deflateRawSync(data) : data);
      usize = data.length; csize = comp.length; crc = crc32(data);
    }
    if (e.usize !== undefined) usize = e.usize;
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(e.flags ?? 0, 6); lh.writeUInt16LE(method, 8);
    lh.writeUInt16LE(0x21, 12); lh.writeUInt32LE(crc, 14); lh.writeUInt32LE(csize, 18); lh.writeUInt32LE(usize, 22);
    lh.writeUInt16LE(name.length, 26); lh.writeUInt16LE(0, 28);
    chunks.push({ at: base + off, buf: Buffer.concat([lh, name]) });
    const dataAt = base + off + 30 + name.length;
    if (comp) chunks.push({ at: dataAt, buf: comp });
    if (nested) for (const c of nested.chunks) chunks.push({ at: dataAt + c.at, buf: c.buf });
    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0); cd.writeUInt16LE(20, 4); cd.writeUInt16LE(20, 6); cd.writeUInt16LE(e.flags ?? 0, 8);
    cd.writeUInt16LE(method, 10); cd.writeUInt16LE(0x21, 14); cd.writeUInt32LE(crc, 16); cd.writeUInt32LE(csize, 20);
    cd.writeUInt32LE(usize, 24); cd.writeUInt16LE(name.length, 28); cd.writeUInt32LE(off, 42);
    cds.push(Buffer.concat([cd, name]));
    off += 30 + name.length + csize;
  }
  const cdBuf = Buffer.concat(cds);
  chunks.push({ at: base + off, buf: cdBuf });
  let tail = base + off + cdBuf.length;
  if (o.zip64Locator) {
    const loc = Buffer.alloc(20); loc.writeUInt32LE(0x07064b50, 0);
    chunks.push({ at: tail, buf: loc }); tail += 20;
  }
  const eocd = Buffer.alloc(22);
  const total = o.total ?? entries.length;
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(total, 8); eocd.writeUInt16LE(total, 10);
  eocd.writeUInt32LE(cdBuf.length, 12); eocd.writeUInt32LE(off + (o.cdOffsetDelta ?? 0), 16);
  chunks.push({ at: tail, buf: eocd });
  return { size: tail + 22, chunks };
}

const pomProps = (g: string, a: string, v: string) =>
  Buffer.from(`#Created by Apache Maven 3.8.1\r\n#Sat Mar 06 22:12:00 UTC 2021\r\nversion=${v}\r\ngroupId=${g}\r\nartifactId=${a}\r\n`);
const pom = (g: string, a: string, v: string, method = 8): Entry => ({ name: `META-INF/maven/${g}/${a}/pom.properties`, data: pomProps(g, a, v), method });
const manifest = (lines: string[]): Entry => ({ name: "META-INF/MANIFEST.MF", data: Buffer.from(["Manifest-Version: 1.0", ...lines, ""].join("\r\n")) });
const cls = (n: string): Entry => ({ name: n, data: Buffer.from(`\xca\xfe\xba\xbe class ${n} `.repeat(40), "latin1") });
const lib = (g: string, a: string, v: string, extra: Entry[] = []) => zip([manifest([`Implementation-Version: ${v}`]), { name: "META-INF/maven/", data: Buffer.alloc(0), method: 0 }, pom(g, a, v), cls(`${a.replace(/-/g, "/")}/Main.class`), ...extra]);
const LOG4J = "org.apache.logging.log4j";

function put(file: string, l: Layout | Buffer) {
  fs.mkdirSync(dirname(file), { recursive: true });
  if (Buffer.isBuffer(l)) { fs.writeFileSync(file, l); return; }
  const fd = fs.openSync(file, "w");
  try { for (const c of l.chunks) fs.writeSync(fd, c.buf, 0, c.buf.length, c.at); fs.ftruncateSync(fd, l.size); } finally { fs.closeSync(fd); }
}

// ───────────────────────── spies on the walk's own fs and zlib calls
const fdPath = new Map<number, string>();
const bytesReadFrom = new Map<string, number>();
const wholeFileReads: string[] = [];
const inflates: Array<{ input: number; maxOutputLength: number | undefined }> = [];
const origOpen = fs.openSync, origRead = fs.readSync, origReadFile = fs.readFileSync, origInflate = zlib.inflateRawSync;
fs.openSync = (p: any, ...rest: any[]) => {
  // A file the OS will not let us open — as Windows answers for a jar a running app holds locked.
  // (The walk opens with numeric flags; this test writes its files with "w".)
  if (String(p).endsWith("locked.jar") && typeof rest[0] === "number") throw Object.assign(new Error("EBUSY: resource busy or locked"), { code: "EBUSY" });
  const fd = origOpen(p, ...rest); fdPath.set(fd, String(p)); return fd;
};
fs.readSync = (fd: number, buf: any, off: any, len: any, pos: any) => {
  const p = fdPath.get(fd);
  if (p) bytesReadFrom.set(p, (bytesReadFrom.get(p) ?? 0) + (typeof len === "number" ? len : 0));
  return origRead(fd, buf, off, len, pos);
};
fs.readFileSync = (p: any, ...rest: any[]) => { if (/\.(jar|war|ear)$/i.test(String(p))) wholeFileReads.push(String(p)); return origReadFile(p, ...rest); };
zlib.inflateRawSync = (b: Buffer, opts?: any) => { inflates.push({ input: b.length, maxOutputLength: opts?.maxOutputLength }); return origInflate(b, opts); };

const has = (list: any[], name: string, version: string) => list.some((d) => d.ecosystem === "Maven" && d.name === name && d.version === version);
const count = (list: any[], name: string, version: string) => list.filter((d) => d.ecosystem === "Maven" && d.name === name && d.version === version).length;
const MiB = 1024 * 1024;

const work = fs.mkdtempSync(join(tmpdir(), "exsiem-jars-"));
try {
  // ───────────────────────── the planted host
  const T = (p: string) => join(work, p);
  // Plain jars as they sit in an app's lib/.
  put(T("opt/app/lib/log4j-core-2.14.1.jar"), lib(LOG4J, "log4j-core", "2.14.1"));
  put(T("opt/legacy/lib/log4j-core-2.12.1.jar"), lib(LOG4J, "log4j-core", "2.12.1"));
  // A shaded jar: three pom.properties, its own and two it folded in.
  put(T("opt/app/lib/uber-1.0.jar"), zip([manifest([]), pom("com.example", "uber", "1.0"), pom("com.google.guava", "guava", "20.0"), pom("commons-collections", "commons-collections", "3.2.1", 0), cls("com/example/Uber.class")]));
  // A war in Tomcat's webapps/: one library deflated, one stored, and the same log4j-core again.
  put(T("var/lib/tomcat9/webapps/shop.war"), zip([
    { name: "WEB-INF/web.xml", data: Buffer.from("<web-app/>") },
    { name: "WEB-INF/lib/log4j-api-2.14.1.jar", data: lib(LOG4J, "log4j-api", "2.14.1"), method: 8 },
    { name: "WEB-INF/lib/jackson-databind-2.9.10.jar", data: lib("com.fasterxml.jackson.core", "jackson-databind", "2.9.10"), method: 0 },
    { name: "WEB-INF/lib/log4j-core-2.14.1.jar", data: lib(LOG4J, "log4j-core", "2.14.1"), method: 8 },
  ]));
  // A Spring Boot fully executable fat jar: a launch script in front, its own
  // pom.properties, BOOT-INF/lib stored (as Boot requires), and a Spring jar
  // built without Maven's descriptor.
  put(T("srv/boot/demo.jar"), zip([
    manifest(["Main-Class: org.springframework.boot.loader.JarLauncher", "Start-Class: com.example.Demo"]),
    pom("com.example", "demo", "1.0.0"),
    cls("BOOT-INF/classes/com/example/Demo.class"),
    { name: "BOOT-INF/lib/log4j-core-2.14.1.jar", data: lib(LOG4J, "log4j-core", "2.14.1"), method: 0 },
    { name: "BOOT-INF/lib/snakeyaml-1.30.jar", data: lib("org.yaml", "snakeyaml", "1.30"), method: 0 },
    { name: "BOOT-INF/lib/spring-core-5.3.17.jar", data: zip([manifest(["Implementation-Title: spring-core", "Implementation-Version: 5.3.17"]), cls("org/springframework/core/SpringVersion.class")]), method: 0 },
  ], { prefix: Buffer.from("#!/bin/bash\n# Spring Boot launch script\nexec java -jar \"$0\" \"$@\"\nexit 0\n") }));
  // An ear: lib/ and a web module whose own WEB-INF/lib holds another jar.
  put(T("opt/ear/app.ear"), zip([
    { name: "META-INF/application.xml", data: Buffer.from("<application/>") },
    { name: "lib/commons-text-1.9.jar", data: lib("org.apache.commons", "commons-text", "1.9") },
    { name: "web.war", data: zip([{ name: "WEB-INF/lib/snakeyaml-1.26.jar", data: lib("org.yaml", "snakeyaml", "1.26") }]) },
  ]));
  // Nesting deeper than the limit: d3 is read, d4 inside it is not.
  const d4 = lib("com.example", "d4", "1.0");
  const d3 = lib("com.example", "d3", "1.0", [{ name: "lib/d4.jar", data: d4 }]);
  put(T("opt/deep/d0.jar"), zip([{ name: "lib/d1.jar", data: zip([{ name: "lib/d2.jar", data: zip([{ name: "lib/d3.jar", data: d3 }]) }]) }]));
  // A jar with no pom.properties — a manifest that names log4j-core, a file name that does too.
  put(T("opt/noid/lib/log4j-core-2.17.0.jar"), zip([manifest(["Implementation-Title: Apache Log4j Core", "Implementation-Vendor-Id: org.apache.logging.log4j",
    "Implementation-Version: 2.17.0", "Bundle-SymbolicName: org.apache.logging.log4j.core", "Bundle-Version: 2.17.0"]), cls("org/apache/logging/log4j/core/Logger.class")]));
  // Damaged and hostile archives, each beside something readable.
  const good = lib("com.example", "after-the-bad-one", "1.0");
  put(T("opt/bad/garbage.jar"), Buffer.from(Array.from({ length: 4096 }, (_, i) => (i * 7919) & 0xff)));
  put(T("opt/bad/empty.jar"), Buffer.alloc(0));
  const whole = flatten(lib("com.example", "cut", "1.0"));
  put(T("opt/bad/cut-short.jar"), whole.subarray(0, whole.length - 30));
  put(T("opt/bad/zip64.jar"), zip([pom("com.example", "zip64-total", "1.0")], { total: 0xffff }));
  put(T("opt/bad/zip64-locator.jar"), zip([pom("com.example", "zip64-locator", "1.0")], { zip64Locator: true }));
  put(T("opt/bad/offsets-out-of-bounds.jar"), zip([pom("com.example", "oob", "1.0")], { cdOffsetDelta: 1_000_000 }));
  put(T("opt/bad/encrypted.jar"), zip([{ ...pom("com.example", "secret", "1.0"), flags: 1 }, pom("com.example", "open", "1.0")]));
  // A real deflate stream followed by 2 MiB the entry also claims as compressed data:
  // reading it would pull the whole claim into memory before the ratio check.
  const padProps = pomProps("com.example", "padded", "1.0");
  put(T("opt/bad/padded.jar"), zip([{ name: "META-INF/maven/com.example/padded/pom.properties", data: padProps, raw: Buffer.concat([zlib.deflateRawSync(padProps), Buffer.alloc(2 * 1024 * 1024)]), method: 8 },
    pom("com.example", "beside-padded", "1.0")]));
  put(T("opt/bad/bzip2.jar"), zip([{ ...pom("com.example", "bzip2", "1.0"), method: 12 }, pom("com.example", "deflated-sibling", "1.0")]));
  const zeros = Buffer.alloc(50 * MiB);
  put(T("opt/bad/bomb.war"), zip([
    { name: "WEB-INF/lib/bomb.jar", data: zeros, method: 8 },     // ~50 KB declared to inflate to 50 MiB
    { name: "WEB-INF/lib/after-bomb.jar", data: lib("com.example", "after-bomb", "1.0") },
  ]));
  const eight = zlib.deflateRawSync(Buffer.alloc(8 * MiB));
  put(T("opt/bad/liar.war"), zip([
    { name: "WEB-INF/lib/liar.jar", raw: eight, data: Buffer.alloc(0), usize: 512 * 1024, method: 8 },   // says 512 KiB, inflates to 8 MiB
    { name: "WEB-INF/lib/after-liar.jar", data: lib("com.example", "after-liar", "1.0") },
  ]));
  put(T("opt/bad/locked.jar"), lib("com.example", "locked", "1.0"));
  put(T("opt/bad/broken-inside.war"), zip([
    { name: "WEB-INF/lib/a-broken.jar", data: Buffer.from("PK\x03\x04 this is not a jar at all"), method: 0 },
    { name: "WEB-INF/lib/b-good.jar", data: good, method: 0 },
  ]));
  // A 200 MiB war (sparse) whose stored nested jar holds 100 MiB more.
  put(T("opt/big/huge.war"), zip([
    { name: "WEB-INF/filler.bin", hole: 200 * MiB, method: 0 },
    { name: "WEB-INF/lib/inside-big.jar", data: zip([{ name: "assets.bin", hole: 100 * MiB, method: 0 }, pom("com.example", "inside-big", "1.0")]), method: 0 },
  ]));
  // Not an application's: a distribution's jar directory, Java download caches, a symlink.
  put(T("usr/share/java/log4j-core.jar"), lib(LOG4J, "log4j-core", "2.14.0"));
  put(T("home/dev/.ivy2/cache/org.apache.logging.log4j/log4j-core/jars/log4j-core-2.13.0.jar"), lib(LOG4J, "log4j-core", "2.13.0"));
  put(T("home/dev/.m2/repository/org/apache/logging/log4j/log4j-core/2.13.1/log4j-core-2.13.1.jar"), lib(LOG4J, "log4j-core", "2.13.1"));
  put(join(work, "elsewhere/log4j-core-2.11.0.jar"), lib(LOG4J, "log4j-core", "2.11.0"));
  fs.symlinkSync(join(work, "elsewhere/log4j-core-2.11.0.jar"), T("opt/app/lib/linked.jar"));

  const roots = ["opt", "srv", "var", "usr", "home"].map(T);
  const walk = (r: string[], extra: any = {}) => { try { return deps.collectDependencies({ roots: r, managedJarDirs: [T("usr/share/java")], timeBudgetMs: 60_000, ...extra }); } catch (e) { return { threw: String(e), dependencies: [], warnings: [], stats: {}, lockfiles: [] }; } };

  // ───────────────────────── 1. the jars, wars, ears and fat jars of a deployed app
  console.log("\n1. a deployed Java app is read: plain, nested, shaded, fat");
  const all = walk(roots);
  const D = all.dependencies;
  const W: string[] = all.warnings;
  ok(!all.threw && all.truncated === false, `the walk over the whole planted host finishes and does not throw (${all.threw ?? `truncated=${all.truncated}`})`);
  ok(has(D, `${LOG4J}:log4j-core`, "2.14.1") && has(D, `${LOG4J}:log4j-core`, "2.12.1"),
    "log4j-core-2.14.1.jar and log4j-core-2.12.1.jar are org.apache.logging.log4j:log4j-core 2.14.1 and 2.12.1 — OSV's Maven name, from pom.properties");
  ok(count(D, `${LOG4J}:log4j-core`, "2.14.1") === 1, `…the same log4j-core in a jar, a war and a fat jar is one dependency (${count(D, `${LOG4J}:log4j-core`, "2.14.1")})`);
  ok(D.every((d: any) => d.ecosystem === "Maven" && /^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$/.test(d.name)), "every one is a Maven groupId:artifactId");
  ok(has(D, `${LOG4J}:log4j-api`, "2.14.1") && has(D, "com.fasterxml.jackson.core:jackson-databind", "2.9.10"),
    "a war's WEB-INF/lib is read: a deflated nested jar (log4j-api) and a stored one (jackson-databind)");
  for (const [g, a, v] of [["com.example", "uber", "1.0"], ["com.google.guava", "guava", "20.0"], ["commons-collections", "commons-collections", "3.2.1"]]) {
    ok(has(D, `${g}:${a}`, v), `a shaded jar reports every pom.properties it carries: ${g}:${a} ${v}`);
  }
  ok(has(D, "org.apache.commons:commons-text", "1.9") && has(D, "org.yaml:snakeyaml", "1.26"), "an ear: its lib/ jar, and the jar in its web module's WEB-INF/lib (two levels down)");
  ok(has(D, "com.example:d3", "1.0") && !has(D, "com.example:d4", "1.0") && W.some((w) => /d4\.jar: nested more than 3 archives deep/.test(w)),
    "nesting is depth-limited: an archive three levels down is read, the one inside it is skipped with a warning");
  ok(!D.some((d: any) => d.version === "2.17.0") && !D.some((d: any) => /(^|:)log4j-core$/.test(d.name) && !d.name.startsWith(`${LOG4J}:`)) && !D.some((d: any) => /spring/i.test(d.name)),
    "a jar without pom.properties is reported as NOTHING — not from its file name (log4j-core-2.17.0.jar), not from its manifest (Implementation-Vendor-Id, Bundle-SymbolicName), not spring-core");
  ok(all.stats.archivesUnidentified === 2 && W.some((w) => /not identified.*log4j-core-2\.17\.0\.jar$/.test(w)) && W.some((w) => /not identified.*spring-core-5\.3\.17\.jar$/.test(w)),
    `…and counted as unidentified, by name, in the walk's stats and warnings (${all.stats.archivesUnidentified})`);

  // Each container on its own: the jar, the war's nested entry, the fat jar.
  const only = (p: string) => walk([T(p)]).dependencies;
  ok(has(only("opt/app"), `${LOG4J}:log4j-core`, "2.14.1"), "on its own, opt/app/lib/log4j-core-2.14.1.jar is log4j-core 2.14.1");
  ok(has(only("var/lib/tomcat9"), `${LOG4J}:log4j-core`, "2.14.1"), "…the war alone: its WEB-INF/lib/log4j-core-2.14.1.jar");
  const boot = only("srv/boot");
  ok(has(boot, `${LOG4J}:log4j-core`, "2.14.1") && has(boot, "org.yaml:snakeyaml", "1.30") && has(boot, "com.example:demo", "1.0.0"),
    "…the fat jar alone: BOOT-INF/lib (stored) and the app's own coordinates, read past the launch script in front of the archive");

  // ───────────────────────── 2. damaged and hostile archives are skipped, never thrown
  console.log("\n2. damaged, encrypted, zip64 and zip-bomb archives are skipped with a warning");
  // The reason only — the text after "<file>: " — so a file NAMED zip64.jar cannot satisfy /zip64/.
  const warned = (file: string, why: RegExp) => W.some((w) => { const i = w.indexOf(`${file}: `); return i >= 0 && why.test(w.slice(i + file.length + 2)); });
  ok(!W.some((w) => /^root .* failed/.test(w)), `no archive threw into the walk (no "root … failed": ${W.filter((w) => /^root /.test(w)).join("; ") || "none"})`);
  ok(warned("locked.jar", /^EBUSY/) && all.lockfiles.some((l: any) => l.path === T("opt/bad/locked.jar")),
    "an archive the OS will not open (EBUSY) is skipped by name and still recorded as on disk");
  ok(warned("garbage.jar", /^not a zip archive/) && warned("empty.jar", /^too small/) && warned("cut-short.jar", /^(not a zip archive|a damaged)/),
    "garbage, an empty file and a truncated archive: skipped, each named");
  ok(warned("zip64.jar", /^a zip64 archive/) && warned("zip64-locator.jar", /^a zip64 archive/) && !has(D, "com.example:zip64-total", "1.0") && !has(D, "com.example:zip64-locator", "1.0"),
    "zip64 (0xFFFF in the end record, or a zip64 locator before it): skipped as zip64, not misread");
  ok(warned("offsets-out-of-bounds.jar", /out of bounds/), "a central directory whose offsets point outside the file: skipped");
  ok(warned("encrypted.jar!/META-INF/maven/com.example/secret/pom.properties", /^encrypted/) && !has(D, "com.example:secret", "1.0") && has(D, "com.example:open", "1.0"),
    "an encrypted entry is not read; the archive's other pom.properties still is");
  ok(warned("bzip2.jar!/META-INF/maven/com.example/bzip2/pom.properties", /^compression method 12/) && has(D, "com.example:deflated-sibling", "1.0"),
    "an unsupported compression method: that entry skipped, the rest read");
  ok(warned("padded.jar!/META-INF/maven/com.example/padded/pom.properties", /compressed bytes declared for \d+ inflated — not read/) && !has(D, "com.example:padded", "1.0") && has(D, "com.example:beside-padded", "1.0"),
    "an entry declaring far more compressed bytes than it inflates to is refused unread (it would be read into memory whole), and its neighbour still read");
  ok(warned("bomb.war!/WEB-INF/lib/bomb.jar", /^a compression ratio over 100:1/) && has(D, "com.example:after-bomb", "1.0"),
    "a zip bomb (50 MiB of zeros in ~50 KB) is refused by its ratio before it is inflated; the next jar in the war is read");
  ok(!inflates.some((c) => (c.maxOutputLength ?? Infinity) >= 50 * MiB), "…nothing was ever inflated toward 50 MiB");
  ok(warned("liar.war!/WEB-INF/lib/liar.jar", /^it inflates past its declared 524288 bytes/) && has(D, "com.example:after-liar", "1.0"),
    "an entry that inflates past the size its header declares is stopped there, not inflated to its 8 MiB");
  ok(inflates.length > 0 && inflates.every((c) => typeof c.maxOutputLength === "number" && c.maxOutputLength <= deps.ARCHIVE_LIMITS.maxNestedBytes),
    `every inflate the walk made was capped (${inflates.length} calls, largest cap ${Math.max(...inflates.map((c) => c.maxOutputLength ?? Infinity))})`);
  ok(warned("broken-inside.war!/WEB-INF/lib/a-broken.jar", /^(not a zip archive|too small|a damaged)/) && has(D, "com.example:after-the-bad-one", "1.0"),
    "a damaged jar inside a war is skipped and the jar after it in the same war is still read");
  // garbage, empty, cut-short, zip64 ×2, out-of-bounds, locked; bomb.jar, liar.jar, a-broken.jar, d4.jar.
  ok(all.stats.archivesSkipped === 11, `every skipped archive is counted (${all.stats.archivesSkipped}; an entry skipped inside a readable one is a warning)`);

  // ───────────────────────── 3. never the whole file
  console.log("\n3. an archive is read by its directory, never whole");
  const huge = T("opt/big/huge.war");
  ok(has(D, "com.example:inside-big", "1.0"), "a 200 MiB war's stored nested jar (itself 100 MiB) is read");
  ok((bytesReadFrom.get(huge) ?? Infinity) < 1 * MiB, `…by reading ${bytesReadFrom.get(huge)} bytes of its ${fs.statSync(huge).size} (the tail, the directories, two headers, one pom.properties)`);
  ok(wholeFileReads.length === 0, `no archive was read whole (readFileSync on ${wholeFileReads.length})`);

  // ───────────────────────── 4. what is not an application's
  console.log("\n4. a distribution's jars, download caches and symlinks are not read");
  ok(!has(D, `${LOG4J}:log4j-core`, "2.14.0") && all.stats.archivesNotOpened >= 1, "a jar in a distribution's jar directory (/usr/share/java) is not opened: the OS-package scan covers it");
  ok(!has(D, `${LOG4J}:log4j-core`, "2.13.0") && !has(D, `${LOG4J}:log4j-core`, "2.13.1"), "jars in the Ivy and Maven download caches (.ivy2, .m2) are not read");
  ok(!has(D, `${LOG4J}:log4j-core`, "2.11.0"), "a symlinked jar is not followed");
  const L = deps.PACKAGE_MANAGED_JAR_DIRS as string[];
  ok(["/usr/share/java", "/usr/lib/jvm", "/opt/homebrew/Cellar", "/usr/local/Cellar"].every((d) => L.includes(d)),
    "the default list names /usr/share/java, the JDKs' /usr/lib/jvm and Homebrew's Cellar");
  ok(!deps.archivesReadableIn("/usr/share/java") && !deps.archivesReadableIn("/usr/share/java/log4j") && !deps.archivesReadableIn("/opt/homebrew/Cellar/maven/3.9.9/libexec/lib")
    && !deps.archivesReadableIn("/home/u/.ivy2/cache/x/jars") && !deps.archivesReadableIn("/home/u/.gradle/caches/modules-2")
    && deps.archivesReadableIn("/opt/app/lib") && deps.archivesReadableIn("/usr/local/tomcat/webapps/ROOT/WEB-INF/lib") && deps.archivesReadableIn("/usr/share/javascript-app"),
    "archivesReadableIn: package-manager and cache trees no, an app's lib yes (and /usr/share/javascript-app is not /usr/share/java)");
  const linux = deps.defaultRoots("linux", () => ["tomcat9", "tomcat10", "tomcats", "jetty9", "tomcat-native", "mysql", "dpkg"]);
  // The app roots, then the servlet containers' (the installed-package roots of
  // "Installed trees" follow them; they are checked by their own gate).
  ok(JSON.stringify(linux.slice(0, 8)) === JSON.stringify(["/var/www", "/opt", "/srv", "/home", "/var/lib/jetty9", "/var/lib/tomcat10", "/var/lib/tomcat9", "/var/lib/tomcats"])
    && linux.filter((r: string) => r.startsWith("/var/lib/")).length === 4,
    `Linux default roots add the packaged servlet containers' /var/lib/tomcat* and /var/lib/jetty* (${JSON.stringify(linux)})`);
  // A root under /usr is only ever an installed-package tree (site-packages,
  // dist-packages, node_modules), which its own reader takes whole — never /usr
  // itself, and no root is, or is inside, a distribution's jar directory (a
  // root that CONTAINS one, like /opt, is walked with that directory skipped).
  const usrRootsAreTrees = (roots: string[]) => roots.filter((r) => r === "/usr" || r.startsWith("/usr/")).every((r) => /(?:site|dist)-packages$|\/node_modules$/.test(r));
  const inManagedJars = (roots: string[]) => roots.some((r) => L.some((d: string) => r === d || r.startsWith(d + "/")));
  ok(usrRootsAreTrees(linux) && usrRootsAreTrees(deps.defaultRoots("darwin")) && !inManagedJars(linux) && !inManagedJars(deps.defaultRoots("darwin"))
    && !deps.defaultRoots("win32", () => []).some((r: string) => /\\Windows/i.test(r)), "…and no default root is /usr, or is inside a distribution's jar directory (/usr/share/java, /usr/lib/jvm, Homebrew's Cellar)");
  ok(deps.defaultRoots("win32", () => []).includes("C:\\Program Files\\Apache Software Foundation")
    && !deps.defaultRoots("linux", () => { throw new Error("EACCES"); }).some((r: string) => r.startsWith("/var/lib/")),
    "Windows adds Tomcat's installer directory; an unreadable /var/lib adds nothing and does not throw");

  // ───────────────────────── 5. bounds and budgets
  console.log("\n5. the walk's budgets hold inside archives");
  const few = walk([T("opt")], { archiveLimits: { maxArchives: 3 } });
  ok(few.truncated === true && few.warnings.some((w: string) => /stopped at 3 Java archives/.test(w)), "the per-walk archive budget stops the walk and marks it truncated (so nothing is resolved from it)");
  const tiny = walk([T("var/lib/tomcat9")], { archiveLimits: { maxInflateBytes: 1000 } });
  ok(tiny.truncated === true && tiny.warnings.some((w: string) => /bytes inflated from Java archives/.test(w)), "the per-walk inflate budget does the same");
  // A clock that runs out the moment the war is first read: only the archive
  // reader's own checks can stop the walk before the war's nested jars.
  let inWar = false;
  const spied = fs.readSync;
  fs.readSync = (...a: any[]) => { inWar = true; return spied(...a); };
  let timed: any;
  try { timed = walk([T("var/lib/tomcat9")], { timeBudgetMs: 1000, now: () => (inWar ? 10_000 : 0) }); } finally { fs.readSync = spied; }
  ok(timed.truncated === true && timed.warnings.includes("dependency walk hit time budget") && !has(timed.dependencies, `${LOG4J}:log4j-api`, "2.14.1"),
    "the clock is checked between a war's nested jars: out of time inside the war, the walk stops there, truncated");
  const pomBudget = walk([T("opt/app/lib")], { archiveLimits: { maxInflateBytes: 150 } });
  ok(pomBudget.truncated === true && pomBudget.warnings.some((w: string) => /stopped at 150 bytes inflated/.test(w)),
    "pom.properties count toward the inflate budget too (an archive can list thousands over the same bytes)");
  // Exactly at the cap: three pom.properties fill it, and the jar nested after them is not read —
  // in the last directory of the walk, so only the archive reader can say the walk was cut short.
  put(T("cap/only/full.jar"), zip([pom("com.example", "c1", "1.0"), pom("com.example", "c2", "1.0"), pom("com.example", "c3", "1.0"),
    { name: "lib/after-cap.jar", data: lib("com.example", "after-cap", "1.0") }]));
  const exact = walk([T("cap")], { maxDeps: 3 });
  ok(exact.dependencies.length === 3 && exact.truncated === true, `a walk that stops reading archives at exactly the dependency cap is truncated (truncated=${exact.truncated})`);
  const capped = walk([T("opt/app/lib")], { maxDeps: 2 });
  ok(capped.truncated === true && capped.dependencies.length === 2, `the dependency cap holds for an archive's pom.properties (${capped.dependencies.length})`);
  const small = walk([T("var/lib/tomcat9")], { archiveLimits: { maxNestedBytes: 100 } });
  ok(small.truncated === false && small.warnings.some((w: string) => /log4j-api-2\.14\.1\.jar: \d+ bytes inflated \(the limit is 100\)/.test(w))
    && !has(small.dependencies, `${LOG4J}:log4j-api`, "2.14.1")
    && has(small.dependencies, "com.fasterxml.jackson.core:jackson-databind", "2.9.10"),
    "a deflated nested jar over the in-memory limit is skipped with a warning; a stored one is read in place regardless");
  const entries = walk([T("opt/app/lib")], { archiveLimits: { maxEntries: 2 } });
  ok(entries.warnings.some((w: string) => /uber-1\.0\.jar: \d+ entries \(the limit is 2\)/.test(w)) && !has(entries.dependencies, "com.google.guava:guava", "20.0"), "an archive with more entries than the limit is skipped");

  // ───────────────────────── 6. pom.properties as java.util.Properties writes it
  console.log("\n6. pom.properties");
  const pp = deps.parsePomProperties;
  ok(JSON.stringify(pp("#x\nversion=2.14.1\ngroupId=org.apache.logging.log4j\nartifactId=log4j-core\n", "")) === JSON.stringify({ name: `${LOG4J}:log4j-core`, version: "2.14.1", ecosystem: "Maven" }),
    "groupId, artifactId and version, after comments");
  ok(pp("groupId : g.x\r\nartifactId: a\r\nversion 1.0\r\n", "")?.name === "g.x:a" && pp("version=1.0", "META-INF/maven/org.x/y/pom.properties")?.name === "org.x:y",
    "key: value, key value, CRLF; coordinates from the entry's own path when the file omits them");
  ok(pp("groupId=g\nartifactId=a\nversion=${project.version}\n", "") === null && pp("groupId=g\nartifactId=a\n", "") === null && pp("groupId=g h\nartifactId=a\nversion=1\n", "") === null,
    "an unresolved, missing or junk version or coordinate is nothing");

  // ───────────────────────── 7. a removed Java app
  console.log("\n7. every archive is evidence: a deleted Java app's findings close");
  const top = all.lockfiles.filter((l: any) => l.ecosystem === "Maven").map((l: any) => l.path);
  for (const f of ["opt/app/lib/log4j-core-2.14.1.jar", "var/lib/tomcat9/webapps/shop.war", "srv/boot/demo.jar", "opt/bad/garbage.jar", "opt/noid/lib/log4j-core-2.17.0.jar"]) {
    ok(top.includes(T(f)), `recorded as Maven evidence: ${f}${f.includes("garbage") ? " (unreadable, still on disk)" : ""}`);
  }
  ok(!top.some((p: string) => p.includes("!/")) && !top.includes(T("usr/share/java/log4j-core.jar")), "…never a nested path (it has no file to look up) or a jar the walk did not open");
  const rm = fs.mkdtempSync(join(tmpdir(), "exsiem-jars-rm-"));
  try {
    put(join(rm, "javaapp/lib/log4j-core-2.14.1.jar"), lib(LOG4J, "log4j-core", "2.14.1"));
    put(join(rm, "tomcat/webapps/shop.war"), zip([{ name: "WEB-INF/lib/x.jar", data: lib(LOG4J, "log4j-api", "2.14.1") }]));
    const state = join(rm, "agent-deps-state.json");
    const first = deps.collectDependencies({ roots: [rm] });
    ok(deps.writeDepsState(state, first.lockfiles) && deps.readDepsState(state).filter((l: any) => l.ecosystem === "Maven").length === 2, "a finished walk's two archives are saved as Maven evidence");
    fs.rmSync(join(rm, "javaapp"), { recursive: true, force: true });
    const second = deps.collectDependencies({ roots: [rm] });
    ok(deps.removedEcosystems(deps.readDepsState(state), second.lockfiles).length === 0, "one of two Java apps deleted: Maven is not removed (the war is still there)");
    fs.rmSync(join(rm, "tomcat"), { recursive: true, force: true });
    const third = deps.collectDependencies({ roots: [rm] });
    const removed = deps.removedEcosystems(deps.readDepsState(state), third.lockfiles);
    ok(removed.length === 1 && removed[0].ecosystem === "Maven" && removed[0].lockfiles.length === 2,
      `both deleted: Maven removed, naming the two archives that are gone (${JSON.stringify(removed)})`);
    put(join(rm, "tomcat/webapps/broken.war"), Buffer.from("not a zip"));
    const fourth = deps.collectDependencies({ roots: [rm] });
    ok(deps.removedEcosystems(deps.readDepsState(state), fourth.lockfiles).length === 0, "an unreadable archive still on disk keeps Maven present: nothing removed");
  } finally {
    fs.rmSync(rm, { recursive: true, force: true });
  }

  // ───────────────────────── 8. the server: Log4Shell, with the fix in the installed line
  console.log("\n8. the server names Log4Shell and the fix in each host's own release line");
  const RECORDS: Record<string, any> = JSON.parse(read("tests/fixtures/osv-app-records.json")).records;
  const LOG4SHELL = RECORDS["GHSA-jfh8-c2jp-5v3q"];
  ok(APP_DEP_ECOSYSTEMS.has("Maven"), "Maven is a dependency ecosystem the server assesses");
  const rows = trimAdvisory(LOG4SHELL, ["Maven"], "Maven")!.affected.map((e: any) => ({ archive: "Maven", advisoryId: LOG4SHELL.id, ecosystem: e.ecosystem, packageName: e.packageName, ranges: e.ranges, versions: e.versions }));
  const mirrorHits = (v: string) => advisoriesAffecting(schemeForEcosystem("Maven")!, "Maven", { name: `${LOG4J}:log4j-core`, version: v }, rows as any).length;
  ok(mirrorHits("2.14.1") === 1 && mirrorHits("2.12.1") === 1 && mirrorHits("2.15.0") === 0 && mirrorHits("2.12.2") === 0,
    "the mirror, under the walk's own name: 2.14.1 and 2.12.1 affected by GHSA-jfh8-c2jp-5v3q, 2.15.0 and 2.12.2 not");
  const asked: any[] = [];
  const osv = async (url: string, init?: any) => {
    const json = (b: any) => ({ ok: true, status: 200, json: async () => b });
    if (url.endsWith("/v1/querybatch")) {
      const q = JSON.parse(init.body).queries;
      asked.push(...q);
      return json({ results: q.map((x: any) => (x.package.ecosystem === "Maven" && x.package.name === `${LOG4J}:log4j-core` ? { vulns: [{ id: LOG4SHELL.id, modified: LOG4SHELL.modified }] } : {})) });
    }
    if (url.endsWith(`/v1/vulns/${LOG4SHELL.id}`)) return json(LOG4SHELL);
    return { ok: false, status: 404, json: async () => ({}) };
  };
  const scan = async (host: string, list: any[]) => {
    clearVulnCaches();
    const found: any[] = [];
    const store = {
      async getVulnerabilityFindings() { return [] as any; },
      async createVulnerabilityFinding(d: any) { found.push(d); return d; },
      async updateVulnerabilityFinding(_id: string, d: any) { return d; },
      async createAlert(a: any) { return a; },
    };
    await runDependencyScan({ tenantId: "t", hostname: host, dependencies: list, walkComplete: true }, store as any, osv as any);
    return found.filter((f) => f.packageName === `${LOG4J}:log4j-core`);
  };
  const a = await scan("java-a", only("opt/app"));
  ok(a.length === 1 && a[0].vulnId === "GHSA-jfh8-c2jp-5v3q" && a[0].cveIds.includes("CVE-2021-44228") && a[0].packageVersion === "2.14.1" && a[0].fixedIn === "2.15.0",
    `the walk's log4j-core-2.14.1.jar → CVE-2021-44228 (Log4Shell), fix 2.15.0 (${JSON.stringify(a.map((f) => [f.vulnId, f.cveIds, f.packageVersion, f.fixedIn]))})`);
  ok(asked.some((q) => q.package.ecosystem === "Maven" && q.package.name === `${LOG4J}:log4j-core` && q.version === "2.14.1"), "…asked of OSV as Maven org.apache.logging.log4j:log4j-core 2.14.1");
  const b = await scan("java-b", only("opt/legacy"));
  ok(b.length === 1 && b[0].fixedIn === "2.12.2", `a 2.12.1 host is told 2.12.2 — the fix in its own 2.x line, not 2.15.0 (${b[0]?.fixedIn})`);
  const c = await scan("java-c", only("var/lib/tomcat9"));
  ok(c.length === 1 && c[0].fixedIn === "2.15.0" && c[0].cveIds.includes("CVE-2021-44228"), "the war's nested log4j-core is the same finding, from the war alone");
} finally {
  fs.openSync = origOpen; fs.readSync = origRead; fs.readFileSync = origReadFile; zlib.inflateRawSync = origInflate;
  fs.rmSync(work, { recursive: true, force: true });
}

// ───────────────────────── 9. the agent, docs and CI
console.log("\n9. the agent reports the counts; docs and CI");
{
  const agent = read("agent/exsiem-agent.js");
  ok(/javaArchivesUnidentified: depResult\.stats && depResult\.stats\.archivesUnidentified/.test(agent), "the agent's inventory event carries how many archives it read and could not identify");
  const flat = (p: string) => read(p).replace(/\s+/g, " ");
  ok(/opens each \.jar, \.war and \.ear[\s\S]{0,200}pom\.properties[\s\S]{0,200}Log4Shell \(CVE-2021-44228\) with its fix/i.test(flat("README.md")),
    "README: Java archives are read for their pom.properties, and Log4Shell is found");
  const ar = flat("agent/README.md");
  ok(/#### Java archives \(\.jar, \.war, \.ear\)/.test(read("agent/README.md")) && /WEB-INF\/lib/.test(ar) && /BOOT-INF\/lib/.test(ar) && /zip64/.test(ar)
    && /not identified/i.test(ar) && /\/usr\/share\/java/.test(ar) && /never read whole/i.test(ar),
    "agent/README.md: what is read, the bounds, what is not identified and what is not opened");
  ok(/npx tsx tests\/java-archives-are-read-for-their-dependencies-and-log4shell-is-found\.test\.ts/.test(read(".github/workflows/ci.yml")), "ci.yml runs this gate");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { for (const f of fails) console.log(`  - ${f}`); }
process.exit(failed > 0 ? 1 : 0);
