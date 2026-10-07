/**
 * The mirror's ZIP reader refuses what it should and reads what writers emit.
 *
 * WHY THIS IS A GATE. server/lib/zipArchive.ts opens archives an operator carried
 * across an air gap and archives downloaded from a bucket: untrusted input that
 * the mirror then parses record by record. Its job is to give back exactly the
 * bytes that were archived or to say it cannot — never half a record, never an
 * allocation sized by a header that lies. It was also measured on the real
 * archives (Alpine, AlmaLinux, Rocky, Red Hat, SUSE, Debian and Ubuntu — 7.8 GB
 * expanded for Ubuntu alone, every entry's CRC-32 verified, peak RSS 156 MB), but
 * that run needs a gigabyte of downloads and cannot live in CI. What lives here is
 * the behaviour that run depends on:
 *
 *   1. a real writer's output (Python's zipfile in streaming mode: data
 *      descriptors and zip64 local extras, which fflate's incremental unzip cannot
 *      read) round-trips through the central directory;
 *   2. stored and deflated entries, nested names, a trailing archive comment;
 *   3. ZIP64 central-directory extras and a ZIP64 end record (built by hand, since
 *      no fixture can be 4 GB);
 *   4. a flipped data byte fails its CRC-32; a header that understates the size is
 *      stopped by the inflate ceiling instead of allocating; an entry over the cap
 *      is refused before any bytes are read;
 *   5. encrypted entries, unknown compression methods, a truncated file, a file
 *      with no end record, a directory that runs past the file, and more entries
 *      than the limit all raise ZipFormatError.
 *
 * Run: npx tsx tests/zip-archive-reader.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { crc32, deflateRawSync } from "node:zlib";
import { openZip, ZipFormatError } from "../server/lib/zipArchive";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const here = dirname(fileURLToPath(import.meta.url));
const work = mkdtempSync(join(tmpdir(), "zip-reader-test-"));
let seq = 0;
function put(bytes: Buffer): string {
  const p = join(work, `a${seq++}.zip`);
  writeFileSync(p, bytes);
  return p;
}

interface Spec { name: string; data: Buffer; stored?: boolean; flags?: number; method?: number; zip64Central?: boolean; lieSize?: number }
interface BuildOptions { comment?: string; zip64End?: boolean }

/** A minimal zip writer: local headers, central directory, end record(s). */
function build(specs: Spec[], opts: BuildOptions = {}): Buffer {
  const parts: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const s of specs) {
    const stored = s.stored === true;
    const body = stored ? s.data : deflateRawSync(s.data);
    const method = s.method ?? (stored ? 0 : 8);
    const name = Buffer.from(s.name, "utf8");
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(s.flags ?? 0, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc32(s.data) >>> 0, 14);
    local.writeUInt32LE(body.length, 18);
    local.writeUInt32LE(s.data.length, 22);
    local.writeUInt16LE(name.length, 26);
    const localBlock = Buffer.concat([local, name]);
    parts.push(localBlock, body);

    const declaredSize = s.lieSize ?? s.data.length;
    let extra = Buffer.alloc(0);
    let csize = body.length, usize = declaredSize, off = offset;
    if (s.zip64Central) {
      extra = Buffer.alloc(4 + 24);
      extra.writeUInt16LE(0x0001, 0);
      extra.writeUInt16LE(24, 2);
      extra.writeBigUInt64LE(BigInt(declaredSize), 4);
      extra.writeBigUInt64LE(BigInt(body.length), 12);
      extra.writeBigUInt64LE(BigInt(offset), 20);
      csize = 0xffffffff; usize = 0xffffffff; off = 0xffffffff;
    }
    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0);
    c.writeUInt16LE(20, 4);
    c.writeUInt16LE(20, 6);
    c.writeUInt16LE(s.flags ?? 0, 8);
    c.writeUInt16LE(method, 10);
    c.writeUInt32LE(crc32(s.data) >>> 0, 16);
    c.writeUInt32LE(csize, 20);
    c.writeUInt32LE(usize, 24);
    c.writeUInt16LE(name.length, 28);
    c.writeUInt16LE(extra.length, 30);
    c.writeUInt32LE(off, 42);
    central.push(Buffer.concat([c, name, extra]));
    offset += localBlock.length + body.length;
  }
  const dir = Buffer.concat(central);
  const comment = Buffer.from(opts.comment ?? "", "utf8");
  const tail: Buffer[] = [];
  if (opts.zip64End) {
    const rec = Buffer.alloc(56);
    rec.writeUInt32LE(0x06064b50, 0);
    rec.writeBigUInt64LE(44n, 4);
    rec.writeBigUInt64LE(BigInt(specs.length), 24);
    rec.writeBigUInt64LE(BigInt(specs.length), 32);
    rec.writeBigUInt64LE(BigInt(dir.length), 40);
    rec.writeBigUInt64LE(BigInt(offset), 48);
    const loc = Buffer.alloc(20);
    loc.writeUInt32LE(0x07064b50, 0);
    loc.writeBigUInt64LE(BigInt(offset + dir.length), 8);
    loc.writeUInt32LE(1, 16);
    tail.push(rec, loc);
  }
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(opts.zip64End ? 0xffff : specs.length, 8);
  eocd.writeUInt16LE(opts.zip64End ? 0xffff : specs.length, 10);
  eocd.writeUInt32LE(opts.zip64End ? 0xffffffff : dir.length, 12);
  eocd.writeUInt32LE(opts.zip64End ? 0xffffffff : offset, 16);
  eocd.writeUInt16LE(comment.length, 20);
  return Buffer.concat([...parts, dir, ...tail, eocd, comment]);
}

async function rejects(p: Promise<unknown>): Promise<Error | null> {
  try { await p; return null; } catch (e) { return e as Error; }
}

const json = (id: string) => Buffer.from(JSON.stringify({ id, modified: "2026-10-01T00:00:00Z", pad: "x".repeat(300) }));

async function main(): Promise<void> {
  // 1. A real writer's output.
  console.log("1. a streaming writer's archive (data descriptors, zip64 local extras)");
  {
    const z = await openZip(join(here, "fixtures", "osv-mirror", "descriptor-zip64.zip"));
    ok(z.entries.length === 2, "both entries are listed from the central directory");
    const first = JSON.parse((await z.read(z.entries[0])).toString("utf8"));
    const second = JSON.parse((await z.read(z.entries[1])).toString("utf8"));
    ok(first.id === "DEBIAN-CVE-2099-0001" && second.id === "DEBIAN-CVE-2099-0002", "both entries inflate to the records that were archived");
    await z.close();
  }

  // 2. Methods, names, comment.
  console.log("2. stored and deflated entries, nested names, an archive comment");
  {
    const a = json("A"), b = json("B");
    const z = await openZip(put(build([{ name: "Ubuntu/a.json", data: a }, { name: "Ubuntu/deep/b.json", data: b, stored: true }], { comment: "built by a test" })));
    ok(z.entries.map((e) => e.name).join(",") === "Ubuntu/a.json,Ubuntu/deep/b.json", "names come back as written");
    ok((await z.read(z.entries[0])).equals(a), "a deflated entry returns the exact bytes");
    ok((await z.read(z.entries[1])).equals(b), "a stored entry returns the exact bytes");
    await z.close();
  }

  // 3. ZIP64.
  console.log("3. zip64 central-directory extras and end record");
  {
    const a = json("Z");
    const z = await openZip(put(build([{ name: "z.json", data: a, zip64Central: true }], { zip64End: true })));
    ok(z.entries.length === 1 && z.entries[0].size === a.length, "sizes and offset come from the zip64 extra when the 32-bit fields overflow");
    ok((await z.read(z.entries[0])).equals(a), "an entry located through the zip64 records reads back exactly");
    await z.close();
  }

  // 4. Lies and damage.
  console.log("4. corrupted and lying archives");
  {
    const a = json("C");
    const bytes = build([{ name: "c.json", data: a, stored: true }]);
    const at = bytes.indexOf(a);
    const flipped = Buffer.from(bytes);
    flipped[at + 10] ^= 0xff;
    const z1 = await openZip(put(flipped));
    const e1 = await rejects(z1.read(z1.entries[0]));
    ok(e1 instanceof ZipFormatError && /CRC-32/.test(e1.message), "a flipped data byte fails its CRC-32");
    await z1.close();

    const big = Buffer.from("A".repeat(200_000));
    const z2 = await openZip(put(build([{ name: "bomb.json", data: big, lieSize: 100 }])));
    const e2 = await rejects(z2.read(z2.entries[0]));
    ok(e2 instanceof ZipFormatError && /does not inflate/.test(e2.message), "a header that understates the size is stopped at the inflate ceiling, not allocated");
    await z2.close();

    const z3 = await openZip(put(build([{ name: "huge.json", data: big }])), { maxEntryBytes: 1_000 });
    const e3 = await rejects(z3.read(z3.entries[0]));
    ok(e3 instanceof ZipFormatError && /limit/.test(e3.message), "an entry over the per-entry cap is refused before it is read");
    await z3.close();
  }

  // 5. Refusals.
  console.log("5. what is refused");
  {
    const a = json("R");
    ok((await rejects(openZip(put(build([{ name: "e.json", data: a, flags: 0x1 }]))))) instanceof ZipFormatError, "an encrypted entry is refused");
    ok((await rejects(openZip(put(build([{ name: "m.json", data: a, method: 12 }]))))) instanceof ZipFormatError, "an unsupported compression method is refused");
    const whole = build([{ name: "t.json", data: a }]);
    ok((await rejects(openZip(put(whole.subarray(0, whole.length - 30))))) instanceof ZipFormatError, "a truncated file (end record gone) is refused");
    ok((await rejects(openZip(put(Buffer.from("this is not a zip archive at all, just text"))))) instanceof ZipFormatError, "a file that is not a zip is refused");
    ok((await rejects(openZip(put(Buffer.alloc(5))))) instanceof ZipFormatError, "a file shorter than an end record is refused");
    const pastEnd = Buffer.from(whole);
    pastEnd.writeUInt32LE(whole.length + 4096, pastEnd.length - 22 + 16);
    ok((await rejects(openZip(put(pastEnd)))) instanceof ZipFormatError, "a central directory that points outside the file is refused");
    const many = build([{ name: "1.json", data: a }, { name: "2.json", data: a }, { name: "3.json", data: a }]);
    ok((await rejects(openZip(put(many), { maxEntries: 2 }))) instanceof ZipFormatError, "more entries than the limit is refused");
    ok((await rejects(openZip(put(many), { maxTotalBytes: a.length * 2 }))) instanceof ZipFormatError, "an archive that declares more expanded bytes than the limit is refused");
  }

  // The real writer's fixture must contain what the reader is claimed to survive.
  console.log("6. the fixture really is a streaming writer's output");
  {
    const raw = readFileSync(join(here, "fixtures", "osv-mirror", "descriptor-zip64.zip"));
    ok(raw.readUInt16LE(6) & 0x08, "its local headers set the data-descriptor flag");
    ok(raw.includes(Buffer.from([0x50, 0x4b, 0x07, 0x08])), "it carries a data-descriptor record");
  }
}

main().then(() => {
  rmSync(work, { recursive: true, force: true });
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log(failures.map((f) => `  - ${f}`).join("\n")); process.exit(1); }
  process.exit(0);
}).catch((e) => {
  rmSync(work, { recursive: true, force: true });
  console.error(e);
  process.exit(1);
});
