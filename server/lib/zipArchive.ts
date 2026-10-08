/**
 * A bounded reader for a ZIP archive on disk.
 *
 * WHY THIS EXISTS. The vulnerability mirror (server/osvMirrorSync.ts) ingests
 * the per-ecosystem `all.zip` archives that OSV publishes — 770 MB compressed and
 * 7.8 GB expanded for Ubuntu alone, one JSON record per entry, 70,000 entries.
 * `fflate.unzipSync` (what the MaxMind loader uses) inflates a whole archive into
 * memory, which is the wrong shape for that: the reader here walks the central
 * directory and inflates ONE entry at a time, so a manager that ingests Ubuntu
 * holds a single record in memory, not 7.8 GB.
 *
 * It reads the central directory rather than streaming local headers, so it does
 * not care whether the writer used data descriptors (the streaming case fflate's
 * incremental unzip cannot handle), and it understands ZIP64.
 *
 * THE ARCHIVE IS UNTRUSTED. An air-gapped operator carries these files across a
 * boundary by hand, and a download is only as trustworthy as the path it took.
 * So every number the file claims is checked before it is believed:
 *   - entry count, per-entry compressed and expanded size, and the total
 *     expanded size are all capped (a zip bomb is refused at the header, and
 *     zlib is told its output ceiling so a header that lies is stopped
 *     mid-inflate rather than after the allocation);
 *   - the expanded length must equal the declared length and the CRC-32 must
 *     match, so a truncated or corrupted download fails loudly instead of
 *     producing a half-read record;
 *   - encrypted entries and compression methods other than stored/deflate are
 *     refused;
 *   - entry NAMES are never used as file paths — nothing is extracted to disk.
 *
 * Gate: tests/zip-archive-reader.test.ts.
 *
 * #StumpIndustriesLLC;)
 */
import { open, type FileHandle } from "node:fs/promises";
import { inflateRaw, crc32 } from "node:zlib";
import { promisify } from "node:util";

const inflateRawAsync = promisify(inflateRaw);

export interface ZipLimits {
  /** Entries in the archive. OSV's largest ecosystem is ~70,000. */
  maxEntries: number;
  /** Largest single entry once expanded. The biggest OSV record is a few MB. */
  maxEntryBytes: number;
  /** Everything the archive declares it will expand to. Ubuntu is ~7.8 GB. */
  maxTotalBytes: number;
  /** The central directory itself, which is read in one go. */
  maxDirectoryBytes: number;
}

export const DEFAULT_ZIP_LIMITS: ZipLimits = {
  maxEntries: 1_000_000,
  maxEntryBytes: 64 * 1024 * 1024,
  maxTotalBytes: 64 * 1024 * 1024 * 1024,
  maxDirectoryBytes: 256 * 1024 * 1024,
};

export interface ZipEntry {
  name: string;
  size: number;
  compressedSize: number;
  crc32: number;
  method: number;
  /** Offset of the entry's local header. */
  offset: number;
}

export interface ZipArchive {
  entries: ZipEntry[];
  /** The entry's expanded bytes, verified against its declared size and CRC-32. */
  read(entry: ZipEntry): Promise<Buffer>;
  close(): Promise<void>;
}

export class ZipFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ZipFormatError";
  }
}

const SIG_EOCD = 0x06054b50;
const SIG_EOCD64 = 0x06064b50;
const SIG_EOCD64_LOCATOR = 0x07064b50;
const SIG_CENTRAL = 0x02014b50;
const SIG_LOCAL = 0x04034b50;
const EOCD_MIN = 22;
const MAX_COMMENT = 0xffff;
const U32_MAX = 0xffffffff;
const U16_MAX = 0xffff;

async function readExactly(fh: FileHandle, position: number, length: number, what: string): Promise<Buffer> {
  const buf = Buffer.alloc(length);
  let done = 0;
  while (done < length) {
    const { bytesRead } = await fh.read(buf, done, length - done, position + done);
    if (bytesRead === 0) throw new ZipFormatError(`archive ends early while reading ${what}`);
    done += bytesRead;
  }
  return buf;
}

/** A 64-bit little-endian field as a number, refusing anything JS cannot hold exactly. */
function u64(buf: Buffer, at: number, what: string): number {
  const v = buf.readBigUInt64LE(at);
  if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new ZipFormatError(`${what} is larger than this reader supports`);
  return Number(v);
}

export async function openZip(path: string, limits: Partial<ZipLimits> = {}): Promise<ZipArchive> {
  const lim: ZipLimits = { ...DEFAULT_ZIP_LIMITS, ...limits };
  const fh = await open(path, "r");
  try {
    const { size: fileSize } = await fh.stat();
    if (fileSize < EOCD_MIN) throw new ZipFormatError("not a zip archive (too short)");

    // The end-of-central-directory record sits in the last 64 KB + 22 bytes (a
    // trailing comment pushes it back from the very end).
    const tailLen = Math.min(fileSize, EOCD_MIN + MAX_COMMENT);
    const tail = await readExactly(fh, fileSize - tailLen, tailLen, "the end-of-central-directory record");
    let eocd = -1;
    for (let i = tail.length - EOCD_MIN; i >= 0; i--) {
      if (tail.readUInt32LE(i) !== SIG_EOCD) continue;
      // The comment length must account for exactly the bytes after the record.
      if (i + EOCD_MIN + tail.readUInt16LE(i + 20) === tail.length) { eocd = i; break; }
    }
    if (eocd < 0) throw new ZipFormatError("not a zip archive (no end-of-central-directory record)");

    let entryCount = tail.readUInt16LE(eocd + 10);
    let dirSize = tail.readUInt32LE(eocd + 12);
    let dirOffset = tail.readUInt32LE(eocd + 16);
    const eocdAbsolute = fileSize - tailLen + eocd;

    if (entryCount === U16_MAX || dirSize === U32_MAX || dirOffset === U32_MAX) {
      // ZIP64: the locator sits immediately before the EOCD and points at the real record.
      if (eocdAbsolute < 20) throw new ZipFormatError("zip64 archive without a locator");
      const loc = await readExactly(fh, eocdAbsolute - 20, 20, "the zip64 locator");
      if (loc.readUInt32LE(0) !== SIG_EOCD64_LOCATOR) throw new ZipFormatError("zip64 archive without a locator");
      const rec64At = u64(loc, 8, "zip64 record offset");
      const rec = await readExactly(fh, rec64At, 56, "the zip64 end-of-central-directory record");
      if (rec.readUInt32LE(0) !== SIG_EOCD64) throw new ZipFormatError("zip64 end-of-central-directory record is missing");
      entryCount = u64(rec, 32, "entry count");
      dirSize = u64(rec, 40, "central directory size");
      dirOffset = u64(rec, 48, "central directory offset");
    }

    if (entryCount > lim.maxEntries) throw new ZipFormatError(`archive holds ${entryCount} entries, more than the ${lim.maxEntries} this reader accepts`);
    if (dirSize > lim.maxDirectoryBytes) throw new ZipFormatError("central directory is larger than this reader accepts");
    if (dirOffset + dirSize > fileSize) throw new ZipFormatError("central directory lies outside the file");

    const dir = await readExactly(fh, dirOffset, dirSize, "the central directory");
    const entries: ZipEntry[] = [];
    let total = 0;
    let p = 0;
    for (let n = 0; n < entryCount; n++) {
      if (p + 46 > dir.length || dir.readUInt32LE(p) !== SIG_CENTRAL) throw new ZipFormatError(`central directory entry ${n} is malformed`);
      const flags = dir.readUInt16LE(p + 8);
      const method = dir.readUInt16LE(p + 10);
      const crc = dir.readUInt32LE(p + 16);
      let compressedSize = dir.readUInt32LE(p + 20);
      let size = dir.readUInt32LE(p + 24);
      const nameLen = dir.readUInt16LE(p + 28);
      const extraLen = dir.readUInt16LE(p + 30);
      const commentLen = dir.readUInt16LE(p + 32);
      let offset = dir.readUInt32LE(p + 42);
      const next = p + 46 + nameLen + extraLen + commentLen;
      if (next > dir.length) throw new ZipFormatError(`central directory entry ${n} runs past the directory`);
      const name = dir.toString("utf8", p + 46, p + 46 + nameLen);

      if (size === U32_MAX || compressedSize === U32_MAX || offset === U32_MAX) {
        // The zip64 extra field carries, in this order, only the fields that overflowed.
        let x = p + 46 + nameLen;
        const xEnd = x + extraLen;
        while (x + 4 <= xEnd) {
          const id = dir.readUInt16LE(x);
          const len = dir.readUInt16LE(x + 2);
          if (id === 0x0001) {
            let q = x + 4;
            if (size === U32_MAX) { size = u64(dir, q, "entry size"); q += 8; }
            if (compressedSize === U32_MAX) { compressedSize = u64(dir, q, "entry compressed size"); q += 8; }
            if (offset === U32_MAX) { offset = u64(dir, q, "entry offset"); q += 8; }
            break;
          }
          x += 4 + len;
        }
      }

      if (flags & 0x1) throw new ZipFormatError(`entry "${name}" is encrypted`);
      if (method !== 0 && method !== 8) throw new ZipFormatError(`entry "${name}" uses unsupported compression method ${method}`);
      total += size;
      if (total > lim.maxTotalBytes) throw new ZipFormatError("archive expands to more than this reader accepts");
      entries.push({ name, size, compressedSize, crc32: crc, method, offset });
      p = next;
    }

    return {
      entries,
      async read(entry: ZipEntry): Promise<Buffer> {
        if (entry.size > lim.maxEntryBytes) throw new ZipFormatError(`entry "${entry.name}" expands to ${entry.size} bytes, over the ${lim.maxEntryBytes} limit`);
        if (entry.compressedSize > lim.maxEntryBytes) throw new ZipFormatError(`entry "${entry.name}" is ${entry.compressedSize} bytes compressed, over the ${lim.maxEntryBytes} limit`);
        const local = await readExactly(fh, entry.offset, 30, `the local header of "${entry.name}"`);
        if (local.readUInt32LE(0) !== SIG_LOCAL) throw new ZipFormatError(`local header of "${entry.name}" is missing`);
        const dataAt = entry.offset + 30 + local.readUInt16LE(26) + local.readUInt16LE(28);
        if (dataAt + entry.compressedSize > fileSize) throw new ZipFormatError(`entry "${entry.name}" runs past the end of the file`);
        const raw = await readExactly(fh, dataAt, entry.compressedSize, `entry "${entry.name}"`);
        let out: Buffer;
        if (entry.method === 0) {
          out = raw;
        } else {
          try {
            // maxOutputLength is the real bomb defence: the header's size is a claim.
            out = await inflateRawAsync(raw, { maxOutputLength: entry.size + 1 });
          } catch (err: unknown) {
            throw new ZipFormatError(`entry "${entry.name}" does not inflate: ${err instanceof Error ? err.message : String(err)}`);
          }
        }
        if (out.length !== entry.size) throw new ZipFormatError(`entry "${entry.name}" expanded to ${out.length} bytes, header says ${entry.size}`);
        if ((crc32(out) >>> 0) !== entry.crc32) throw new ZipFormatError(`entry "${entry.name}" fails its CRC-32 check`);
        return out;
      },
      close: () => fh.close(),
    };
  } catch (err) {
    await fh.close().catch(() => undefined);
    throw err;
  }
}
