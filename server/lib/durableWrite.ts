/**
 * Crash-durable file replacement (OPS-21).
 *
 * `writeFile` returning means the bytes reached the page cache, not the disk.
 * A cold-tier export deletes its source rows, and a backup is reported
 * 'completed', on the strength of that return — so a power loss in the next
 * few seconds left a reference to a missing or short file. The protocol here:
 *
 *   1. write to an EXCLUSIVE temp file beside the target (O_EXCL: a leftover
 *      or a planted file is an error, never reused);
 *   2. fsync the file;
 *   3. rename it over the target (atomic within a directory);
 *   4. fsync the DIRECTORY, so the rename itself survives a crash;
 *   5. verify what is now at the target — its size, and with `readback` its
 *      bytes — before the caller does anything destructive.
 */
import { createHash, randomBytes } from "node:crypto";
import { promises as fs } from "node:fs";
import path from "node:path";

/** fsync a directory so a rename/create inside it is durable. */
export async function fsyncDir(dir: string): Promise<void> {
  let fh: fs.FileHandle | null = null;
  try {
    fh = await fs.open(dir, "r");
    await fh.sync();
  } catch (err: any) {
    // Some filesystems (and Windows) refuse fsync on a directory handle;
    // that is a platform limit, not a failed write.
    if (!["EISDIR", "EINVAL", "EPERM", "EBADF"].includes(err?.code)) throw err;
  } finally {
    await fh?.close().catch(() => {});
  }
}

export async function writeFileDurable(
  fullPath: string,
  data: Buffer | string,
  opts: { mode?: number; verify?: "size" | "readback" } = {},
): Promise<void> {
  const buf = typeof data === "string" ? Buffer.from(data, "utf8") : data;
  const dir = path.dirname(fullPath);
  const tmp = path.join(dir, `.${path.basename(fullPath)}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`);
  const fh = await fs.open(tmp, "wx", opts.mode ?? 0o600);
  try {
    try {
      await fh.writeFile(buf);
      await fh.sync();
    } finally {
      await fh.close();
    }
    await fs.rename(tmp, fullPath);
  } catch (err) {
    await fs.unlink(tmp).catch(() => {});
    throw err;
  }
  await fsyncDir(dir);
  if (opts.mode !== undefined) await fs.chmod(fullPath, opts.mode);
  const st = await fs.stat(fullPath);
  if (st.size !== buf.length) {
    throw new Error(`${fullPath} verified short after write: ${st.size} of ${buf.length} bytes`);
  }
  if (opts.verify === "readback") {
    const back = await fs.readFile(fullPath);
    const a = createHash("sha256").update(back).digest("hex");
    const b = createHash("sha256").update(buf).digest("hex");
    if (a !== b) throw new Error(`${fullPath} did not read back identically after write`);
  }
}
