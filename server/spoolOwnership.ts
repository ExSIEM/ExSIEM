/**
 * Who owns a spool directory when several server instances share one volume.
 *
 * The ingest spool keeps accepted events on disk until they are stored. Each
 * worker process has its own directory, `<root>/w<N>`, so two processes never
 * replay the same segment files. That holds on one host. It did not hold in
 * Kubernetes: the Helm chart mounts ONE volume into every replica, every pod
 * got the same root, and worker 0 of every pod opened `<root>/w0`. Two spool
 * instances on that directory each read the same segment and each delivered
 * it — the replay guard is per process and cannot see another pod (security
 * review 2026-11-21, A3).
 *
 * With an owner (EXSIEM_SPOOL_OWNER — the chart sets it to the pod's name) the
 * directory is `<root>/owners/<owner>/w<N>`, and nothing else ever opens it.
 *
 * A pod's name does not outlive the pod, so a directory can lose its owner
 * while it still holds events. Those must not be stranded:
 *
 *   - Every owner keeps a lease, `<root>/owners/<owner>/.lease`, and rewrites
 *     it on a timer. A lease that has not been rewritten for the TTL means the
 *     owner is gone (a restarted container of the SAME pod has the same name,
 *     finds its own directory and simply carries on).
 *   - A live owner CLAIMS each directory of a dead one by renaming it into its
 *     own (`…/<me>/adopt-<id>`). rename is atomic: of several pods that see the
 *     same dead owner, exactly one gets each directory.
 *   - After a short settle time it moves the segments into its live spool, as
 *     room allows — never past the spool's disk bound, because adopting must
 *     not be what evicts anything. What does not fit stays in the claimed
 *     directory, still on disk, and is taken on a later pass.
 *
 * A backlog written before this existed sits in `<root>/w<N>` with no owner
 * recorded. It is claimed the same way once nothing in it has been modified for
 * `legacyQuietMs` (pods of the old version may still be writing there during a
 * rolling upgrade).
 *
 * An owner that was only stalled, not dead, and wakes to find its directory
 * claimed loses nothing: its next append recreates the directory and writes
 * there, and the segments it no longer finds are being delivered by the pod
 * that took them (an event already read into memory by both can be delivered
 * twice — at-least-once — but never zero times).
 *
 * Without an owner nothing here runs and the layout is exactly what it was.
 */
import fs from "node:fs";
import path from "node:path";
import { randomBytes } from "node:crypto";

export interface AdoptingSpool {
  hasRoomFor(bytes: number): boolean;
  adoptSegment(srcPath: string): boolean;
}

export interface SpoolOwnershipOptions {
  /** The spool root shared by every instance (INGEST_SPOOL_DIR, or its `forward` subdirectory). */
  root: string;
  /** This instance's stable name, or null for the single-host layout. */
  owner: string | null;
  workerId: number;
  /** A lease this old belongs to an owner that is gone. Default 60 s. */
  ttlMs?: number;
  /** Wait this long after claiming a directory before reading it. Default 2 s. */
  settleMs?: number;
  /** An ownerless `<root>/w<N>` is claimed once untouched for this long. Default 10 min. */
  legacyQuietMs?: number;
  log?: { info: (msg: string) => void; warn: (msg: string) => void };
}

export interface OwnershipPass {
  claimed: number;          // directories taken from owners that are gone
  adoptedSegments: number;  // segments moved into the live spool
  waiting: number;          // segments claimed but not yet adopted (settling, or no room)
}

const SEGMENT_RE = /^spool-\d+-\d+\.ndjson$/;
const WORKER_DIR_RE = /^w\d+$/;
const ADOPT_DIR_RE = /^adopt-[0-9a-f]{12}$/;
const LEASE = ".lease";

/** EXSIEM_SPOOL_OWNER as a directory name, or null when unset. */
export function spoolOwnerFromEnv(env: NodeJS.ProcessEnv = process.env): string | null {
  const raw = String(env.EXSIEM_SPOOL_OWNER ?? "").trim();
  if (!raw) return null;
  // One path component, whatever was supplied: no separators, no leading dot.
  const safe = raw.replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "_").slice(0, 128);
  return safe || null;
}

export function spoolLeaseTtlMs(env: NodeJS.ProcessEnv = process.env): number {
  const n = Number(env.EXSIEM_SPOOL_LEASE_TTL_SEC);
  return (Number.isFinite(n) && n >= 10 ? Math.min(n, 3600) : 60) * 1000;
}

const workerDirName = (workerId: number) => `w${Math.max(0, Math.floor(workerId || 0))}`;

/** The directory this worker's spool lives in. */
export function ownedSpoolDir(root: string, owner: string | null, workerId: number): string {
  return owner ? path.join(root, "owners", owner, workerDirName(workerId)) : path.join(root, workerDirName(workerId));
}

export function createSpoolOwnership(options: SpoolOwnershipOptions) {
  const { root, owner } = options;
  const ttlMs = options.ttlMs ?? 60_000;
  const settleMs = options.settleMs ?? 2_000;
  const legacyQuietMs = options.legacyQuietMs ?? 600_000;
  const log = options.log ?? { info: () => {}, warn: () => {} };
  const dir = ownedSpoolDir(root, owner, options.workerId);
  const ownersDir = path.join(root, "owners");
  const myDir = owner ? path.join(ownersDir, owner) : root;
  const claimedAt = new Map<string, number>();
  let spool: AdoptingSpool | null = null;
  let timer: NodeJS.Timeout | null = null;
  let lastNote = "";
  const noteOnce = (msg: string) => { if (msg !== lastNote) { lastNote = msg; log.warn(msg); } };

  const list = (d: string): string[] => { try { return fs.readdirSync(d); } catch { return []; } };
  const mtime = (p: string): number | null => { try { return fs.statSync(p).mtimeMs; } catch { return null; } };
  const isDir = (p: string): boolean => { try { return fs.lstatSync(p).isDirectory(); } catch { return false; } };

  /** Rewrite the lease and return the volume's own idea of "now". */
  function heartbeat(): number {
    fs.mkdirSync(myDir, { recursive: true, mode: 0o700 });
    const lease = path.join(myDir, LEASE);
    fs.writeFileSync(lease, JSON.stringify({ owner, pid: process.pid, at: Date.now() }), { mode: 0o600 });
    // Staleness is measured between two mtimes the SAME volume stamped, so a
    // clock that differs between nodes does not make a live owner look dead.
    return mtime(lease) ?? Date.now();
  }

  /** Move one directory into ours. False when it is already gone (another owner claimed it). */
  function claim(src: string): boolean {
    const name = `adopt-${randomBytes(6).toString("hex")}`;
    try {
      fs.renameSync(src, path.join(myDir, name));
      claimedAt.set(name, Date.now());
      return true;
    } catch (e: any) {
      if (e?.code !== "ENOENT") noteOnce(`ingest spool: could not claim ${src}: ${e?.code ?? e?.message}`);
      return false;
    }
  }

  function claimFromDeadOwners(fsNow: number): number {
    let claimed = 0;
    for (const other of list(ownersDir)) {
      if (other === owner) continue;
      const otherDir = path.join(ownersDir, other);
      if (!isDir(otherDir)) continue;
      const seen = mtime(path.join(otherDir, LEASE)) ?? mtime(otherDir);
      if (seen === null || fsNow - seen <= ttlMs) continue;       // alive, or just created
      for (const sub of list(otherDir)) {
        if (!(WORKER_DIR_RE.test(sub) || ADOPT_DIR_RE.test(sub)) || !isDir(path.join(otherDir, sub))) continue;
        if (claim(path.join(otherDir, sub))) {
          claimed++;
          log.info(`ingest spool: ${other} has not renewed its lease for ${Math.round((fsNow - seen) / 1000)} s — claimed its ${sub} for replay here`);
        }
      }
      // Only an EMPTY directory is removed; anything unrecognised in it stays.
      try { fs.unlinkSync(path.join(otherDir, LEASE)); } catch { /* none, or another owner removed it */ }
      try { fs.rmdirSync(otherDir); } catch { /* not empty yet, or already gone */ }
    }
    return claimed;
  }

  function claimOwnerless(fsNow: number): number {
    let claimed = 0;
    for (const sub of list(root)) {
      const p = path.join(root, sub);
      if (!WORKER_DIR_RE.test(sub) || !isDir(p)) continue;
      const files = list(p);
      if (!files.some((f) => SEGMENT_RE.test(f))) continue;        // nothing to rescue
      let newest = mtime(p) ?? fsNow;
      for (const f of files) newest = Math.max(newest, mtime(path.join(p, f)) ?? 0);
      if (fsNow - newest <= legacyQuietMs) continue;                // a pod of the old version may still be writing
      if (claim(p)) {
        claimed++;
        log.info(`ingest spool: ${p} holds a backlog from before spool directories had owners, untouched for ${Math.round((fsNow - newest) / 60000)} min — claimed for replay here`);
      }
    }
    return claimed;
  }

  function drainClaimed(): { adopted: number; waiting: number } {
    let adopted = 0, waiting = 0;
    if (!spool) return { adopted, waiting };
    for (const sub of list(myDir).filter((n) => ADOPT_DIR_RE.test(n)).sort()) {
      const p = path.join(myDir, sub);
      const segs = list(p).filter((f) => SEGMENT_RE.test(f)).sort();
      // A directory this process did not claim itself was claimed by another
      // worker of the same owner, or by an earlier process of it: the rename
      // stamped the directory's change time, which stands in for the claim time.
      let since = claimedAt.get(sub);
      if (since === undefined) { try { since = fs.statSync(p).ctimeMs; } catch { continue; } }
      if (Math.abs(Date.now() - since) < settleMs) { waiting += segs.length; continue; }
      let left = segs.length;
      for (const seg of segs) {
        const file = path.join(p, seg);
        let size: number;
        try { size = fs.statSync(file).size; } catch { left--; continue; }   // another worker of this owner took it
        if (!spool.hasRoomFor(size)) {
          noteOnce(`ingest spool: ${left} claimed segment(s) in ${p} are waiting for room under INGEST_SPOOL_MAX_DISK_MB — they stay on disk and are taken as the spool drains`);
          break;
        }
        if (spool.adoptSegment(file)) { adopted++; left--; }
        else if (!fs.existsSync(file)) left--;
        else break;                                                         // refused: try again next pass
      }
      waiting += left;
      if (left === 0) {
        claimedAt.delete(sub);
        try { fs.rmdirSync(p); } catch { /* holds something that is not a segment: left alone */ }
      }
    }
    return { adopted, waiting };
  }

  /** One pass: renew the lease, claim what has lost its owner, adopt what has settled. */
  function pass(): OwnershipPass {
    if (!owner) return { claimed: 0, adoptedSegments: 0, waiting: 0 };
    let claimed = 0;
    try {
      const fsNow = heartbeat();
      claimed = claimFromDeadOwners(fsNow) + claimOwnerless(fsNow);
    } catch (e: any) {
      noteOnce(`ingest spool: ownership pass could not complete: ${e?.code ?? e?.message}`);
    }
    const { adopted, waiting } = drainClaimed();
    if (adopted > 0) log.info(`ingest spool: adopted ${adopted} segment(s) from an instance that is gone${waiting ? `; ${waiting} more waiting` : ""}`);
    return { claimed, adoptedSegments: adopted, waiting };
  }

  return {
    /** Where this worker's spool lives. */
    dir,
    owner,
    /** Begin renewing the lease and rescuing ownerless backlogs into `target`. No-op without an owner. */
    start(target: AdoptingSpool): void {
      spool = target;
      if (!owner || timer) return;
      pass();
      // Renewed four times per TTL, so one missed write is not a lost lease.
      // A little jitter keeps a fleet started together from scanning together.
      timer = setInterval(pass, Math.max(250, Math.floor(ttlMs / 4) + Math.floor(Math.random() * Math.min(1000, ttlMs / 20))));
      timer.unref?.();
    },
    stop(): void { if (timer) { clearInterval(timer); timer = null; } },
    pass,
    attach(target: AdoptingSpool): void { spool = target; },
  };
}
