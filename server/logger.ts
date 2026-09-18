import winston from 'winston';
import DailyRotateFile from 'winston-daily-rotate-file';
import path from 'path';
import fs from 'fs';
import zlib from 'zlib';

// ── Log Paths ────────────────────────────────────────────────────────────────
// Primary:   /var/log/exsiem/ExSIEM.log   (all logs)
//            /var/log/exsiem/ExSIEM.error  (error-level only)
// Fallback:  ./logs/ExSIEM.log + ./logs/ExSIEM.error (if /var/log/exsiem not writable)

const VAR_LOG_DIR = '/var/log/exsiem';
const LOCAL_LOG_DIR = path.join(process.cwd(), 'logs');

// EXSIEM_LOG_DIR overrides both. Colocated deployments are told to give each
// process its own log directory rather than share one (B52-OPS-001), and that
// instruction needs a way to be carried out — the destination was previously
// fixed to /var/log/exsiem or ./logs with no way to separate two processes on
// one host. An override that cannot be created falls through to the normal
// resolution rather than leaving the process with nowhere to log.
/**
 * Can this process create and write a file in `dir`? Creates the directory if
 * it is missing. The probe file is named per PROCESS, and a probe that is
 * already gone when we go to remove it still counts as success: the write is
 * what proves the directory usable, the unlink is only tidying up.
 *
 * Both of those matter. The probe used to be one shared name, and two
 * processes started together — cluster workers at boot, or two nodes told to
 * share a directory — would each write it and then each try to delete it; the
 * second unlink failed ENOENT, the whole probe was taken as "not usable", and
 * that process silently fell through to /var/log/exsiem or ./logs. It then
 * took writer slot 0 THERE, legitimately, and kept the canonical filenames and
 * the symlinks — so two processes wrote the same file names into different
 * directories and nobody's collector saw the second one. The multi-process
 * gate caught it as "both processes own the symlinks" about one run in
 * twenty; the slot lock was never at fault.
 */
export function _probeWritableDir(dir: string): boolean {
  try {
    fs.mkdirSync(dir, { recursive: true });
    const probe = path.join(dir, `.exsiem-write-test.${process.pid}`);
    fs.writeFileSync(probe, '');
    try { fs.unlinkSync(probe); } catch { /* already gone — the write succeeded, that is the answer */ }
    return true;
  } catch {
    return false;
  }
}

function resolveLogDir(): string {
  const override = (process.env.EXSIEM_LOG_DIR ?? '').trim();
  if (override && _probeWritableDir(override)) return override;
  if (_probeWritableDir(VAR_LOG_DIR)) return VAR_LOG_DIR;
  try { fs.mkdirSync(LOCAL_LOG_DIR, { recursive: true }); } catch { /* the transports report the failure */ }
  return LOCAL_LOG_DIR;
}

const LOG_DIR = resolveLogDir();
const LOG_FILE = path.join(LOG_DIR, 'ExSIEM.log');
const ERROR_FILE = path.join(LOG_DIR, 'ExSIEM.error');

// ── Multi-process safety ─────────────────────────────────────────────────────
// winston-daily-rotate-file tracks the current file size in a PROCESS-LOCAL
// counter (file-stream-rotator: `curSize += Buffer.byteLength(str)`), and
// rotates when THAT counter passes maxSize — not when the file on disk does.
//
// ExSIEM runs N workers that each import this module, so every worker had its
// own counter against the SAME filename. Two things followed, both measured
// rather than theorised, with 8 writers against a 1MB cap:
//
//   · the file reached 7.6MB — roughly N x maxSize, because no single worker
//     had written enough to trip its own counter
//   · 64% of everything written was LOST in one run, because workers rename
//     `X.log` → `X.log.1` concurrently and each rename clobbers the previous
//     worker's rotated generation
//
// The same fingerprint is visible in this repository's own /var/log/exsiem:
// a 398MB ExSIEM-error log against `maxSize: '50m'` — 7.96x, against a default
// worker cap of 8 — plus seven zero-byte .gz archives from racing compressions.
// For a SIEM, silently discarding its own logs and filling its own disk are
// both serious.
//
// The fix is one writer per file. WORKER_INDEX is the stable slot assigned by
// server/cluster.ts at fork; it is deliberately NOT cluster.worker.id, which
// auto-increments on every respawn and would leak a fresh log file per crash.
// A process without WORKER_INDEX (primary, or a standalone server) keeps the
// original filenames, so single-process deployments are unchanged.
const WORKER_INDEX = process.env.WORKER_INDEX;
const IS_WORKER = WORKER_INDEX !== undefined && WORKER_INDEX !== '';

// ── The half WORKER_INDEX cannot cover ───────────────────────────────────────
// The scheme above protects workers forked from ONE cluster master, because the
// master hands each a distinct slot. It does nothing for two INDEPENDENT
// processes — a second server, a test run, a CLI tool — that share a working
// directory and therefore share ./logs. Neither has WORKER_INDEX, so both took
// the canonical name, and both rotated and compressed it concurrently. Measured
// during the Build 52 suite: fifteen zero-byte `.gz` archives beside ~50MB
// uncompressed rotated files (B52-OPS-001). The bytes were still on disk that
// time; retention deleting the originals is what turns this into loss, and the
// archive chain cannot be trusted either way.
//
// A writer therefore CLAIMS its filenames rather than assuming them. Slot 0 is
// the canonical name — the first process to take the lock keeps exactly the
// filenames and symlinks every existing deployment already has, so the ordinary
// single-process install is untouched. A second live process finds slot 0 held,
// takes the next free slot, and writes `ExSIEM-<date>-n1.log` instead of
// fighting over the same file.
//
// Slots are reclaimed, not appended: a lock whose holder is gone is stale and
// gets taken over, so a restarting process drops back into the slot it had.
// That is the same reason WORKER_INDEX is not cluster.worker.id — a per-restart
// identity leaks a fresh log file per crash, which is a slower version of the
// same disk problem.
//
// EXSIEM_NODE_ID names the node explicitly for colocated or clustered
// deployments, where a filename that says WHICH node wrote it is worth more
// than a bare slot number. It is the documented control; the slot is the
// automatic backstop for when nobody set one.
const NODE_ID = (process.env.EXSIEM_NODE_ID ?? '').trim().replace(/[^A-Za-z0-9_-]/g, '').slice(0, 32);
const MAX_WRITER_SLOTS = 64;
const _heldLockPaths: string[] = [];

/**
 * Take `lockPath` if it is free or held by a process that no longer exists.
 *
 * "taken" and "cannot lock here at all" are different answers and the caller
 * needs both: a slot held by a live process means try the next one, while a
 * directory that refuses lock files at all means fall back to the canonical
 * names. Collapsing the two would rename a lone process's logs the moment its
 * log directory turned read-only — a surprise filename change at exactly the
 * wrong moment.
 */
type LockResult = 'taken' | 'held-by-live-process' | 'cannot-lock';

function tryClaimLock(lockPath: string): LockResult {
  for (let attempt = 0; attempt < 2; attempt++) {
    // Write the pid FIRST, then publish the name with link() — which is atomic
    // and fails EEXIST if someone beat us to it. `open(…, 'wx')` is atomic too,
    // but it makes the lock VISIBLE while still empty: between the open and the
    // write there is a window where another starter reads a pid-less file. That
    // reader then has to decide what an unreadable pid means, and "stale, take
    // it over" is the answer that deletes a live process's lock — after which
    // both processes hold slot 0 and write the same log file, which is the
    // entire failure this lock exists to prevent. Measured, not theorised: with
    // the open/write form, two children racing under a loaded 645-file suite
    // both claimed the canonical name and the symlinks; standalone, the window
    // was too narrow to ever lose. link() closes it — the file never exists
    // without its pid in it.
    const tmp = `${lockPath}.${process.pid}.tmp`;
    try {
      fs.writeFileSync(tmp, String(process.pid));
      try {
        fs.linkSync(tmp, lockPath);
        _heldLockPaths.push(lockPath);
        return 'taken';
      } finally {
        try { fs.unlinkSync(tmp); } catch { /* the link, if made, is what matters */ }
      }
    } catch (e: any) {
      try { fs.unlinkSync(tmp); } catch { /* may never have been created */ }
      if (e?.code !== 'EEXIST') return 'cannot-lock';   // EACCES, EROFS, ENOENT …
      let holder = NaN;
      try { holder = parseInt(fs.readFileSync(lockPath, 'utf8').trim(), 10); } catch { return 'held-by-live-process'; }
      if (Number.isFinite(holder) && holder > 0 && holder !== process.pid) {
        // signal 0 tests for existence without delivering anything. EPERM means
        // the process is alive and owned by someone else — still alive.
        try { process.kill(holder, 0); return 'held-by-live-process'; }
        catch (k: any) { if (k?.code === 'EPERM') return 'held-by-live-process'; }
      } else if (!Number.isFinite(holder)) {
        // A lock with no readable pid. With link() this should not happen, so it
        // means genuine corruption rather than a race — and the safe reading of
        // "I cannot tell who holds this" is that someone does. Treated as held,
        // this process simply takes the next slot: a distinct filename, which is
        // all the lock was protecting. Treating it as stale is what let two
        // writers onto one file.
        return 'held-by-live-process';
      }
      // The holder is genuinely gone: the lock is stale. Clear it and retry
      // once — link() remains the arbiter, so two processes reclaiming the same
      // stale lock still cannot both succeed.
      try { fs.unlinkSync(lockPath); } catch { return 'held-by-live-process'; }
    }
  }
  return 'held-by-live-process';
}

function claimWriterSlot(dir: string): { suffix: string; ownsSymlink: boolean } {
  if (IS_WORKER) return { suffix: `-w${WORKER_INDEX}`, ownsSymlink: false };
  try {
    for (let slot = 0; slot < MAX_WRITER_SLOTS; slot++) {
      const lockPath = path.join(dir, `.exsiem-logwriter${slot === 0 ? '' : `-${slot}`}.lock`);
      const result = tryClaimLock(lockPath);
      // Nothing in this directory can be locked, so nothing can be learned from
      // trying the other 63 slots either. Keep the names the deployment already
      // collects rather than inventing one on the strength of a failed probe.
      if (result === 'cannot-lock') return { suffix: NODE_ID ? `-n${NODE_ID}` : '', ownsSymlink: true };
      if (result !== 'taken') continue;
      if (slot === 0) return { suffix: NODE_ID ? `-n${NODE_ID}` : '', ownsSymlink: true };
      // Slot number is appended even when a node id is set, so two nodes
      // misconfigured with the SAME id still get different files rather than
      // silently reproducing the collision this exists to prevent.
      return { suffix: NODE_ID ? `-n${NODE_ID}-${slot}` : `-n${slot}`, ownsSymlink: false };
    }
    // Every slot held by a live process. Sharing a file is the one thing we will
    // not do, so fall back to a pid-distinct name and let retention age it out.
    return { suffix: `-p${process.pid}`, ownsSymlink: false };
  } catch {
    // Locking is a safeguard, never a reason for a SIEM to fail to start.
    return { suffix: '', ownsSymlink: true };
  }
}

const _writerSlot = claimWriterSlot(LOG_DIR);
const WORKER_SUFFIX = _writerSlot.suffix;

// Only the process that owns the canonical filenames maintains the symlinks.
// N workers racing to create the same symlink is the same class of bug again.
const OWNS_SYMLINK = _writerSlot.ownsSymlink;

// Release the slot on a clean exit so the next start reclaims it immediately.
// An unclean exit leaves the file behind; the dead-holder check above collects it.
process.on('exit', () => {
  for (const p of _heldLockPaths) { try { fs.unlinkSync(p); } catch { /* best effort */ } }
});

// ── Log Levels & Colors ──────────────────────────────────────────────────────

const logLevels = { error: 0, warn: 1, info: 2, http: 3, debug: 4 };
const logColors = { error: 'red', warn: 'yellow', info: 'green', http: 'magenta', debug: 'white' };
winston.addColors(logColors);

// ── Formats ──────────────────────────────────────────────────────────────────

// Safe JSON serializer that handles circular references
function safeStringify(obj: any): string {
  const seen = new Set();
  return JSON.stringify(obj, (_key, value) => {
    if (typeof value === "object" && value !== null) {
      if (seen.has(value)) return "[Circular]";
      seen.add(value);
    }
    return value;
  });
}

const fileFormat = winston.format.combine(
  winston.format.timestamp({ format: 'YYYY-MM-DD HH:mm:ss.SSS' }),
  winston.format.errors({ stack: true }),
  winston.format.printf(({ timestamp, level, message, ...meta }) => {
    return safeStringify({ timestamp, level, message, ...meta });
  })
);

const consoleFormat = winston.format.combine(
  winston.format.colorize({ all: true }),
  winston.format.timestamp({ format: 'HH:mm:ss' }),
  winston.format.printf(({ timestamp, level, message, service, userId, tenantId, ip, ...meta }) => {
    let msg = `${timestamp} [${level}]`;
    if (service) msg += ` [${service}]`;
    if (userId) msg += ` [user:${userId}]`;
    if (tenantId) msg += ` [tenant:${tenantId}]`;
    if (ip) msg += ` [${ip}]`;
    msg += ` ${message}`;
    const keys = Object.keys(meta);
    if (keys.length > 0) msg += ` ${safeStringify(meta)}`;
    return msg;
  })
);

// ── Transports ───────────────────────────────────────────────────────────────

// Rotation thresholds. The defaults are unchanged; the override exists because
// a host with a small log volume needs to rotate sooner than 100MB, and because
// the rotation/compression behaviour these files depend on cannot otherwise be
// exercised in a test without writing hundreds of megabytes.
function rotationSize(fallback: string): string {
  const v = (process.env.EXSIEM_LOG_MAX_SIZE ?? '').trim();
  return /^\d+[kmg]?$/i.test(v) ? v : fallback;
}

// /var/log/ExSIEM.log — ALL levels, daily rotation, 30-day retention
const mainFileTransport = new DailyRotateFile({
  filename: path.join(LOG_DIR, `ExSIEM-${'%DATE%'}${WORKER_SUFFIX}.log`),
  datePattern: 'YYYY-MM-DD',
  symlinkName: 'ExSIEM.log',
  createSymlink: OWNS_SYMLINK,
  zippedArchive: true,
  maxSize: rotationSize('100m'),
  maxFiles: '30d',
  format: fileFormat,
});

// /var/log/ExSIEM.error — ERROR level only, daily rotation, 90-day retention
const errorFileTransport = new DailyRotateFile({
  filename: path.join(LOG_DIR, `ExSIEM-error-${'%DATE%'}${WORKER_SUFFIX}.log`),
  datePattern: 'YYYY-MM-DD',
  symlinkName: 'ExSIEM.error',
  createSymlink: OWNS_SYMLINK,
  zippedArchive: true,
  maxSize: rotationSize('50m'),
  maxFiles: '90d',
  level: 'error',
  format: fileFormat,
});

// Audit logs — 1-year retention (compliance)
const auditTransport = new DailyRotateFile({
  filename: path.join(LOG_DIR, `ExSIEM-audit-${'%DATE%'}${WORKER_SUFFIX}.log`),
  datePattern: 'YYYY-MM-DD',
  symlinkName: 'ExSIEM-audit.log',
  createSymlink: OWNS_SYMLINK,
  zippedArchive: true,
  maxSize: rotationSize('50m'),
  maxFiles: '365d',
  format: fileFormat,
});

// Security logs — 1-year retention
const securityTransport = new DailyRotateFile({
  filename: path.join(LOG_DIR, `ExSIEM-security-${'%DATE%'}${WORKER_SUFFIX}.log`),
  datePattern: 'YYYY-MM-DD',
  symlinkName: 'ExSIEM-security.log',
  createSymlink: OWNS_SYMLINK,
  zippedArchive: true,
  maxSize: rotationSize('50m'),
  maxFiles: '365d',
  format: fileFormat,
});

// Performance logs — 30-day retention
const performanceTransport = new DailyRotateFile({
  filename: path.join(LOG_DIR, `ExSIEM-performance-${'%DATE%'}${WORKER_SUFFIX}.log`),
  datePattern: 'YYYY-MM-DD',
  symlinkName: 'ExSIEM-performance.log',
  createSymlink: OWNS_SYMLINK,
  zippedArchive: true,
  maxSize: '20m',
  maxFiles: '30d',
  format: fileFormat,
});

// ── Archive integrity ────────────────────────────────────────────────────────
// `zippedArchive: true` is not a guarantee, and the failure is silent both ways.
// winston-daily-rotate-file creates `<rotated>.gz` with a write stream and only
// deletes the source when the gzip pipe emits `finish`. So an interrupted or
// contended compression leaves a ZERO-BYTE `.gz` sitting next to a full
// uncompressed file — the fifteen empty archives the Build 52 suite produced
// (B52-OPS-001). And in the other direction, its handler skips compression
// entirely when `fs.existsSync(oldFile)` is false at the instant `rotate`
// fires, which is exactly what happens under a burst of buffered writes: the
// rotation is decided from an in-memory byte counter that has already run ahead
// of what is on disk, so the file it wants to compress does not exist yet.
// Measured here: six size rotations in a row, no `.gz` produced, every rotated
// file left uncompressed.
//
// Either way the operator is told nothing and the retention chain quietly stops
// archiving. So verify rather than assume: after each rotation, wait out the
// library's own attempt, then confirm the archive exists, is non-empty and
// actually decodes. If it does not, compress the source here — into a temporary
// name that is only published once it verifies — and never remove the source
// `.log` until an archive that decodes is in place. An unarchivable rotation is
// reported on stderr rather than through the logger, so a compression problem
// can never write its way back into the pipeline it is complaining about.
const ARCHIVE_RECHECK_MS = 2_000;
const ARCHIVE_RECHECK_ATTEMPTS = 5;

function archiveDecodes(gzPath: string): boolean {
  try {
    if (fs.statSync(gzPath).size === 0) return false;
    // Decompressing is the only honest check — a truncated member has a
    // plausible size and a plausible header, and fails only on the trailer.
    return zlib.gunzipSync(fs.readFileSync(gzPath)).length > 0;
  } catch { return false; }
}

function ensureArchived(oldFile: string, attempt = 0): void {
  const gz = `${oldFile}.gz`;
  try {
    if (archiveDecodes(gz)) {
      // A good archive exists; the source is redundant.
      try { fs.unlinkSync(oldFile); } catch { /* already gone */ }
      return;
    }
    if (attempt < ARCHIVE_RECHECK_ATTEMPTS) {
      // The library's compression may still be in flight — give it room.
      setTimeout(() => ensureArchived(oldFile, attempt + 1), ARCHIVE_RECHECK_MS).unref?.();
      return;
    }
    if (!fs.existsSync(oldFile)) {
      // Source removed and archive unusable: the bytes are already gone, so say
      // so plainly instead of leaving a zero-byte file to be mistaken for history.
      console.error(`[logger] archive ${gz} is unusable and its source is gone — rotated history for this generation is lost`);
      return;
    }
    // Compress it ourselves. The temporary name means a failure here cannot
    // replace a good archive or leave a second empty one behind.
    const tmp = `${gz}.t${process.pid}`;
    try {
      fs.writeFileSync(tmp, zlib.gzipSync(fs.readFileSync(oldFile)));
      if (archiveDecodes(tmp)) {
        fs.renameSync(tmp, gz);
        fs.unlinkSync(oldFile);
      } else {
        fs.unlinkSync(tmp);
        console.error(`[logger] could not produce a valid archive for ${oldFile} — keeping it uncompressed rather than losing it`);
      }
    } catch (err: any) {
      try { fs.unlinkSync(tmp); } catch { /* nothing to clean */ }
      console.error(`[logger] archiving ${oldFile} failed (${err?.message ?? err}) — keeping it uncompressed rather than losing it`);
    }
  } catch { /* verification is a safeguard, never a failure path */ }
}

for (const t of [mainFileTransport, errorFileTransport, auditTransport, securityTransport, performanceTransport]) {
  (t as any).on("rotate", (oldFile: string) => {
    if (typeof oldFile === "string" && oldFile) ensureArchived(oldFile);
  });
}

// ── Main Logger ──────────────────────────────────────────────────────────────

const logger = winston.createLogger({
  level: process.env.LOG_LEVEL || 'info',
  levels: logLevels,
  format: fileFormat,
  transports: [
    mainFileTransport,    // /var/log/exsiem/ExSIEM.log  — everything
    errorFileTransport,   // /var/log/exsiem/ExSIEM.error — errors only
    // Always write errors to stderr so they appear in app.log / journalctl
    new winston.transports.Console({
      level: 'error',
      format: consoleFormat,
      stderrLevels: ['error'],
    }),
  ],
  exitOnError: false
});

// In development also show info/debug on stdout.
//
// `level: 'debug'` in winston means "debug AND everything more severe", so this
// transport also matched `error` — which the transport above already routes to
// stderr. Every error line was therefore emitted TWICE, once on each stream, and
// a caller who piped `2>&1` (which is what `npm start | tee`, docker logs, and
// every CI runner do) saw each one duplicated.
//
// That is not merely cosmetic on this codebase. The error lines that matter here
// are precisely the ones counted by eye during an incident — "COVERAGE GAP",
// "DID NOT FIRE", ClickHouse write failures — and a doubled line reads as two
// occurrences of a thing that happened once.
//
// The guard is NODE_ENV !== 'production', and NODE_ENV is unset by default: a
// plain `docker run` or a bare `node dist/index.js` takes this branch, so this
// was never confined to a developer's terminal.
//
// `format.combine` with a filter that returns false drops the entry for THIS
// transport only. Errors keep going to stderr and to ExSIEM.error; they simply
// stop being echoed to stdout as well.
if (process.env.NODE_ENV !== 'production') {
  const notError = winston.format((info) => (info.level === 'error' ? false : info));
  logger.add(new winston.transports.Console({
    level: 'debug',
    format: winston.format.combine(notError(), consoleFormat),
  }));
}

logger.info('ExSIEM logger initialized', { service: 'logger', logDir: LOG_DIR, mainLog: LOG_FILE, errorLog: ERROR_FILE });

// ── Specialized Loggers ──────────────────────────────────────────────────────

const auditLogger = winston.createLogger({
  level: 'info', levels: logLevels, format: fileFormat,
  transports: [auditTransport, mainFileTransport, errorFileTransport],
  exitOnError: false
});

const securityLogger = winston.createLogger({
  level: 'info', levels: logLevels, format: fileFormat,
  transports: [securityTransport, mainFileTransport, errorFileTransport],
  exitOnError: false
});

const performanceLogger = winston.createLogger({
  level: 'info', levels: logLevels, format: fileFormat,
  transports: [performanceTransport],
  exitOnError: false
});

// ── Child Logger Factory ─────────────────────────────────────────────────────

export function createChildLogger(service: string, additionalContext?: Record<string, any>) {
  return logger.child({ service, ...additionalContext });
}

// ── Structured Logging Functions ─────────────────────────────────────────────

export function auditLog(event: string, details: any, user?: any, request?: any) {
  const entry = {
    event, details, timestamp: new Date().toISOString(),
    user: user ? { id: user.id, email: user.email, role: user.role, tenantId: user.tenantId } : null,
    ip: request?.ip || request?.connection?.remoteAddress,
    userAgent: request?.get?.('User-Agent'),
    requestId: request?.id,
    tenantId: user?.tenantId || details?.tenantId
  };
  auditLogger.info('Audit Event', entry);
  if (isSecurityEvent(event)) securityLogger.info('Security Event', entry);
}

export function securityLog(event: string, details: any, severity: 'low' | 'medium' | 'high' | 'critical' = 'medium', user?: any, request?: any) {
  const entry = {
    event, details, severity, timestamp: new Date().toISOString(),
    user: user ? { id: user.id, email: user.email, role: user.role, tenantId: user.tenantId } : null,
    ip: request?.ip || request?.connection?.remoteAddress,
    userAgent: request?.get?.('User-Agent'),
    requestId: request?.id,
    tenantId: user?.tenantId || details?.tenantId
  };
  securityLogger.info('Security Event', entry);
  auditLogger.info('Security Audit', entry);
}

export function performanceLog(operation: string, duration: number, details?: any, user?: any) {
  performanceLogger.info('Performance Metric', {
    operation, duration, details, timestamp: new Date().toISOString(),
    user: user ? { id: user.id, tenantId: user.tenantId } : null
  });
}

export function dbLog(operation: string, table: string, details?: any, user?: any, duration?: number) {
  logger.info('Database Operation', {
    operation, table, details, duration, timestamp: new Date().toISOString(),
    user: user ? { id: user.id, tenantId: user.tenantId } : null
  });
  if (duration !== undefined) performanceLog(`db_${operation}_${table}`, duration, details, user);
}

export function apiLog(method: string, path: string, statusCode: number, duration: number, user?: any, request?: any, responseSize?: number) {
  logger.http('API Request', {
    method, path, statusCode, duration, responseSize, timestamp: new Date().toISOString(),
    user: user ? { id: user.id, tenantId: user.tenantId } : null,
    ip: request?.ip, userAgent: request?.get?.('User-Agent'), requestId: request?.id
  });
  // NOTE: performance-monitoring middleware emits the per-request performance
  // log entry. Emitting a second one here doubles the perf log volume and
  // makes it look like there are two ops per request (one with underscores
  // for path separators, one with slashes). Logging here was kept for
  // backwards-compat with older middleware orderings.
}

export function aiLog(operation: string, model: string, details?: any, user?: any, duration?: number, cost?: number) {
  logger.info('AI Operation', {
    operation, model, details, duration, cost, timestamp: new Date().toISOString(),
    user: user ? { id: user.id, tenantId: user.tenantId } : null
  });
  if (duration !== undefined) performanceLog(`ai_${operation}_${model}`, duration, { cost, ...details }, user);
}

export function errorLog(error: Error, context?: any, user?: any, request?: any) {
  logger.error('Application Error', {
    message: error.message, stack: error.stack, name: error.name, context,
    timestamp: new Date().toISOString(),
    user: user ? { id: user.id, tenantId: user.tenantId } : null,
    ip: request?.ip, userAgent: request?.get?.('User-Agent'), requestId: request?.id
  });
}

function isSecurityEvent(event: string): boolean {
  return ['login_success', 'login_failure', 'logout', 'unauthorized_access',
    'tenant_isolation_violation', 'rate_limit_exceeded', 'suspicious_activity',
    'file_upload', 'ai_search_query', 'config_changed'].includes(event);
}

export { logger, auditLogger, securityLogger, performanceLogger };
export default logger;
