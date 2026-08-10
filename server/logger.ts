import winston from 'winston';
import DailyRotateFile from 'winston-daily-rotate-file';
import path from 'path';
import fs from 'fs';

// ── Log Paths ────────────────────────────────────────────────────────────────
// Primary:   /var/log/exsiem/ExSIEM.log   (all logs)
//            /var/log/exsiem/ExSIEM.error  (error-level only)
// Fallback:  ./logs/ExSIEM.log + ./logs/ExSIEM.error (if /var/log/exsiem not writable)

const VAR_LOG_DIR = '/var/log/exsiem';
const LOCAL_LOG_DIR = path.join(process.cwd(), 'logs');

function resolveLogDir(): string {
  try {
    fs.mkdirSync(VAR_LOG_DIR, { recursive: true });
    const testFile = path.join(VAR_LOG_DIR, '.exsiem-write-test');
    fs.writeFileSync(testFile, '');
    fs.unlinkSync(testFile);
    return VAR_LOG_DIR;
  } catch {
    try { fs.mkdirSync(LOCAL_LOG_DIR, { recursive: true }); } catch {}
    return LOCAL_LOG_DIR;
  }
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
const WORKER_SUFFIX = IS_WORKER ? `-w${WORKER_INDEX}` : '';

// Only the process that owns the canonical filenames maintains the symlinks.
// N workers racing to create the same symlink is the same class of bug again.
const OWNS_SYMLINK = !IS_WORKER;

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

// /var/log/ExSIEM.log — ALL levels, daily rotation, 30-day retention
const mainFileTransport = new DailyRotateFile({
  filename: path.join(LOG_DIR, `ExSIEM-${'%DATE%'}${WORKER_SUFFIX}.log`),
  datePattern: 'YYYY-MM-DD',
  symlinkName: 'ExSIEM.log',
  createSymlink: OWNS_SYMLINK,
  zippedArchive: true,
  maxSize: '100m',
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
  maxSize: '50m',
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
  maxSize: '50m',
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
  maxSize: '50m',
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
