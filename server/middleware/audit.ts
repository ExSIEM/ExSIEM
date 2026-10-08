import { Request, Response, NextFunction } from 'express';
import { randomUUID } from 'crypto';
import { apiLog, auditLog, securityLog, errorLog, createChildLogger } from '../logger';
import { User } from '../../shared/schema';

const auditMwLog = createChildLogger('http');

// Extend Request interface to include audit context
declare global {
  namespace Express {
    interface Request {
      id?: string;
      startTime?: [number, number];
      user?: User;
    }
  }
}

// Middleware to add request ID and start time
export function requestContext(req: Request, res: Response, next: NextFunction) {
  req.id = randomUUID();
  req.startTime = process.hrtime();
  
  // Set response header for tracking
  if (req.id) {
    res.setHeader('X-Request-ID', req.id);
  }
  
  next();
}

// Comprehensive API audit logging middleware
export function auditMiddleware(req: Request, res: Response, next: NextFunction) {
  const startTime = req.startTime || process.hrtime();
  const originalSend = res.send;
  const originalJson = res.json;
  
  let responseBody: any;

  // Capture the response body REFERENCE only (used solely for >=400 error
  // logging below). The old res.json override also ran
  // Buffer.byteLength(JSON.stringify(data)) on EVERY response purely to record
  // responseSize — serializing each JSON payload twice (express stringifies it
  // again immediately after), on the event loop, globally. For the big polled
  // payloads (500 offenses, 1000 agents, log lists) that doubled serialization
  // CPU per request. Size now comes from the Content-Length header on finish.
  res.send = function(data: any) {
    responseBody = data;
    return originalSend.call(this, data);
  };

  res.json = function(data: any) {
    responseBody = data;
    return originalJson.call(this, data);
  };

  // Log when response finishes
  res.on('finish', () => {
    const [seconds, nanoseconds] = process.hrtime(startTime);
    const duration = seconds * 1000 + nanoseconds / 1000000; // Convert to milliseconds
    const responseSize = Number(res.getHeader('content-length')) || 0;

    // Basic API logging
    apiLog(
      req.method,
      req.path,
      res.statusCode,
      duration,
      req.user,
      req,
      responseSize
    );

    // Detailed audit logging for specific endpoints or conditions
    if (shouldAuditRequest(req, res)) {
      const auditData = {
        requestId: req.id,
        method: req.method,
        path: req.path,
        query: sanitizeQuery(req.query),
        headers: sanitizeHeaders(req.headers),
        body: sanitizeRequestBody(req.body, req.path),
        statusCode: res.statusCode,
        duration,
        responseSize,
        ip: req.ip || req.connection.remoteAddress || 'unknown',
        userAgent: req.get('User-Agent'),
        timestamp: new Date().toISOString()
      };

      auditLog(`api_${req.method.toLowerCase()}_request`, auditData, req.user, req);
    }

    // Security logging for sensitive operations
    if (isSecuritySensitiveRequest(req)) {
      const severity = getSecuritySeverity(req, res);
      
      securityLog(
        `api_${req.method.toLowerCase()}_${req.path.replace(/[/:]/g, '_')}`,
        {
          method: req.method,
          path: req.path,
          statusCode: res.statusCode,
          duration,
          query: sanitizeQuery(req.query),
          ip: req.ip
        },
        severity,
        req.user,
        req
      );
    }

    // Log errors for failed requests
    if (res.statusCode >= 400) {
      const errorData = {
        requestId: req.id,
        method: req.method,
        path: req.path,
        statusCode: res.statusCode,
        duration,
        query: sanitizeQuery(req.query),
        body: sanitizeRequestBody(req.body, req.path),
        responseBody: sanitizeResponseBody(responseBody, res.statusCode)
      };

      if (res.statusCode >= 500) {
        if (res.statusCode === 503) {
          // 503 is used for EXPECTED, in-band control-flow rejections — a
          // paused/disabled log source, writer-queue backpressure, maintenance
          // mode. These are not application faults, so record them as warnings
          // rather than "Application Error" entries with a synthetic stack trace
          // (which made routine disabled-source rejections look like crashes).
          auditMwLog.warn(`HTTP 503: ${req.method} ${req.path}`, errorData);
        } else {
          errorLog(new Error(`HTTP ${res.statusCode}: ${req.method} ${req.path}`), errorData, req.user, req);
        }
      }
    }
  });

  next();
}

// Determine if request should be audited in detail
// Machine-ingest firehose paths: one POST per EVENT for senders that cannot
// batch (a PAN-OS/Panorama HTTP server profile is the canonical case), at
// hundreds of requests per second per worker. Every accepted event is itself
// durably stored in security_logs — a per-POST audit entry duplicates that
// record into the 365-day audit log at firehose volume, and building it
// (header + body sanitisation + serialization) was measured as a top
// per-request CPU cost on the ingest hot path. Successful firehose POSTs are
// therefore NOT individually audited; FAILED ones (>=400 — bad credentials,
// oversize, malformed) still are, so probing and auth failures stay visible.
const INGEST_FIREHOSE_PREFIXES = [
  "/services/collector", "/api/hec", "/api/logs/ingest", "/api/agents/logs",
  "/api/otlp", "/api/siem/logs", "/api/v1/logs",
];
function isIngestFirehose(path: string): boolean {
  return INGEST_FIREHOSE_PREFIXES.some((p) => path.startsWith(p));
}

function shouldAuditRequest(req: Request, res: Response): boolean {
  if (isIngestFirehose(req.path) && res.statusCode < 400) return false;
  const auditPaths = [
    '/api/auth',
    '/api/users',
    '/api/tenants',
    '/api/ai-models',
    '/api/offenses',
    '/api/iocs',
    '/api/security',
    '/api/logs',
    '/api/search'
  ];

  const auditMethods = ['POST', 'PUT', 'PATCH', 'DELETE'];
  
  // Audit all write operations
  if (auditMethods.includes(req.method)) {
    return true;
  }

  // Audit specific sensitive read operations
  if (auditPaths.some(path => req.path.startsWith(path))) {
    return true;
  }

  // Audit failed requests
  if (res.statusCode >= 400) {
    return true;
  }

  return false;
}

// Determine if request is security-sensitive
function isSecuritySensitiveRequest(req: Request): boolean {
  const securityPaths = [
    '/api/auth',
    '/api/users',
    '/api/tenants',
    '/api/security',
    '/api/ai-models',
    '/api/logs/search'
  ];

  return securityPaths.some(path => req.path.startsWith(path));
}

// Get security severity based on request and response
function getSecuritySeverity(req: Request, res: Response): 'low' | 'medium' | 'high' | 'critical' {
  // Failed authentication attempts
  if (req.path.includes('/auth/login') && res.statusCode === 401) {
    return 'high';
  }

  // Unauthorized access attempts
  if (res.statusCode === 403) {
    return 'high';
  }

  // Admin operations
  if (req.path.includes('/users') && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
    return 'medium';
  }

  // Security configuration changes
  if (req.path.includes('/security') && ['POST', 'PUT', 'PATCH'].includes(req.method)) {
    return 'high';
  }

  // AI model configuration changes
  if (req.path.includes('/ai-models') && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
    return 'medium';
  }

  return 'low';
}

// Sanitize headers to remove sensitive information. Exported for the gate test.
//
// Two layers: a fixed list of the headers the server itself authenticates with,
// and a shape rule for anything whose NAME says it carries a credential. The
// fixed list alone missed x-node-secret, x-cluster-key, x-webhook-token,
// x-enrollment-token and x-auth-access-token — every one of them accepted by a
// handler in this codebase — so the cluster key and webhook tokens (hashed at
// rest precisely so they never sit in plaintext) were written verbatim into the
// 365-day audit log on every request that carried them.
export function sanitizeHeaders(headers: any): any {
  const sanitized = { ...headers };

  // Remove or mask sensitive headers
  const sensitiveHeaders = [
    'authorization',
    'proxy-authorization',
    'cookie',
    'set-cookie',
    'x-api-key',
    'x-auth-token',
    'x-auth-access-token',
    'x-node-secret',
    'x-cluster-key',
    'x-webhook-token',
    'x-enrollment-token',
    'x-agent-token',
    'x-forwarder-secret',
  ];
  for (const name of Object.keys(sanitized)) {
    if (/(secret|token|key|passw|credential|auth)/i.test(name) && !sensitiveHeaders.includes(name.toLowerCase())) {
      sanitized[name] = '[REDACTED]';
    }
  }

  sensitiveHeaders.forEach(header => {
    if (sanitized[header]) {
      sanitized[header] = '[REDACTED]';
    }
  });

  return sanitized;
}

// Sanitize request body to remove sensitive information
export function sanitizeRequestBody(body: any, _path: string): any {
  if (!body) return body;
  // Never spread a Buffer (raw-capture HEC bodies): one numeric key PER BYTE
  // — a 20 MB batch became a 20M-key clone per request, on 401s an
  // unauthenticated DoS lever. Summarize; raw log bytes are not audit material.
  if (Buffer.isBuffer(body)) return `[${body.length}-byte raw body omitted]`;
  if (typeof body === "string" && body.length > 2048) {
    return body.slice(0, 2048) + `…[truncated, ${body.length} bytes total]`;
  }
  // Delegate to the recursive, substring-based sanitizer (the same one the response
  // path uses). The old hand-rolled list redacted only password/currentPassword/
  // newPassword/apiKey/accessToken at the TOP LEVEL, so every OTHER secret field —
  // `token` (Splunk HEC), `secret` (webhook HMAC), `authToken`, `clientSecret`,
  // `awsSecretAccessKey`/`minioSecretKey`/`gcpServiceAccountJson` (cloud creds),
  // `connectionString` — and anything nested reached the 365-day audit log in
  // plaintext. sanitizeObject redacts every secret-bearing key at every depth.
  return sanitizeObject(body);
}

// Sanitize query parameters. Same redactor as the body: an exact top-level
// list (password/token/api_key/secret) let `?apiKey=`, `?apikey=`, `?key=`,
// `?access_token=` and any nested qs object (`a[token]=`) through into the
// 365-day audit log in plaintext, while the body path next to it had long
// since moved to substring matching at every depth.
export function sanitizeQuery(query: any): any {
  return sanitizeObject(query);
}

// Sanitize response body for error logging
function sanitizeResponseBody(body: any, statusCode: number): any {
  if (!body) return body;
  
  // Don't log full response bodies for successful requests to avoid noise
  if (statusCode < 400) {
    return { message: 'Success response body not logged' };
  }

  // For error responses, log but sanitize sensitive data
  if (typeof body === 'string') {
    try {
      const parsed = JSON.parse(body);
      return sanitizeObject(parsed);
    } catch {
      return body.length > 1000 ? body.substring(0, 1000) + '...[TRUNCATED]' : body;
    }
  }

  return sanitizeObject(body);
}

// Generic object sanitization
function sanitizeObject(obj: any): any {
  if (!obj || typeof obj !== 'object') return obj;
  // Never spread a Buffer (one key per byte — see sanitizeRequestBody); this
  // also covers Buffers NESTED inside a parsed body.
  if (Buffer.isBuffer(obj)) return `[${obj.length}-byte buffer omitted]`;

  const sanitized = Array.isArray(obj) ? [...obj] : { ...obj };

  Object.keys(sanitized).forEach(key => {
    const lowerKey = key.toLowerCase();
    
    // Substring match against the secret-bearing key names. `key` is broad by design
    // (apiKey/privateKey/secretKey…). The extra terms catch secrets whose key name
    // contains NONE of password/token/secret/key — notably `connectionString` and
    // `gcpServiceAccountJson` (cloud-storage creds) and `webhookUrl` (a bearer-secret
    // URL) — which otherwise slipped through into the 365-day audit log in plaintext.
    if (lowerKey.includes('password') ||
        lowerKey.includes('passwd') ||
        lowerKey.includes('token') ||
        lowerKey.includes('secret') ||
        lowerKey.includes('key') ||
        lowerKey.includes('credential') ||
        lowerKey.includes('connectionstring') ||
        lowerKey.includes('serviceaccount') ||
        lowerKey.includes('webhookurl') ||
        lowerKey === 'authorization') {
      sanitized[key] = '[REDACTED]';
    } else if (typeof sanitized[key] === 'object') {
      sanitized[key] = sanitizeObject(sanitized[key]);
    }
  });

  return sanitized;
}

// Middleware for performance monitoring
export function performanceMiddleware(req: Request, res: Response, next: NextFunction) {
  const startTime = process.hrtime();
  
  res.on('finish', () => {
    const [seconds, nanoseconds] = process.hrtime(startTime);
    const duration = seconds * 1000 + nanoseconds / 1000000;

    // Log slow requests (over 1 second)
    if (duration > 1000) {
      auditLog('slow_request', {
        method: req.method,
        path: req.path,
        duration,
        statusCode: res.statusCode,
        query: sanitizeQuery(req.query)
      }, req.user, req);
    }

    // Log very slow requests as potential issues
    if (duration > 5000) {
      securityLog('very_slow_request', {
        method: req.method,
        path: req.path,
        duration,
        statusCode: res.statusCode
      }, 'medium', req.user, req);
    }
  });

  next();
}

export default { requestContext, auditMiddleware, performanceMiddleware };