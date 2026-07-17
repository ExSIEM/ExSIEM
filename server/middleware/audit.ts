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
  let responseSize = 0;

  // Capture response data
  res.send = function(data: any) {
    responseBody = data;
    responseSize = Buffer.isBuffer(data) ? data.length : Buffer.byteLength(data || '', 'utf8');
    return originalSend.call(this, data);
  };

  res.json = function(data: any) {
    responseBody = data;
    responseSize = Buffer.byteLength(JSON.stringify(data || {}), 'utf8');
    return originalJson.call(this, data);
  };

  // Log when response finishes
  res.on('finish', () => {
    const [seconds, nanoseconds] = process.hrtime(startTime);
    const duration = seconds * 1000 + nanoseconds / 1000000; // Convert to milliseconds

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
        query: req.query,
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
        query: req.query,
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
function shouldAuditRequest(req: Request, res: Response): boolean {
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

// Sanitize headers to remove sensitive information
function sanitizeHeaders(headers: any): any {
  const sanitized = { ...headers };
  
  // Remove or mask sensitive headers
  const sensitiveHeaders = [
    'authorization',
    'cookie',
    'set-cookie',
    'x-api-key',
    'x-auth-token'
  ];

  sensitiveHeaders.forEach(header => {
    if (sanitized[header]) {
      sanitized[header] = '[REDACTED]';
    }
  });

  return sanitized;
}

// Sanitize request body to remove sensitive information
function sanitizeRequestBody(body: any, path: string): any {
  if (!body) return body;

  const sanitized = { ...body };

  // Always remove passwords
  if (sanitized.password) {
    sanitized.password = '[REDACTED]';
  }
  
  if (sanitized.currentPassword) {
    sanitized.currentPassword = '[REDACTED]';
  }
  
  if (sanitized.newPassword) {
    sanitized.newPassword = '[REDACTED]';
  }

  // Remove API keys and tokens
  if (sanitized.apiKey) {
    sanitized.apiKey = '[REDACTED]';
  }
  
  if (sanitized.accessToken) {
    sanitized.accessToken = '[REDACTED]';
  }

  // Remove sensitive AI model configuration
  if (path.includes('/ai-models') && sanitized.apiKey) {
    sanitized.apiKey = '[REDACTED]';
  }

  return sanitized;
}

// Sanitize query parameters
function sanitizeQuery(query: any): any {
  const sanitized = { ...query };
  
  const sensitiveParams = ['password', 'token', 'api_key', 'secret'];
  
  sensitiveParams.forEach(param => {
    if (sanitized[param]) {
      sanitized[param] = '[REDACTED]';
    }
  });

  return sanitized;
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

  const sanitized = Array.isArray(obj) ? [...obj] : { ...obj };

  Object.keys(sanitized).forEach(key => {
    const lowerKey = key.toLowerCase();
    
    if (lowerKey.includes('password') || 
        lowerKey.includes('token') || 
        lowerKey.includes('secret') ||
        lowerKey.includes('key')) {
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
        query: req.query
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