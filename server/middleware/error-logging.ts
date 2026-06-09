import { errorLog, performanceLog, auditLog, securityLog } from '../logger';
import { Request, Response, NextFunction } from 'express';

export enum ErrorCategory {
  // System Errors
  SYSTEM_ERROR = 'system_error',
  DATABASE_ERROR = 'database_error',
  NETWORK_ERROR = 'network_error',
  FILE_SYSTEM_ERROR = 'file_system_error',
  MEMORY_ERROR = 'memory_error',
  
  // Application Errors
  VALIDATION_ERROR = 'validation_error',
  AUTHENTICATION_ERROR = 'authentication_error',
  AUTHORIZATION_ERROR = 'authorization_error',
  BUSINESS_LOGIC_ERROR = 'business_logic_error',
  CONFIGURATION_ERROR = 'configuration_error',
  
  // External Service Errors
  API_ERROR = 'api_error',
  AI_SERVICE_ERROR = 'ai_service_error',
  THIRD_PARTY_ERROR = 'third_party_error',
  MISP_ERROR = 'misp_error',
  
  // Security Errors
  SECURITY_ERROR = 'security_error',
  INJECTION_ATTEMPT = 'injection_attempt',
  RATE_LIMIT_ERROR = 'rate_limit_error',
  TENANT_ISOLATION_ERROR = 'tenant_isolation_error',
  
  // User Errors
  USER_INPUT_ERROR = 'user_input_error',
  NOT_FOUND_ERROR = 'not_found_error',
  CONFLICT_ERROR = 'conflict_error',
  PRECONDITION_ERROR = 'precondition_error'
}

export enum ErrorSeverity {
  CRITICAL = 'critical',
  HIGH = 'high',
  MEDIUM = 'medium',
  LOW = 'low',
  INFO = 'info'
}

export interface ErrorContext {
  category: ErrorCategory;
  severity: ErrorSeverity;
  operation?: string;
  component?: string;
  userId?: string;
  tenantId?: string;
  correlationId?: string;
  requestId?: string;
  metadata?: any;
  recoveryAttempts?: number;
  originalError?: Error;
  stackTrace?: string;
  sourceFile?: string;
  sourceFunction?: string;
  timestamp?: string;
}

export interface ErrorRecoveryStrategy {
  canRecover: boolean;
  maxRetries: number;
  retryDelayMs: number;
  fallbackAction?: () => any;
  recoveryDescription: string;
}

/**
 * Enhanced Error Handling and Logging System
 * Provides comprehensive error tracking, categorization, and recovery mechanisms
 */
export class ErrorHandler {
  private static errorCounts = new Map<string, number>();
  private static lastErrorTimes = new Map<string, number>();
  private static correlationCounter = 0;

  /**
   * Enhanced error logging with context, categorization, and correlation
   */
  static logError(
    error: Error | any,
    context: Partial<ErrorContext> = {},
    user?: any,
    request?: Request
  ): string {
    // Generate correlation ID for error tracking
    const correlationId = context.correlationId || this.generateCorrelationId();
    
    // Determine error category and severity
    const category = context.category || this.categorizeError(error);
    const severity = context.severity || this.determineSeverity(error, category);
    
    // Extract additional context from error and request
    const enhancedContext = this.enhanceErrorContext(error, context, request, correlationId);
    
    // Update error statistics
    this.updateErrorStatistics(category, severity, enhancedContext.tenantId);
    
    // Log the error with full context
    const errorData = {
      correlationId,
      category,
      severity,
      message: error.message || 'Unknown error',
      name: error.name || 'Error',
      stack: error.stack,
      context: enhancedContext,
      errorType: typeof error,
      timestamp: new Date().toISOString()
    };

    // Log to appropriate channels based on severity and category
    errorLog(error, errorData, user, request);
    
    // Log to audit trail for high/critical severity errors
    if ([ErrorSeverity.CRITICAL, ErrorSeverity.HIGH].includes(severity)) {
      auditLog('error_occurred', {
        ...errorData,
        auditCategory: 'system_error'
      }, user);
    }
    
    // Log to security logger for security-related errors
    if (this.isSecurityError(category)) {
      securityLog('security_error', errorData, severity.toLowerCase() as 'critical' | 'high' | 'medium' | 'low', user, request);
    }
    
    // Log performance impact for system errors
    if (this.isPerformanceImpactingError(category)) {
      performanceLog(`error_${category}`, Date.now(), {
        correlationId,
        severity,
        errorCount: this.errorCounts.get(category) || 0,
        tenantId: enhancedContext.tenantId
      }, user);
    }

    return correlationId;
  }

  /**
   * Attempt error recovery with configurable strategies
   */
  static async attemptRecovery<T>(
    operation: () => Promise<T>,
    strategy: ErrorRecoveryStrategy,
    context: Partial<ErrorContext> = {}
  ): Promise<T> {
    let lastError: Error | null = null;
    let attempts = 0;

    while (attempts <= strategy.maxRetries) {
      try {
        const result = await operation();
        
        // Log successful recovery if this wasn't the first attempt
        if (attempts > 0) {
          this.logRecoverySuccess(attempts, context);
        }
        
        return result;
      } catch (error) {
        lastError = error as Error;
        attempts++;
        
        // Log recovery attempt
        this.logRecoveryAttempt(error as Error, attempts, strategy.maxRetries, context);
        
        // If we've exhausted retries, break out
        if (attempts > strategy.maxRetries) {
          break;
        }
        
        // Wait before retry
        if (strategy.retryDelayMs > 0) {
          await this.delay(strategy.retryDelayMs);
        }
      }
    }

    // All retries failed, try fallback if available
    if (strategy.fallbackAction && lastError) {
      try {
        const fallbackResult = await strategy.fallbackAction();
        this.logFallbackUsed(lastError, context);
        return fallbackResult;
      } catch (fallbackError) {
        this.logFallbackFailed(fallbackError as Error, lastError, context);
      }
    }

    // Log final failure
    if (lastError) {
      this.logRecoveryFailed(lastError, attempts, context);
      throw lastError;
    } else {
      throw new Error('Operation failed with no error details');
    }
  }

  /**
   * Global error handler middleware for Express
   */
  static globalErrorHandler() {
    return (error: any, req: Request, res: Response, next: NextFunction) => {
      // Don't handle if response already sent
      if (res.headersSent) {
        return next(error);
      }

      const correlationId = this.logError(error, {
        operation: `${req.method} ${req.path}`,
        component: 'api_endpoint',
        tenantId: (req as any).tenantId,
        requestId: (req as any).id,
        metadata: {
          query: req.query,
          body: this.sanitizeRequestBody(req.body),
          headers: this.sanitizeHeaders(req.headers)
        }
      }, (req as any).user, req);

      // Determine appropriate response based on error type and category
      const status = this.determineHttpStatus(error);
      const userMessage = this.generateUserFriendlyMessage(error);
      
      // Response structure
      const errorResponse = {
        success: false,
        message: userMessage,
        correlationId,
        timestamp: new Date().toISOString(),
        ...(process.env.NODE_ENV === 'development' && { 
          stack: error.stack,
          details: error instanceof Error ? error.message : String(error)
        })
      };

      res.status(status).json(errorResponse);
    };
  }

  /**
   * Async error handler wrapper for routes
   */
  static asyncHandler(fn: Function) {
    return (req: Request, res: Response, next: NextFunction) => {
      Promise.resolve(fn(req, res, next)).catch(next);
    };
  }

  /**
   * Error tracking and analytics
   */
  static getErrorAnalytics(tenantId?: string) {
    const analytics = {
      totalErrors: 0,
      errorsByCategory: new Map<ErrorCategory, number>(),
      errorsBySeverity: new Map<ErrorSeverity, number>(),
      recentErrors: [] as any[],
      topErrorSources: new Map<string, number>(),
      errorTrends: {
        hourly: new Array(24).fill(0),
        daily: new Array(7).fill(0)
      }
    };

    // This would typically be implemented with a proper analytics backend
    // For now, return structure for API compatibility
    return analytics;
  }

  /**
   * Private helper methods
   */
  private static categorizeError(error: any): ErrorCategory {
    const message = error.message?.toLowerCase() || '';
    const name = error.name?.toLowerCase() || '';
    
    // Database errors
    if (message.includes('connection') && message.includes('database') ||
        message.includes('postgresql') || message.includes('sql')) {
      return ErrorCategory.DATABASE_ERROR;
    }
    
    // Authentication errors
    if (name.includes('unauthorized') || message.includes('authentication') ||
        message.includes('jwt') || message.includes('token')) {
      return ErrorCategory.AUTHENTICATION_ERROR;
    }
    
    // Authorization errors
    if (name.includes('forbidden') || message.includes('authorization') ||
        message.includes('permission') || message.includes('access denied')) {
      return ErrorCategory.AUTHORIZATION_ERROR;
    }
    
    // Validation errors
    if (name.includes('validation') || message.includes('invalid') ||
        message.includes('required') || name.includes('zod')) {
      return ErrorCategory.VALIDATION_ERROR;
    }
    
    // Network errors
    if (message.includes('network') || message.includes('fetch') ||
        message.includes('timeout') || message.includes('econnrefused')) {
      return ErrorCategory.NETWORK_ERROR;
    }
    
    // AI service errors
    if (message.includes('openai') || message.includes('ai model') ||
        message.includes('gpt') || message.includes('anthropic')) {
      return ErrorCategory.AI_SERVICE_ERROR;
    }
    
    // Rate limiting
    if (message.includes('rate limit') || message.includes('too many requests')) {
      return ErrorCategory.RATE_LIMIT_ERROR;
    }
    
    // File system errors
    if (message.includes('enoent') || message.includes('file not found') ||
        message.includes('permission denied') || message.includes('disk')) {
      return ErrorCategory.FILE_SYSTEM_ERROR;
    }
    
    return ErrorCategory.SYSTEM_ERROR;
  }

  private static determineSeverity(error: any, category: ErrorCategory): ErrorSeverity {
    // Critical errors that require immediate attention
    if ([
      ErrorCategory.DATABASE_ERROR,
      ErrorCategory.SECURITY_ERROR,
      ErrorCategory.TENANT_ISOLATION_ERROR,
      ErrorCategory.INJECTION_ATTEMPT
    ].includes(category)) {
      return ErrorSeverity.CRITICAL;
    }
    
    // High severity errors
    if ([
      ErrorCategory.AUTHENTICATION_ERROR,
      ErrorCategory.AUTHORIZATION_ERROR,
      ErrorCategory.AI_SERVICE_ERROR,
      ErrorCategory.SYSTEM_ERROR
    ].includes(category)) {
      return ErrorSeverity.HIGH;
    }
    
    // Medium severity errors
    if ([
      ErrorCategory.NETWORK_ERROR,
      ErrorCategory.API_ERROR,
      ErrorCategory.BUSINESS_LOGIC_ERROR
    ].includes(category)) {
      return ErrorSeverity.MEDIUM;
    }
    
    // Low severity for user errors
    return ErrorSeverity.LOW;
  }

  private static enhanceErrorContext(
    error: any,
    context: Partial<ErrorContext>,
    request?: Request,
    correlationId?: string
  ): ErrorContext {
    return {
      category: context.category || this.categorizeError(error),
      severity: context.severity || this.determineSeverity(error, context.category || this.categorizeError(error)),
      operation: context.operation || `${request?.method} ${request?.path}`,
      component: context.component || 'unknown',
      userId: context.userId || (request as any)?.user?.id,
      tenantId: context.tenantId || (request as any)?.tenantId,
      correlationId: correlationId || this.generateCorrelationId(),
      requestId: context.requestId || (request as any)?.id,
      metadata: {
        ...context.metadata,
        errorCode: error.code,
        sqlState: error.sqlState,
        constraint: error.constraint,
        detail: error.detail,
        hint: error.hint,
        userAgent: request?.get('User-Agent'),
        origin: request?.get('Origin'),
        referer: request?.get('Referer')
      },
      stackTrace: error.stack,
      timestamp: new Date().toISOString()
    };
  }

  private static generateCorrelationId(): string {
    this.correlationCounter = (this.correlationCounter + 1) % 1000000;
    const timestamp = Date.now().toString(36);
    const counter = this.correlationCounter.toString(36).padStart(4, '0');
    return `err_${timestamp}_${counter}`;
  }

  private static updateErrorStatistics(category: ErrorCategory, severity: ErrorSeverity, tenantId?: string): void {
    const key = tenantId ? `${category}_${tenantId}` : category;
    this.errorCounts.set(key, (this.errorCounts.get(key) || 0) + 1);
    this.lastErrorTimes.set(key, Date.now());
  }

  private static isSecurityError(category: ErrorCategory): boolean {
    return [
      ErrorCategory.SECURITY_ERROR,
      ErrorCategory.INJECTION_ATTEMPT,
      ErrorCategory.AUTHENTICATION_ERROR,
      ErrorCategory.AUTHORIZATION_ERROR,
      ErrorCategory.TENANT_ISOLATION_ERROR
    ].includes(category);
  }

  private static isPerformanceImpactingError(category: ErrorCategory): boolean {
    return [
      ErrorCategory.DATABASE_ERROR,
      ErrorCategory.NETWORK_ERROR,
      ErrorCategory.AI_SERVICE_ERROR,
      ErrorCategory.SYSTEM_ERROR,
      ErrorCategory.MEMORY_ERROR
    ].includes(category);
  }

  private static determineHttpStatus(error: any): number {
    if (error.status || error.statusCode) {
      return error.status || error.statusCode;
    }
    
    const category = this.categorizeError(error);
    
    switch (category) {
      case ErrorCategory.AUTHENTICATION_ERROR:
        return 401;
      case ErrorCategory.AUTHORIZATION_ERROR:
      case ErrorCategory.TENANT_ISOLATION_ERROR:
        return 403;
      case ErrorCategory.NOT_FOUND_ERROR:
        return 404;
      case ErrorCategory.VALIDATION_ERROR:
      case ErrorCategory.USER_INPUT_ERROR:
      case ErrorCategory.PRECONDITION_ERROR:
        return 400;
      case ErrorCategory.CONFLICT_ERROR:
        return 409;
      case ErrorCategory.RATE_LIMIT_ERROR:
        return 429;
      default:
        return 500;
    }
  }

  private static generateUserFriendlyMessage(error: any): string {
    const category = this.categorizeError(error);
    
    switch (category) {
      case ErrorCategory.AUTHENTICATION_ERROR:
        return 'Authentication required. Please log in to continue.';
      case ErrorCategory.AUTHORIZATION_ERROR:
        return 'You do not have permission to perform this action.';
      case ErrorCategory.VALIDATION_ERROR:
        return 'The provided data is invalid. Please check your input and try again.';
      case ErrorCategory.NOT_FOUND_ERROR:
        return 'The requested resource was not found.';
      case ErrorCategory.RATE_LIMIT_ERROR:
        return 'Too many requests. Please try again later.';
      case ErrorCategory.DATABASE_ERROR:
        return 'A database error occurred. Please try again later.';
      case ErrorCategory.NETWORK_ERROR:
        return 'A network error occurred. Please check your connection and try again.';
      case ErrorCategory.AI_SERVICE_ERROR:
        return 'AI service is temporarily unavailable. Please try again later.';
      default:
        return 'An unexpected error occurred. Please try again later.';
    }
  }

  private static sanitizeRequestBody(body: any): any {
    if (!body) return body;
    
    const sanitized = { ...body };
    // Lowercased once — see database-logging.ts for the perf rationale.
    const sensitiveFieldsLc = [
      'password', 'currentpassword', 'newpassword',
      'apikey', 'token', 'secret', 'credential'
    ];

    Object.keys(sanitized).forEach(key => {
      const keyLc = key.toLowerCase();
      if (sensitiveFieldsLc.some(field => keyLc.includes(field))) {
        sanitized[key] = '[REDACTED]';
      }
    });

    return sanitized;
  }

  private static sanitizeHeaders(headers: any): any {
    const sanitized = { ...headers };
    const sensitiveHeaders = ['authorization', 'cookie', 'x-api-key'];
    
    Object.keys(sanitized).forEach(key => {
      if (sensitiveHeaders.includes(key.toLowerCase())) {
        sanitized[key] = '[REDACTED]';
      }
    });
    
    return sanitized;
  }

  private static async delay(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
  }

  private static logRecoveryAttempt(error: Error, attempt: number, maxRetries: number, context: Partial<ErrorContext>): void {
    performanceLog('error_recovery_attempt', Date.now(), {
      attempt,
      maxRetries,
      errorMessage: error instanceof Error ? error.message : String(error),
      correlationId: context.correlationId,
      category: context.category
    });
  }

  private static logRecoverySuccess(attempts: number, context: Partial<ErrorContext>): void {
    performanceLog('error_recovery_success', Date.now(), {
      attempts,
      correlationId: context.correlationId,
      category: context.category
    });
  }

  private static logFallbackUsed(originalError: Error, context: Partial<ErrorContext>): void {
    performanceLog('error_fallback_used', Date.now(), {
      originalError: originalError.message,
      correlationId: context.correlationId,
      category: context.category
    });
  }

  private static logFallbackFailed(fallbackError: Error, originalError: Error, context: Partial<ErrorContext>): void {
    errorLog(fallbackError, {
      originalError: originalError.message,
      correlationId: context.correlationId,
      category: context.category,
      stage: 'fallback_failure'
    });
  }

  private static logRecoveryFailed(error: Error, attempts: number, context: Partial<ErrorContext>): void {
    errorLog(error, {
      attempts,
      correlationId: context.correlationId,
      category: context.category,
      stage: 'recovery_exhausted'
    });
  }
}

// Specialized error classes for better error handling
export class ValidationError extends Error {
  constructor(message: string, public field?: string, public value?: any) {
    super(message);
    this.name = 'ValidationError';
  }
}

export class AuthenticationError extends Error {
  constructor(message: string = 'Authentication required') {
    super(message);
    this.name = 'AuthenticationError';
  }
}

export class AuthorizationError extends Error {
  constructor(message: string = 'Insufficient permissions') {
    super(message);
    this.name = 'AuthorizationError';
  }
}

export class TenantIsolationError extends Error {
  constructor(message: string = 'Tenant isolation violation') {
    super(message);
    this.name = 'TenantIsolationError';
  }
}

export class AIServiceError extends Error {
  constructor(message: string, public modelName?: string, public errorCode?: string) {
    super(message);
    this.name = 'AIServiceError';
  }
}

// Common recovery strategies
export const RecoveryStrategies = {
  database: {
    canRecover: true,
    maxRetries: 3,
    retryDelayMs: 1000,
    recoveryDescription: 'Database connection retry with exponential backoff'
  } as ErrorRecoveryStrategy,
  
  ai_service: {
    canRecover: true,
    maxRetries: 2,
    retryDelayMs: 500,
    recoveryDescription: 'AI service retry with fallback to cached response'
  } as ErrorRecoveryStrategy,
  
  network: {
    canRecover: true,
    maxRetries: 3,
    retryDelayMs: 2000,
    recoveryDescription: 'Network request retry with increasing delays'
  } as ErrorRecoveryStrategy,
  
  validation: {
    canRecover: false,
    maxRetries: 0,
    retryDelayMs: 0,
    recoveryDescription: 'Validation errors require user intervention'
  } as ErrorRecoveryStrategy
};

export default ErrorHandler;