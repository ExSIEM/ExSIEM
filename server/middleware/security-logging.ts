import { securityLog, auditLog, performanceLog, errorLog } from '../logger';

export interface SecurityEventContext {
  eventType: SecurityEventType;
  severity: SecuritySeverity;
  source: SecuritySource;
  tenantId?: string;
  userId?: string;
  targetId?: string;
  threatLevel?: ThreatLevel;
  confidence?: number;
  iocCount?: number;
  affectedAssets?: string[];
  sourceIp?: string;
  userAgent?: string;
  metadata?: any;
}

export enum SecurityEventType {
  // Threat Detection Events
  THREAT_DETECTED = 'threat_detected',
  MALWARE_DETECTED = 'malware_detected',
  IOC_DETECTED = 'ioc_detected',
  SUSPICIOUS_ACTIVITY = 'suspicious_activity',
  ANOMALY_DETECTED = 'anomaly_detected',
  
  // Security Incidents
  SECURITY_INCIDENT_CREATED = 'security_incident_created',
  SECURITY_INCIDENT_ESCALATED = 'security_incident_escalated',
  SECURITY_INCIDENT_RESOLVED = 'security_incident_resolved',
  SECURITY_BREACH_DETECTED = 'security_breach_detected',
  
  // Alert Events
  SECURITY_ALERT_TRIGGERED = 'security_alert_triggered',
  CRITICAL_ALERT_GENERATED = 'critical_alert_generated',
  ALERT_ACKNOWLEDGED = 'alert_acknowledged',
  ALERT_DISMISSED = 'alert_dismissed',
  
  // Access Control Events
  UNAUTHORIZED_ACCESS_ATTEMPT = 'unauthorized_access_attempt',
  PRIVILEGE_ESCALATION_DETECTED = 'privilege_escalation_detected',
  TENANT_ISOLATION_VIOLATION = 'tenant_isolation_violation',
  SUSPICIOUS_LOGIN_PATTERN = 'suspicious_login_pattern',
  
  // Network Security Events
  NETWORK_INTRUSION_DETECTED = 'network_intrusion_detected',
  DDoS_ATTACK_DETECTED = 'ddos_attack_detected',
  PORT_SCAN_DETECTED = 'port_scan_detected',
  UNUSUAL_NETWORK_TRAFFIC = 'unusual_network_traffic',
  
  // File Security Events
  MALICIOUS_FILE_DETECTED = 'malicious_file_detected',
  FILE_INTEGRITY_VIOLATION = 'file_integrity_violation',
  SUSPICIOUS_FILE_UPLOAD = 'suspicious_file_upload',
  QUARANTINE_ACTION_TAKEN = 'quarantine_action_taken',
  
  // Intelligence Events
  MISP_IOC_IMPORTED = 'misp_ioc_imported',
  THREAT_INTEL_UPDATED = 'threat_intel_updated',
  THREAT_CORRELATION_FOUND = 'threat_correlation_found',
  THREAT_HUNTING_COMPLETED = 'threat_hunting_completed',
  
  // Compliance Events
  COMPLIANCE_VIOLATION_DETECTED = 'compliance_violation_detected',
  AUDIT_TRAIL_MODIFIED = 'audit_trail_modified',
  DATA_RETENTION_POLICY_VIOLATED = 'data_retention_policy_violated',
  REGULATORY_ALERT_GENERATED = 'regulatory_alert_generated'
}

export enum SecuritySeverity {
  CRITICAL = 'critical',
  HIGH = 'high',
  MEDIUM = 'medium',
  LOW = 'low',
  INFO = 'info'
}

export enum SecuritySource {
  AI_ANALYSIS = 'ai_analysis',
  LOG_ANALYSIS = 'log_analysis',
  FILE_SCANNER = 'file_scanner',
  NETWORK_MONITOR = 'network_monitor',
  USER_BEHAVIOR = 'user_behavior',
  THREAT_INTEL = 'threat_intel',
  SYSTEM_MONITOR = 'system_monitor',
  MISP_FEED = 'misp_feed',
  MANUAL_REVIEW = 'manual_review'
}

export enum ThreatLevel {
  CRITICAL = 'critical',
  HIGH = 'high',
  MEDIUM = 'medium',
  LOW = 'low',
  BENIGN = 'benign'
}

export interface ThreatIndicator {
  type: 'ip' | 'domain' | 'hash' | 'email' | 'url' | 'registry_key' | 'file_path';
  value: string;
  confidence: number;
  source: string;
}

export interface SecurityIncident {
  id: string;
  title: string;
  description: string;
  severity: SecuritySeverity;
  status: 'open' | 'investigating' | 'resolved' | 'closed';
  assignedTo?: string;
  tags: string[];
  artifacts: any[];
  timeline: SecurityEventContext[];
}

/**
 * Security Event Logging Service
 * Provides comprehensive logging for all security-related events in the SIEM system
 */
export class SecurityEventLogger {
  /**
   * Log a security event with full context and metadata
   */
  static logSecurityEvent(
    context: SecurityEventContext,
    description: string,
    user?: any,
    request?: any
  ): void {
    const {
      eventType,
      severity,
      source,
      tenantId,
      userId,
      targetId,
      threatLevel,
      confidence,
      iocCount,
      affectedAssets,
      sourceIp,
      userAgent,
      metadata
    } = context;

    const securityEventData = {
      eventType,
      severity,
      source,
      description,
      threatLevel,
      confidence,
      iocCount,
      affectedAssets: affectedAssets?.slice(0, 10), // Limit to first 10 for log size
      targetId,
      tenantId,
      sourceIp: sourceIp || request?.ip,
      userAgent: userAgent || request?.get?.('User-Agent'),
      metadata: this.sanitizeMetadata(metadata),
      timestamp: new Date().toISOString()
    };

    // Log to security logger
    securityLog(eventType, securityEventData, severity.toLowerCase() as 'low' | 'medium' | 'high' | 'critical', user, request);

    // Log to audit trail for critical and high severity events
    if ([SecuritySeverity.CRITICAL, SecuritySeverity.HIGH].includes(severity)) {
      auditLog(eventType, {
        ...securityEventData,
        auditCategory: 'security_event',
        criticality: 'high'
      }, user);
    }

    // Log performance metrics for threat detection operations
    if (this.isThreatDetectionEvent(eventType)) {
      performanceLog(`security_${eventType}`, Date.now(), {
        severity,
        source,
        confidence,
        iocCount,
        tenantId
      }, user);
    }
  }

  /**
   * Log threat detection event with detailed analysis
   */
  static logThreatDetection(
    threatType: string,
    severity: SecuritySeverity,
    indicators: ThreatIndicator[],
    affectedAssets: string[],
    analysisDetails: any,
    user?: any,
    tenantId?: string,
    request?: any
  ): void {
    this.logSecurityEvent({
      eventType: SecurityEventType.THREAT_DETECTED,
      severity,
      source: SecuritySource.AI_ANALYSIS,
      tenantId,
      userId: user?.id,
      threatLevel: severity === SecuritySeverity.CRITICAL ? ThreatLevel.CRITICAL :
                   severity === SecuritySeverity.HIGH ? ThreatLevel.HIGH :
                   severity === SecuritySeverity.MEDIUM ? ThreatLevel.MEDIUM : ThreatLevel.LOW,
      confidence: analysisDetails?.confidence || 0.8,
      iocCount: indicators.length,
      affectedAssets,
      metadata: {
        threatType,
        indicators: indicators.map(ind => ({
          type: ind.type,
          value: this.obfuscateIndicator(ind.value, ind.type),
          confidence: ind.confidence,
          source: ind.source
        })),
        analysisEngine: analysisDetails?.engine || 'ai_model',
        analysisVersion: analysisDetails?.version || '1.0',
        correlationId: analysisDetails?.correlationId
      }
    }, `Threat detected: ${threatType} with ${indicators.length} IOCs affecting ${affectedAssets.length} assets`, user, request);
  }

  /**
   * Log IOC detection with threat intelligence context
   */
  static logIOCDetection(
    iocType: string,
    iocValue: string,
    confidence: number,
    source: SecuritySource,
    threatContext: any,
    user?: any,
    tenantId?: string,
    request?: any
  ): void {
    this.logSecurityEvent({
      eventType: SecurityEventType.IOC_DETECTED,
      severity: confidence > 0.8 ? SecuritySeverity.HIGH : 
                confidence > 0.6 ? SecuritySeverity.MEDIUM : SecuritySeverity.LOW,
      source,
      tenantId,
      userId: user?.id,
      confidence,
      iocCount: 1,
      metadata: {
        iocType,
        iocValue: this.obfuscateIndicator(iocValue, iocType),
        threatContext: {
          category: threatContext?.category,
          family: threatContext?.family,
          tags: threatContext?.tags?.slice(0, 5), // Limit tags
          references: threatContext?.references?.slice(0, 3), // Limit references
          mispEventId: threatContext?.mispEventId
        },
        detectionEngine: threatContext?.detectionEngine || 'pattern_matcher'
      }
    }, `IOC detected: ${iocType} with confidence ${confidence}`, user, request);
  }

  /**
   * Log security incident creation and updates
   */
  static logSecurityIncident(
    action: 'created' | 'updated' | 'escalated' | 'resolved' | 'closed',
    incident: SecurityIncident,
    changedFields: string[] = [],
    user?: any,
    request?: any
  ): void {
    const eventType = action === 'created' ? SecurityEventType.SECURITY_INCIDENT_CREATED :
                     action === 'escalated' ? SecurityEventType.SECURITY_INCIDENT_ESCALATED :
                     action === 'resolved' ? SecurityEventType.SECURITY_INCIDENT_RESOLVED :
                     SecurityEventType.SECURITY_INCIDENT_CREATED;

    this.logSecurityEvent({
      eventType,
      severity: incident.severity,
      source: SecuritySource.MANUAL_REVIEW,
      tenantId: incident.id, // Assuming incident ID can help identify tenant
      userId: user?.id,
      targetId: incident.id,
      metadata: {
        incidentTitle: incident.title,
        incidentStatus: incident.status,
        assignedTo: incident.assignedTo,
        changedFields,
        artifactCount: incident.artifacts?.length || 0,
        tags: incident.tags?.slice(0, 5),
        timelineEvents: incident.timeline?.length || 0,
        action
      }
    }, `Security incident ${action}: ${incident.title} [${incident.status}]`, user, request);
  }

  /**
   * Log security alert generation and management
   */
  static logSecurityAlert(
    alertType: string,
    severity: SecuritySeverity,
    alertData: any,
    action: 'triggered' | 'acknowledged' | 'dismissed' | 'escalated',
    user?: any,
    tenantId?: string,
    request?: any
  ): void {
    const eventType = action === 'triggered' ? SecurityEventType.SECURITY_ALERT_TRIGGERED :
                     action === 'acknowledged' ? SecurityEventType.ALERT_ACKNOWLEDGED :
                     SecurityEventType.ALERT_DISMISSED;

    this.logSecurityEvent({
      eventType,
      severity,
      source: SecuritySource.SYSTEM_MONITOR,
      tenantId,
      userId: user?.id,
      targetId: alertData?.id,
      metadata: {
        alertType,
        alertRule: alertData?.rule,
        threshold: alertData?.threshold,
        actualValue: alertData?.actualValue,
        frequency: alertData?.frequency,
        suppressionTime: alertData?.suppressionTime,
        notificationsSent: alertData?.notificationsSent,
        action
      }
    }, `Security alert ${action}: ${alertType} (${severity})`, user, request);
  }

  /**
   * Log file security events
   */
  static logFileSecurity(
    eventType: SecurityEventType,
    fileName: string,
    fileHash: string,
    scanResults: any,
    user?: any,
    tenantId?: string,
    request?: any
  ): void {
    this.logSecurityEvent({
      eventType,
      severity: scanResults?.malicious ? SecuritySeverity.HIGH : SecuritySeverity.LOW,
      source: SecuritySource.FILE_SCANNER,
      tenantId,
      userId: user?.id,
      metadata: {
        fileName: fileName.substring(0, 100), // Limit filename length
        fileHash: fileHash.substring(0, 64), // SHA256 hash max
        fileSize: scanResults?.fileSize,
        scanEngine: scanResults?.engine,
        virusDefinitionVersion: scanResults?.definitionVersion,
        threatName: scanResults?.threatName,
        quarantined: scanResults?.quarantined,
        scanDuration: scanResults?.duration
      }
    }, `File security event: ${fileName} - ${scanResults?.threatName || 'Clean'}`, user, request);
  }

  /**
   * Log MISP and threat intelligence events
   */
  static logThreatIntelligence(
    action: 'imported' | 'updated' | 'correlated' | 'enriched',
    source: string,
    dataCount: number,
    threatTypes: string[],
    user?: any,
    tenantId?: string
  ): void {
    const eventType = action === 'imported' ? SecurityEventType.MISP_IOC_IMPORTED :
                     action === 'updated' ? SecurityEventType.THREAT_INTEL_UPDATED :
                     SecurityEventType.THREAT_CORRELATION_FOUND;

    this.logSecurityEvent({
      eventType,
      severity: SecuritySeverity.INFO,
      source: SecuritySource.THREAT_INTEL,
      tenantId,
      userId: user?.id,
      metadata: {
        action,
        source,
        dataCount,
        threatTypes: threatTypes.slice(0, 10), // Limit threat types
        synchronizationTime: new Date().toISOString()
      }
    }, `Threat intelligence ${action}: ${dataCount} indicators from ${source}`, user);
  }

  /**
   * Log compliance and regulatory events
   */
  static logComplianceEvent(
    violationType: string,
    regulation: string,
    severity: SecuritySeverity,
    details: any,
    user?: any,
    tenantId?: string,
    request?: any
  ): void {
    this.logSecurityEvent({
      eventType: SecurityEventType.COMPLIANCE_VIOLATION_DETECTED,
      severity,
      source: SecuritySource.SYSTEM_MONITOR,
      tenantId,
      userId: user?.id,
      metadata: {
        violationType,
        regulation,
        policyId: details?.policyId,
        requirement: details?.requirement,
        actualValue: details?.actualValue,
        expectedValue: details?.expectedValue,
        remediation: details?.remediation,
        deadline: details?.deadline
      }
    }, `Compliance violation: ${violationType} (${regulation})`, user, request);
  }

  /**
   * Log network security events
   */
  static logNetworkSecurity(
    eventType: SecurityEventType,
    sourceIP: string,
    targetIP: string,
    protocol: string,
    severity: SecuritySeverity,
    networkDetails: any,
    user?: any,
    tenantId?: string
  ): void {
    this.logSecurityEvent({
      eventType,
      severity,
      source: SecuritySource.NETWORK_MONITOR,
      tenantId,
      sourceIp: sourceIP,
      metadata: {
        targetIP,
        protocol,
        port: networkDetails?.port,
        payloadSize: networkDetails?.payloadSize,
        sessionDuration: networkDetails?.sessionDuration,
        packets: networkDetails?.packets,
        signature: networkDetails?.signature,
        ruleId: networkDetails?.ruleId,
        geoLocation: networkDetails?.geoLocation
      }
    }, `Network security event: ${eventType} from ${sourceIP} to ${targetIP}`, user);
  }

  /**
   * Create security event correlation
   */
  static logEventCorrelation(
    correlatedEvents: string[],
    correlationRule: string,
    confidence: number,
    user?: any,
    tenantId?: string
  ): void {
    this.logSecurityEvent({
      eventType: SecurityEventType.THREAT_CORRELATION_FOUND,
      severity: confidence > 0.8 ? SecuritySeverity.HIGH : SecuritySeverity.MEDIUM,
      source: SecuritySource.AI_ANALYSIS,
      tenantId,
      userId: user?.id,
      confidence,
      metadata: {
        correlatedEvents: correlatedEvents.slice(0, 20), // Limit events
        correlationRule,
        timeWindow: '1hour', // Could be configurable
        algorithm: 'pattern_matching',
        correlationId: `corr_${Date.now()}`
      }
    }, `Event correlation detected: ${correlatedEvents.length} events matched rule ${correlationRule}`, user);
  }

  /**
   * Private helper methods
   */
  private static sanitizeMetadata(metadata: any): any {
    if (!metadata) return metadata;
    
    const sanitized = { ...metadata };
    // Lowercased once — the prior version re-lowercased each constant on
    // every key check (N keys × M fields per object).
    const sensitiveFieldsLc = [
      'password', 'token', 'key', 'secret', 'credential',
      'apikey', 'accesstoken', 'authtoken', 'sessionid'
    ];

    Object.keys(sanitized).forEach(key => {
      const keyLc = key.toLowerCase();
      if (sensitiveFieldsLc.some(field => keyLc.includes(field))) {
        sanitized[key] = '[REDACTED]';
      } else if (typeof sanitized[key] === 'object' && sanitized[key] !== null) {
        sanitized[key] = this.sanitizeMetadata(sanitized[key]);
      }
    });
    
    return sanitized;
  }

  private static obfuscateIndicator(value: string, type: string): string {
    switch (type) {
      case 'ip':
        const ipParts = value.split('.');
        return ipParts.length === 4 ? `${ipParts[0]}.${ipParts[1]}.xxx.xxx` : value;
      case 'email':
        const emailParts = value.split('@');
        return emailParts.length === 2 ? `${emailParts[0].substring(0, 3)}***@${emailParts[1]}` : value;
      case 'domain':
        return value.length > 10 ? `${value.substring(0, 5)}***${value.substring(value.length - 5)}` : value;
      case 'hash':
        return value.length > 16 ? `${value.substring(0, 8)}***${value.substring(value.length - 8)}` : value;
      default:
        return value.length > 20 ? `${value.substring(0, 10)}***` : value;
    }
  }

  private static isThreatDetectionEvent(eventType: SecurityEventType): boolean {
    return [
      SecurityEventType.THREAT_DETECTED,
      SecurityEventType.MALWARE_DETECTED,
      SecurityEventType.IOC_DETECTED,
      SecurityEventType.ANOMALY_DETECTED,
      SecurityEventType.SUSPICIOUS_ACTIVITY
    ].includes(eventType);
  }
}

// Specialized security loggers for different security domains
export const ThreatDetectionLogger = {
  logThreatFound: (
    threatType: string,
    severity: SecuritySeverity,
    indicators: ThreatIndicator[],
    affectedAssets: string[],
    analysisDetails: any,
    user?: any,
    tenantId?: string,
    request?: any
  ) => SecurityEventLogger.logThreatDetection(threatType, severity, indicators, affectedAssets, analysisDetails, user, tenantId, request),
  
  logSuspiciousActivity: (
    activityType: string,
    severity: SecuritySeverity,
    details: any,
    user?: any,
    tenantId?: string,
    request?: any
  ) => SecurityEventLogger.logSecurityEvent({
    eventType: SecurityEventType.SUSPICIOUS_ACTIVITY,
    severity,
    source: SecuritySource.USER_BEHAVIOR,
    tenantId,
    userId: user?.id,
    metadata: { activityType, ...details }
  }, `Suspicious activity detected: ${activityType}`, user, request)
};

export const IncidentLogger = {
  logIncidentCreated: (incident: SecurityIncident, user?: any, request?: any) =>
    SecurityEventLogger.logSecurityIncident('created', incident, [], user, request),
  
  logIncidentEscalated: (incident: SecurityIncident, user?: any, request?: any) =>
    SecurityEventLogger.logSecurityIncident('escalated', incident, ['severity'], user, request),
  
  logIncidentResolved: (incident: SecurityIncident, user?: any, request?: any) =>
    SecurityEventLogger.logSecurityIncident('resolved', incident, ['status'], user, request)
};

export const ComplianceLogger = {
  logViolation: (violationType: string, regulation: string, severity: SecuritySeverity, details: any, user?: any, tenantId?: string, request?: any) =>
    SecurityEventLogger.logComplianceEvent(violationType, regulation, severity, details, user, tenantId, request)
};

export default SecurityEventLogger;