# Security Event Logging Integration Guide

This guide demonstrates how to integrate the comprehensive security event logging system with ExSIEM's existing security components for enterprise-grade threat detection and incident management.

## Overview

The security logging system provides complete visibility into all security-related activities including:

- **Threat Detection** - AI-powered analysis, IOC detection, malware identification
- **Security Incidents** - Complete incident lifecycle tracking and management
- **Alert Management** - Security alert generation, acknowledgment, and escalation
- **Compliance Monitoring** - Regulatory compliance tracking and violation detection
- **Network Security** - Network-based threat detection and intrusion monitoring
- **File Security** - Malicious file detection and quarantine management
- **Threat Intelligence** - MISP integration and intelligence correlation

## Integration Points

### 1. Threat Detection Integration

**AI-Powered Log Analysis (routes/logs.ts):**
```typescript
import { ThreatDetectionLogger, SecurityEventLogger, SecuritySeverity } from './middleware/security-logging';

// Enhanced AI log search with security event logging
app.post("/api/logs/ai-search", isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { query } = req.body;
    const user = req.user;
    const tenantId = req.tenantId;

    // Perform AI threat analysis
    const analysisResult = await performAIThreatAnalysis(query, logs, user, tenantId);
    
    // Log threat detection events based on analysis results
    if (analysisResult.threatsDetected.length > 0) {
      ThreatDetectionLogger.logThreatFound(
        'ai_log_analysis',
        analysisResult.severity as SecuritySeverity,
        analysisResult.iocs.map(ioc => ({
          type: ioc.type,
          value: ioc.value,
          confidence: ioc.confidence,
          source: 'ai_analysis'
        })),
        analysisResult.affectedAssets || [],
        {
          confidence: analysisResult.confidence,
          engine: 'gpt-4',
          version: '1.0',
          correlationId: `analysis_${Date.now()}`
        },
        user,
        tenantId,
        req
      );
    }

    // Log suspicious activities
    if (analysisResult.suspiciousActivities.length > 0) {
      analysisResult.suspiciousActivities.forEach(activity => {
        ThreatDetectionLogger.logSuspiciousActivity(
          activity.type,
          activity.severity as SecuritySeverity,
          {
            description: activity.description,
            indicators: activity.indicators,
            timeframe: activity.timeframe
          },
          user,
          tenantId,
          req
        );
      });
    }

    res.json(analysisResult);
  } catch (error) {
    // Error logging handled by existing error middleware
    res.status(500).json({ message: "AI analysis failed" });
  }
});
```

**File Upload Security Scanning:**
```typescript
import { SecurityEventLogger, SecurityEventType, SecuritySeverity } from './middleware/security-logging';

// Enhanced file upload with security scanning
app.post("/api/files/upload", upload.single('file'), async (req: any, res) => {
  try {
    const file = req.file;
    const user = req.user;
    const tenantId = req.tenantId;
    
    // Perform security scan
    const scanResults = await scanFileForThreats(file);
    
    // Log file security events
    if (scanResults.malicious) {
      SecurityEventLogger.logFileSecurity(
        SecurityEventType.MALICIOUS_FILE_DETECTED,
        file.originalname,
        scanResults.hash,
        {
          malicious: true,
          threatName: scanResults.threatName,
          engine: scanResults.scanEngine,
          quarantined: true,
          fileSize: file.size,
          duration: scanResults.scanTime
        },
        user,
        tenantId,
        req
      );
      
      // Quarantine the file
      await quarantineFile(file.path);
      
      return res.status(400).json({ 
        message: "Malicious file detected and quarantined",
        threatName: scanResults.threatName
      });
    } else {
      SecurityEventLogger.logFileSecurity(
        SecurityEventType.SUSPICIOUS_FILE_UPLOAD,
        file.originalname,
        scanResults.hash,
        {
          malicious: false,
          scanEngine: scanResults.scanEngine,
          fileSize: file.size,
          duration: scanResults.scanTime
        },
        user,
        tenantId,
        req
      );
    }

    // Process clean file
    const uploadedFile = await storage.createUploadedFile({
      filename: file.originalname,
      fileType: file.mimetype,
      fileSize: file.size,
      tenantId,
      userId: user.id,
      status: "uploaded"
    });

    res.json(uploadedFile);
  } catch (error) {
    res.status(500).json({ message: "File upload failed" });
  }
});
```

### 2. Security Incident Management Integration

**Offense Management (routes/offenses.ts):**
```typescript
import { IncidentLogger, SecurityEventLogger } from './middleware/security-logging';

// Enhanced offense creation with incident logging
app.post("/api/offenses", isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const offenseData = req.body;
    const user = req.user;
    const tenantId = req.tenantId;

    // Create offense
    const offense = await storage.createOffense({
      ...offenseData,
      tenantId,
      createdBy: user.id
    });

    // Log security incident creation
    IncidentLogger.logIncidentCreated({
      id: offense.id,
      title: offense.title,
      description: offense.description,
      severity: offense.severity as SecuritySeverity,
      status: offense.status as 'open',
      assignedTo: offense.assignedAnalyst,
      tags: offense.tags || [],
      artifacts: [],
      timeline: []
    }, user, req);

    // If high/critical severity, log as security breach detected
    if (['high', 'critical'].includes(offense.severity)) {
      SecurityEventLogger.logSecurityEvent({
        eventType: SecurityEventType.SECURITY_BREACH_DETECTED,
        severity: offense.severity as SecuritySeverity,
        source: SecuritySource.MANUAL_REVIEW,
        tenantId,
        userId: user.id,
        targetId: offense.id,
        metadata: {
          category: offense.category,
          threatScore: offense.threatScore,
          impactLevel: offense.impactLevel
        }
      }, `Security breach detected: ${offense.title}`, user, req);
    }

    res.status(201).json(offense);
  } catch (error) {
    res.status(500).json({ message: "Failed to create offense" });
  }
});

// Enhanced offense status updates
app.patch("/api/offenses/:id", isAuthenticated, enforceTenantIsolation, async (req: any, res) => {
  try {
    const { id } = req.params;
    const updates = req.body;
    const user = req.user;
    
    const existingOffense = await storage.getOffense(id);
    const updatedOffense = await storage.updateOffense(id, updates);

    // Determine what changed
    const changedFields = Object.keys(updates);
    
    // Log incident updates based on changes
    if (updates.status === 'resolved' && existingOffense?.status !== 'resolved') {
      IncidentLogger.logIncidentResolved({
        id: updatedOffense.id,
        title: updatedOffense.title,
        description: updatedOffense.description,
        severity: updatedOffense.severity as SecuritySeverity,
        status: 'resolved' as 'resolved',
        assignedTo: updatedOffense.assignedAnalyst,
        tags: updatedOffense.tags || [],
        artifacts: [],
        timeline: []
      }, user, req);
    } else if (updates.severity && updates.severity !== existingOffense?.severity && 
               ['high', 'critical'].includes(updates.severity)) {
      IncidentLogger.logIncidentEscalated({
        id: updatedOffense.id,
        title: updatedOffense.title,
        description: updatedOffense.description,
        severity: updates.severity as SecuritySeverity,
        status: updatedOffense.status as 'open',
        assignedTo: updatedOffense.assignedAnalyst,
        tags: updatedOffense.tags || [],
        artifacts: [],
        timeline: []
      }, user, req);
    }

    res.json(updatedOffense);
  } catch (error) {
    res.status(500).json({ message: "Failed to update offense" });
  }
});
```

### 3. Alert Management Integration

**Security Alert System:**
```typescript
import { SecurityEventLogger, SecurityEventType, SecuritySeverity } from './middleware/security-logging';

// Alert generation service
class AlertService {
  static async generateSecurityAlert(
    alertType: string,
    severity: SecuritySeverity,
    details: any,
    tenantId: string,
    triggeredBy?: string
  ) {
    const alertId = `alert_${Date.now()}`;
    
    // Log alert triggered event
    SecurityEventLogger.logSecurityAlert(
      alertType,
      severity,
      {
        id: alertId,
        rule: details.ruleName,
        threshold: details.threshold,
        actualValue: details.actualValue,
        frequency: details.frequency
      },
      'triggered',
      triggeredBy ? { id: triggeredBy } : undefined,
      tenantId
    );

    // Send notifications based on severity
    if (severity === SecuritySeverity.CRITICAL) {
      await this.sendCriticalAlert(alertId, alertType, details, tenantId);
    }

    return alertId;
  }

  static async acknowledgeAlert(
    alertId: string,
    alertType: string,
    severity: SecuritySeverity,
    user: any,
    tenantId: string,
    request: any
  ) {
    SecurityEventLogger.logSecurityAlert(
      alertType,
      severity,
      { id: alertId },
      'acknowledged',
      user,
      tenantId,
      request
    );
  }

  static async dismissAlert(
    alertId: string,
    alertType: string,
    severity: SecuritySeverity,
    reason: string,
    user: any,
    tenantId: string,
    request: any
  ) {
    SecurityEventLogger.logSecurityAlert(
      alertType,
      severity,
      { 
        id: alertId,
        dismissalReason: reason
      },
      'dismissed',
      user,
      tenantId,
      request
    );
  }
}

// Alert API endpoints
app.post("/api/alerts/:id/acknowledge", isAuthenticated, async (req: any, res) => {
  try {
    const { id } = req.params;
    const alert = await storage.getAlert(id);
    
    if (!alert) {
      return res.status(404).json({ message: "Alert not found" });
    }

    await AlertService.acknowledgeAlert(
      id,
      alert.type,
      alert.severity as SecuritySeverity,
      req.user,
      req.tenantId,
      req
    );

    await storage.updateAlert(id, { 
      status: 'acknowledged',
      acknowledgedBy: req.user.id,
      acknowledgedAt: new Date()
    });

    res.json({ message: "Alert acknowledged successfully" });
  } catch (error) {
    res.status(500).json({ message: "Failed to acknowledge alert" });
  }
});
```

### 4. MISP Integration and Threat Intelligence

**MISP IOC Import with Logging:**
```typescript
import { SecurityEventLogger, SecurityEventType, SecuritySource } from './middleware/security-logging';

// Enhanced MISP sync with comprehensive logging
async function syncFromMisp(config: any, tenantId: string, userId: string) {
  try {
    const startTime = Date.now();
    
    // Fetch IOCs from MISP
    const response = await fetch(`${config.url}/attributes/restSearch.json`, {
      method: 'POST',
      headers: {
        'Authorization': config.apiKey,
        'Accept': 'application/json',
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        limit: 1000,
        type: ['ip-src', 'ip-dst', 'domain', 'hostname', 'url', 'md5', 'sha1', 'sha256']
      })
    });

    const data = await response.json();
    const attributes = data.response?.Attribute || [];
    
    let importedCount = 0;
    const threatTypes = new Set<string>();

    // Process each IOC
    for (const attribute of attributes) {
      // Log individual IOC detection
      SecurityEventLogger.logIOCDetection(
        attribute.type,
        attribute.value,
        parseFloat(attribute.threat_level || '0.5'),
        SecuritySource.MISP_FEED,
        {
          category: attribute.category,
          eventId: attribute.event_id,
          tags: attribute.Tag?.map((t: any) => t.name) || [],
          mispEventId: attribute.event_id
        },
        { id: userId },
        tenantId
      );

      // Store IOC in database
      await storage.createIocEntry({
        type: mapMispTypeToIocType(attribute.type),
        value: attribute.value,
        confidence: parseFloat(attribute.threat_level || '0.5') * 100,
        source: 'MISP',
        description: `MISP IOC from event ${attribute.event_id}`,
        tags: attribute.Tag?.map((t: any) => t.name) || [],
        mispEventId: attribute.event_id,
        tenantId,
        createdBy: userId
      });

      threatTypes.add(attribute.category || 'unknown');
      importedCount++;
    }

    // Log bulk threat intelligence import
    SecurityEventLogger.logThreatIntelligence(
      'imported',
      'MISP',
      importedCount,
      Array.from(threatTypes),
      { id: userId },
      tenantId
    );

    const duration = Date.now() - startTime;

    return {
      success: true,
      imported: importedCount,
      duration,
      threatTypes: Array.from(threatTypes)
    };

  } catch (error) {
    SecurityEventLogger.logSecurityEvent({
      eventType: SecurityEventType.THREAT_INTEL_UPDATED,
      severity: SecuritySeverity.HIGH,
      source: SecuritySource.THREAT_INTEL,
      tenantId,
      userId,
      metadata: {
        error: (error as Error).message,
        source: 'MISP',
        operation: 'sync_failed'
      }
    }, `MISP sync failed: ${(error as Error).message}`, { id: userId });

    throw error;
  }
}
```

### 5. Network Security Integration

**Network Monitoring Integration:**
```typescript
import { SecurityEventLogger, SecurityEventType, SecuritySeverity, SecuritySource } from './middleware/security-logging';

// Network security event processor
class NetworkSecurityMonitor {
  static processNetworkEvent(networkData: any, tenantId: string) {
    const { sourceIP, destinationIP, protocol, payload, signature } = networkData;

    // Detect potential threats based on signatures or patterns
    if (signature?.includes('malware') || signature?.includes('exploit')) {
      SecurityEventLogger.logNetworkSecurity(
        SecurityEventType.NETWORK_INTRUSION_DETECTED,
        sourceIP,
        destinationIP,
        protocol,
        SecuritySeverity.HIGH,
        {
          signature,
          payloadSize: payload?.length || 0,
          ruleId: networkData.ruleId,
          geoLocation: networkData.geoLocation
        },
        undefined,
        tenantId
      );
    }

    // Detect port scanning
    if (this.isPortScanPattern(networkData)) {
      SecurityEventLogger.logNetworkSecurity(
        SecurityEventType.PORT_SCAN_DETECTED,
        sourceIP,
        destinationIP,
        protocol,
        SecuritySeverity.MEDIUM,
        {
          scannedPorts: networkData.targetPorts,
          scanDuration: networkData.duration,
          packets: networkData.packetCount
        },
        undefined,
        tenantId
      );
    }

    // Detect DDoS patterns
    if (this.isDDoSPattern(networkData)) {
      SecurityEventLogger.logNetworkSecurity(
        SecurityEventType.DDoS_ATTACK_DETECTED,
        sourceIP,
        destinationIP,
        protocol,
        SecuritySeverity.CRITICAL,
        {
          requestRate: networkData.requestsPerSecond,
          duration: networkData.attackDuration,
          mitigationActive: networkData.mitigated
        },
        undefined,
        tenantId
      );
    }
  }

  private static isPortScanPattern(data: any): boolean {
    // Implement port scan detection logic
    return data.targetPorts && data.targetPorts.length > 10;
  }

  private static isDDoSPattern(data: any): boolean {
    // Implement DDoS detection logic
    return data.requestsPerSecond > 1000;
  }
}
```

### 6. Compliance Integration

**Regulatory Compliance Monitoring:**
```typescript
import { ComplianceLogger, SecuritySeverity } from './middleware/security-logging';

// Compliance monitoring service
class ComplianceMonitor {
  static async checkDataRetentionCompliance(tenantId: string, user: any) {
    const retentionViolations = await this.findRetentionViolations(tenantId);
    
    retentionViolations.forEach(violation => {
      ComplianceLogger.logViolation(
        'data_retention_exceeded',
        violation.regulation, // 'GDPR', 'HIPAA', etc.
        SecuritySeverity.HIGH,
        {
          policyId: violation.policyId,
          requirement: `Data must be deleted after ${violation.maxRetentionDays} days`,
          actualValue: `Data retained for ${violation.actualDays} days`,
          affectedRecords: violation.recordCount,
          remediation: 'Automated deletion scheduled',
          deadline: violation.deadline
        },
        user,
        tenantId
      );
    });
  }

  static async checkAccessControlCompliance(action: string, resource: string, user: any, tenantId: string, request: any) {
    if (!this.isAuthorizedAccess(action, resource, user)) {
      ComplianceLogger.logViolation(
        'unauthorized_access',
        'SOX', // Sarbanes-Oxley
        SecuritySeverity.HIGH,
        {
          policyId: 'POL-001',
          requirement: 'Users must have explicit authorization for resource access',
          actualValue: `User ${user.role} attempted ${action} on ${resource}`,
          remediation: 'Access denied and logged for audit',
          timestamp: new Date().toISOString()
        },
        user,
        tenantId,
        request
      );
      
      return false;
    }
    return true;
  }

  private static async findRetentionViolations(tenantId: string) {
    // Implementation to find data retention violations
    return [];
  }

  private static isAuthorizedAccess(action: string, resource: string, user: any): boolean {
    // Implementation for access control validation
    return true;
  }
}
```

## Log Output Examples

### Threat Detection Event Log
```json
{
  "timestamp": "2025-09-26T08:15:30.456Z",
  "level": "info",
  "message": "Security Event",
  "event": "threat_detected",
  "details": {
    "eventType": "threat_detected",
    "severity": "high",
    "source": "ai_analysis",
    "threatLevel": "high",
    "confidence": 0.92,
    "iocCount": 3,
    "affectedAssets": ["server-01", "workstation-15"],
    "metadata": {
      "threatType": "malware_c2_communication",
      "indicators": [
        {
          "type": "ip",
          "value": "198.51.xxx.xxx",
          "confidence": 0.95,
          "source": "ai_analysis"
        }
      ],
      "analysisEngine": "gpt-4",
      "correlationId": "corr_1695712530456"
    },
    "tenantId": "tenant-uuid-123"
  },
  "severity": "high",
  "user": {
    "id": "analyst-uuid-456",
    "tenantId": "tenant-uuid-123"
  }
}
```

### Security Incident Log
```json
{
  "timestamp": "2025-09-26T08:20:15.789Z",
  "level": "info",
  "message": "Security Event",
  "event": "security_incident_created",
  "details": {
    "eventType": "security_incident_created",
    "severity": "critical",
    "source": "manual_review",
    "targetId": "incident-uuid-789",
    "metadata": {
      "incidentTitle": "Suspected APT Activity - Lateral Movement Detected",
      "incidentStatus": "open",
      "assignedTo": "senior-analyst-uuid-123",
      "artifactCount": 5,
      "tags": ["apt", "lateral-movement", "critical"]
    },
    "tenantId": "tenant-uuid-123"
  },
  "user": {
    "id": "analyst-uuid-456",
    "tenantId": "tenant-uuid-123"
  }
}
```

### Compliance Violation Log
```json
{
  "timestamp": "2025-09-26T08:25:45.123Z",
  "level": "info",
  "message": "Security Event",
  "event": "compliance_violation_detected",
  "details": {
    "eventType": "compliance_violation_detected",
    "severity": "high",
    "source": "system_monitor",
    "metadata": {
      "violationType": "data_retention_exceeded",
      "regulation": "GDPR",
      "policyId": "POL-GDPR-001",
      "requirement": "Personal data must be deleted after 730 days",
      "actualValue": "Data retained for 1095 days",
      "remediation": "Automated deletion scheduled within 24 hours"
    },
    "tenantId": "tenant-uuid-123"
  },
  "user": {
    "id": "system",
    "tenantId": "tenant-uuid-123"
  }
}
```

## Security Monitoring Dashboard

The security logging system can power comprehensive security monitoring dashboards:

### Key Metrics Tracked
- **Threat Detection Rate** - Threats detected per hour/day
- **Incident Response Time** - Time to acknowledge and resolve incidents  
- **IOC Hit Rate** - Percentage of logs matching known IOCs
- **Compliance Status** - Current compliance posture and violations
- **Alert Fatigue** - Alert-to-incident conversion rates

### Alerting Thresholds
- Critical threats detected (immediate notification)
- High-severity incident creation
- Compliance violations detected
- Unusual threat detection patterns
- System security control failures

## Integration Best Practices

1. **Always log security events** at appropriate severity levels
2. **Include sufficient context** for investigation and forensics
3. **Maintain audit trails** for compliance requirements
4. **Correlate related events** to build complete incident timelines
5. **Sanitize sensitive data** before logging
6. **Monitor log volume** to prevent system overload
7. **Set up automated alerting** for critical security events

## Integration Checklist

- [ ] Integrate threat detection logging in AI analysis endpoints
- [ ] Add security incident logging to offense management
- [ ] Implement alert management with security event logging
- [ ] Add MISP integration logging for threat intelligence
- [ ] Create network security monitoring integration
- [ ] Implement compliance monitoring and violation logging
- [ ] Set up security dashboard with log-powered metrics
- [ ] Configure automated alerting for critical events
- [ ] Test security event correlation and timeline building
- [ ] Validate audit trail completeness for compliance requirements