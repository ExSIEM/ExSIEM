import { aiModelProvider } from './aiModelProvider';
import { createChildLogger } from "./logger";
const aiLog = createChildLogger("claude-service");

// Parse a model reply that may or may not be wrapped in a ```json fence. Only
// strip a fence that wraps the ENTIRE reply: a non-anchored `([\s\S]*?)```
// match stops at the FIRST ``` in the text, and backticks are legal inside JSON
// string values (e.g. an `evidence` entry quoting a log line that contains ```),
// so it would slice otherwise-valid JSON mid-string and throw. In analyzeThreat
// that throw is caught and fails OPEN to a benign "0 threats / severity low"
// verdict, so attacker-controlled log text echoed into the reply could suppress
// a real critical finding. Fall back to parsing the raw text when the fenced
// slice doesn't parse.
function parseModelJson<T>(content: string): T {
  const trimmed = content.trim();
  const fenced = /^```(?:json)?\s*([\s\S]*?)\s*```$/.exec(trimmed);
  if (fenced) {
    try { return JSON.parse(fenced[1]) as T; } catch { /* fenced-detection false positive → parse raw below */ }
  }
  return JSON.parse(trimmed) as T;
}

export interface ThreatAnalysisResult {
  threats: Array<{
    title: string;
    description: string;
    severity: 'low' | 'medium' | 'high' | 'critical';
    confidence: number;
    evidence: string[];
    threatScore: number;
    category: 'malware' | 'network' | 'authentication' | 'data_exfiltration' | 'lateral_movement' | 'privilege_escalation';
    iocs: string[];
    recommendations: string[];
  }>;
  summary: string;
  totalThreats: number;
  highestSeverity: string;
  averageConfidence: number;
}

export interface QueryProcessingResult {
  searchTerms: string[];
  filters: {
    severity?: string;
    category?: string;
    timeRange?: string;
    threatScore?: string;
    sourceIp?: string;
    destinationIp?: string;
  };
  intent: string;
  confidence: number;
  sqlQuery?: string;
}

export class ClaudeService {
  private readonly maxTokens = 2000;
  private readonly temperature = 0.1;

  /**
   * Analyze security logs for threats using configured AI model
   */
  async analyzeThreat(logData: string, context: {
    tenantId: string;
    confidenceThreshold: number;
    evidenceRequired: boolean;
    maxThreats?: number;
  }): Promise<ThreatAnalysisResult> {
    try {
      const systemPrompt = `You are an expert cybersecurity analyst with deep knowledge of threat detection, incident response, and security operations. Analyze the provided security logs and identify genuine threats with high confidence.

CRITICAL REQUIREMENTS:
- Only flag threats with confidence >= ${context.confidenceThreshold * 100}%
- Provide specific evidence from the logs for each finding
- Focus on actionable threats, not noise or false positives
- Use structured JSON output exactly as specified
- Threat scores should be 1-10 scale (10 = critical)
- Categories: malware, network, authentication, data_exfiltration, lateral_movement, privilege_escalation

OUTPUT FORMAT (JSON only):
{
  "threats": [
    {
      "title": "Brief, specific threat description",
      "description": "Detailed technical analysis with context",
      "severity": "low|medium|high|critical",
      "confidence": 0.85,
      "evidence": ["specific log entries that support this finding"],
      "threatScore": 7.2,
      "category": "authentication",
      "iocs": ["192.168.1.100", "malicious.domain.com"],
      "recommendations": ["specific actions to take"]
    }
  ],
  "summary": "Overall assessment of the security posture",
  "totalThreats": 1,
  "highestSeverity": "high",
  "averageConfidence": 0.85
}`;

      const response = await aiModelProvider.chat([
        { role: "system", content: systemPrompt },
        { role: "user", content: `Analyze these security logs for threats:\n\n${logData.substring(0, 8000)}` }
      ], { 
        tenantId: context.tenantId, 
        taskType: 'threat_analysis_medium',
        maxTokens: this.maxTokens,
        temperature: this.temperature
      });

      const content = response?.content;
      if (!content) {
        throw new Error('No response from Claude');
      }

      // Parse JSON response. Models routinely wrap JSON in a ```json fence even
      // when asked for JSON only (temperature is non-zero), and a raw JSON.parse
      // on a fenced reply throws — dropping a valid analysis and returning the
      // "Analysis failed" fallback. Strip the fence like generateCorrelationRule.
      const result = parseModelJson<ThreatAnalysisResult>(content);
      
      // Validate and filter results based on confidence threshold
      if (result.threats) {
        result.threats = result.threats.filter(threat => 
          threat.confidence >= context.confidenceThreshold
        );
        
        // Limit number of threats if specified
        if (context.maxThreats && result.threats.length > context.maxThreats) {
          result.threats = result.threats
            .sort((a, b) => b.confidence - a.confidence)
            .slice(0, context.maxThreats);
        }
        
        result.totalThreats = result.threats.length;
        result.averageConfidence = result.threats.length > 0 
          ? result.threats.reduce((sum, t) => sum + t.confidence, 0) / result.threats.length
          : 0;
      }

      return result;
    } catch (error: any) {
      aiLog.error(`Claude threat analysis failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
      
      // Return safe fallback
      return {
        threats: [],
        summary: `Analysis failed: ${error instanceof Error ? error.message : String(error)}. Please try again or contact support.`,
        totalThreats: 0,
        highestSeverity: 'low',
        averageConfidence: 0
      };
    }
  }

  /**
   * Process natural language security queries into structured search parameters
   */
  async processNaturalLanguageQuery(query: string, context: {
    availableFields: string[];
    timeRange: string;
    tenantId?: string;
  }): Promise<QueryProcessingResult> {
    try {
      const systemPrompt = `You are a cybersecurity query processor. Convert natural language security queries into structured search parameters for a SIEM system.

Available log fields: ${context.availableFields.join(', ')}
Default time range: ${context.timeRange}

Convert the user's natural language query into structured search parameters. Focus on security-relevant terms and concepts.

OUTPUT FORMAT (JSON only):
{
  "searchTerms": ["keyword1", "keyword2"],
  "filters": {
    "severity": "high|medium|low",
    "category": "network|auth|malware|data",
    "timeRange": "${context.timeRange}",
    "threatScore": ">= 5.0",
    "sourceIp": "192.168.1.100",
    "destinationIp": "10.0.0.1"
  },
  "intent": "What the user is looking for",
  "confidence": 0.95,
  "sqlQuery": "SELECT * FROM security_logs WHERE ..."
}`;

      const response = await aiModelProvider.chat([
        { role: "system", content: systemPrompt },
        { role: "user", content: `Convert this security query: "${query}"` }
      ], {
        tenantId: context.tenantId,
        taskType: 'log_search',
        maxTokens: 800,
        temperature: this.temperature
      });

      const content = response?.content;
      if (!content) {
        throw new Error('No response from Claude');
      }

      // Strip a ```json fence if present (see analyzeThreat) so a fenced but
      // valid reply isn't discarded into the keyword-splitting fallback.
      return parseModelJson<QueryProcessingResult>(content);
    } catch (error: any) {
      aiLog.error(`Claude query processing failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
      
      // Return safe fallback with basic keyword extraction
      const keywords = query.toLowerCase()
        .split(/\s+/)
        .filter(word => word.length > 2)
        .slice(0, 5);

      return {
        searchTerms: keywords,
        filters: {
          timeRange: context.timeRange
        },
        intent: `Search for: ${query}`,
        confidence: 0.3
      };
    }
  }

  /**
   * Test AI connectivity and basic functionality
   */
  async testConnection(tenantId?: string): Promise<{
    success: boolean;
    message: string;
    responseTime: number;
    modelInfo?: any;
  }> {
    const startTime = Date.now();
    
    try {
      const response = await aiModelProvider.chat([
        { role: "user", content: "Respond with 'OK' to confirm connectivity." }
      ], {
        tenantId,
        maxTokens: 10,
        temperature: 0
      });

      const responseTime = Date.now() - startTime;

      return {
        success: true,
        message: `AI model ${response?.modelUsed} is responding correctly. Response: ${response?.content}`,
        responseTime,
        modelInfo: {
          model: response?.modelUsed
        }
      };
    } catch (error: any) {
      const responseTime = Date.now() - startTime;
      
      return {
        success: false,
        message: `AI connection failed: ${error instanceof Error ? error.message : String(error)}`,
        responseTime
      };
    }
  }

  /**
   * Generate security insights from uploaded file content
   */
  async analyzeUploadedFile(fileContent: string, fileName: string, context: {
    tenantId: string;
    fileType: string;
  }): Promise<{
    insights: Array<{
      title: string;
      description: string;
      category: string;
      severity: string;
      confidence: string;
      aiModel: string;
      threatScore: string;
      iocCount: number;
      mispTags: string[];
    }>;
    summary: string;
  }> {
    try {
      const analysis = await this.analyzeThreat(fileContent, {
        tenantId: context.tenantId,
        confidenceThreshold: 0.7,
        evidenceRequired: true,
        maxThreats: 10
      });

      // Convert to the format expected by the existing system
      const insights = analysis.threats.map(threat => ({
        title: threat.title,
        description: threat.description,
        category: threat.category === 'authentication' ? 'threat_detection' : 
                 threat.category === 'malware' ? 'incident_response' : 'vulnerability_assessment',
        severity: threat.severity,
        confidence: (threat.confidence * 100).toFixed(2),
        aiModel: 'claude-sonnet-4-6',
        threatScore: threat.threatScore.toFixed(1),
        iocCount: threat.iocs.length,
        mispTags: this.generateMispTags(threat.category, threat.severity)
      }));

      return {
        insights,
        summary: analysis.summary
      };
    } catch (error: any) {
      aiLog.error(`File analysis failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
      
      return {
        insights: [],
        summary: `File analysis failed: ${error instanceof Error ? error.message : String(error)}`
      };
    }
  }

  /**
   * Generate a correlation rule from natural language description
   */
  async generateCorrelationRule(description: string, context: {
    tenantId: string;
    existingRuleNames?: string[];
  }): Promise<{
    success: boolean;
    rule?: {
      name: string;
      description: string;
      severity: 'critical' | 'high' | 'medium' | 'low';
      category: string;
      ruleType: 'threshold' | 'sequence' | 'aggregation' | 'pattern';
      conditions: Array<{ field: string; operator: string; value: string }>;
      timeWindow: number;
      threshold: number;
      mitreAttackIds: string[];
    };
    explanation: string;
    error?: string;
  }> {
    try {
      const systemPrompt = `You are an expert SIEM correlation rule engineer. Generate a complete correlation rule based on the user's natural language description.

IMPORTANT GUIDELINES:
- Create specific, actionable rules that would detect the described threat scenario
- Use realistic field names from common log sources (source_ip, dest_ip, user, action, status, port, protocol, etc.)
- Include relevant MITRE ATT&CK technique IDs when applicable
- Set appropriate severity based on the threat level
- Choose the right rule type:
  - threshold: Count occurrences within time window
  - sequence: Detect ordered sequence of events
  - aggregation: Aggregate metrics and detect anomalies
  - pattern: Match specific patterns in logs

${context.existingRuleNames?.length ? `Existing rules (avoid duplicating): ${context.existingRuleNames.join(', ')}` : ''}

OUTPUT FORMAT (JSON only):
{
  "name": "Descriptive rule name",
  "description": "Detailed description of what this rule detects and why it's important",
  "severity": "critical|high|medium|low",
  "category": "threat_detection|incident_response|compliance|anomaly_detection",
  "ruleType": "threshold|sequence|aggregation|pattern",
  "conditions": [
    { "field": "status", "operator": "equals", "value": "failed" },
    { "field": "source_ip", "operator": "not_in", "value": "internal_network" }
  ],
  "timeWindow": 300,
  "threshold": 5,
  "mitreAttackIds": ["T1110", "T1078"],
  "explanation": "Explain why this rule is designed this way and what it will catch"
}`;

      const response = await aiModelProvider.chat([
        { role: "system", content: systemPrompt },
        { role: "user", content: `Create a correlation rule for: ${description}` }
      ], {
        tenantId: context.tenantId,
        taskType: 'rule_generation',
        maxTokens: 1500,
        temperature: 0.2
      });

      const content = response?.content;
      if (!content) {
        throw new Error('No response from Claude');
      }

      // Extract JSON from response (handle markdown code blocks)
      const result = parseModelJson<any>(content);

      return {
        success: true,
        rule: {
          name: result.name,
          description: result.description,
          severity: result.severity,
          category: result.category || 'threat_detection',
          ruleType: result.ruleType || 'threshold',
          conditions: result.conditions || [],
          timeWindow: result.timeWindow || 300,
          threshold: result.threshold || 1,
          mitreAttackIds: result.mitreAttackIds || []
        },
        explanation: result.explanation || 'AI-generated rule based on your description.'
      };
    } catch (error: any) {
      aiLog.error(`Claude rule generation failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
      
      return {
        success: false,
        explanation: 'Failed to generate rule. Please try a more detailed description.',
        error: error instanceof Error ? error.message : String(error)
      };
    }
  }

  /**
   * Generate appropriate MISP tags based on threat category and severity
   */
  private generateMispTags(category: string, severity: string): string[] {
    const baseTags = [];
    
    // Category-based tags
    switch (category) {
      case 'authentication':
        baseTags.push('authentication-failure', 'brute-force');
        break;
      case 'network':
        baseTags.push('network-activity', 'suspicious-traffic');
        break;
      case 'malware':
        baseTags.push('malware', 'malicious-activity');
        break;
      case 'data_exfiltration':
        baseTags.push('data-exfiltration', 'data-theft');
        break;
      case 'lateral_movement':
        baseTags.push('lateral-movement', 'privilege-escalation');
        break;
      default:
        baseTags.push('security-event');
    }
    
    // Severity-based tags
    if (severity === 'critical' || severity === 'high') {
      baseTags.push('high-priority');
    }
    
    return baseTags;
  }
}

// Export singleton instance
export const claudeService = new ClaudeService();
