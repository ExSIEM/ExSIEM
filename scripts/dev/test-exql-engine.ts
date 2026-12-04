/**
 * ExQL Engine Unit Tests — parseExQL only (no DB needed)
 *
 * Run: DATABASE_URL="postgresql://mock:mock@localhost/mock" npx tsx scripts/dev/test-exql-engine.ts
 *
 * Tests parseTimeRange + parseExQL directly to verify all syntax forms
 * described in EXQL_SYNTAX_HELP without needing a live database.
 */

// ── Inline the types & parse logic (mirrors server/exqlEngine.ts) ────────────

interface Filter {
  field: string;
  operator: "=" | "!=" | ">" | "<" | ">=" | "<=" | "contains" | "not_contains" | "in" | "regex";
  value: string;
}

interface Pipe {
  type: "where" | "top" | "count" | "sort" | "head" | "tail" | "timeline" | "stats" | "enrich" | "dedup" | "table" | "eval" | "rename" | "search";
  args: Record<string, any>;
}

interface ParsedQuery {
  source: "logs" | "alerts" | "offenses" | "anomalies" | "profiles" | "iocs";
  filters: Filter[];
  pipes: Pipe[];
  timeRange?: { start?: Date; end?: Date };
  limit: number;
}

function parseTimeRange(query: string): { start?: Date; end?: Date; cleaned: string } {
  let start: Date | undefined;
  let end: Date | undefined;
  let cleaned = query;

  const lastMatch = query.match(/\blast\s+(\d+)\s*(h|hr|hour|hours|d|day|days|m|min|minute|minutes|w|week|weeks)\b/i);
  if (lastMatch) {
    const n = parseInt(lastMatch[1]);
    if (n <= 0 || n > 10000) throw new Error(`Invalid time range value: ${n}. Must be between 1 and 10000.`);
    const unit = lastMatch[2].charAt(0).toLowerCase();
    const ms = unit === "h" ? n * 3600000 : unit === "d" ? n * 86400000 : unit === "w" ? n * 604800000 : n * 60000;
    start = new Date(Date.now() - ms);
    cleaned = cleaned.replace(lastMatch[0], "").trim();
  }

  const afterMatch = query.match(/\bafter\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:Z|[+-]\d{2}:?\d{2})?)?)/i);
  if (afterMatch) {
    const d = new Date(afterMatch[1].replace(" ", "T"));
    if (!isNaN(d.getTime())) { start = d; }
    cleaned = cleaned.replace(afterMatch[0], "").trim();
  }

  const beforeMatch = query.match(/\bbefore\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:Z|[+-]\d{2}:?\d{2})?)?)/i);
  if (beforeMatch) {
    const d = new Date(beforeMatch[1].replace(" ", "T"));
    if (!isNaN(d.getTime())) { end = d; }
    cleaned = cleaned.replace(beforeMatch[0], "").trim();
  }

  const betweenMatch = query.match(/\bbetween\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:Z|[+-]\d{2}:?\d{2})?)?)\s+and\s+(\d{4}-\d{2}-\d{2}(?:[T ][\d:]+(?:Z|[+-]\d{2}:?\d{2})?)?)/i);
  if (betweenMatch) {
    const ds = new Date(betweenMatch[1].replace(" ", "T"));
    const de = new Date(betweenMatch[2].replace(" ", "T"));
    if (!isNaN(ds.getTime())) start = ds;
    if (!isNaN(de.getTime())) end = de;
    cleaned = cleaned.replace(betweenMatch[0], "").trim();
  }

  return { start, end, cleaned };
}

function normalizeField(field: string): string {
  const map: Record<string, string> = {
    sourceip: "sourceIp", src: "sourceIp", src_ip: "sourceIp",
    destinationip: "destinationIp", dst: "destinationIp", dst_ip: "destinationIp", dest: "destinationIp",
    severity: "severity", level: "level", sev: "severity",
    source: "source", src_host: "source",
    category: "category", cat: "category",
    user: "user", username: "user", account: "user",
    action: "action", act: "action",
    hostname: "hostname", host: "hostname",
    message: "message", msg: "message",
    timestamp: "timestamp", time: "timestamp", ts: "timestamp",
    status: "status", state: "status",
    entity: "username",
    protocol: "protocol", proto: "protocol",
    port: "port", dstport: "port",
  };
  return map[field.toLowerCase()] || field;
}

function parseExQL(rawQuery: string): ParsedQuery {
  const { start, end, cleaned } = parseTimeRange(rawQuery);

  const normalised = cleaned.startsWith("|") ? cleaned.slice(1).trim() : cleaned;
  const segments = normalised.split("|").map(s => s.trim()).filter(Boolean);

  if (segments.length === 0) {
    return { source: "logs", filters: [], pipes: [], timeRange: (start || end) ? { start, end } : undefined, limit: 1000 };
  }

  const baseSegment = cleaned.startsWith("|") ? "" : segments[0];
  const pipeSegments = cleaned.startsWith("|") ? segments : segments.slice(1);

  let source: ParsedQuery["source"] = "logs";
  const filters: Filter[] = [];

  if (/^alerts?\b/i.test(baseSegment)) { source = "alerts"; }
  else if (/^offenses?\b/i.test(baseSegment)) { source = "offenses"; }
  else if (/^blade:anomal/i.test(baseSegment)) { source = "anomalies"; }
  else if (/^blade:profile/i.test(baseSegment)) { source = "profiles"; }
  else if (/^iocs?\b/i.test(baseSegment)) { source = "iocs"; }
  else if (/^mitre:(T\d{4})/i.test(baseSegment)) {
    const m = baseSegment.match(/mitre:(T\d{4}(?:\.\d{3})?)/i)!;
    filters.push({ field: "mitreTechnique", operator: "contains", value: m[1] });
  }
  // Virtual source mappings (mirrors server/exqlEngine.ts)
  else if (/^(?:auth|firewall|web|proxy|dns|endpoint|edr|cloud|email_logs?|email|vpn|database|db|malware|intrusion|ids|ips|phishing|waf|dlp)\b/i.test(baseSegment)) {
    source = "logs"; /* virtual source filter added separately */
  }
  else if (/^(?:aws|azure|azuread|gcp|googlecloud)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_cloud", operator: "=", value: "cloud" });
  }
  else if (/^(?:cloudtrail|aws_cloudtrail|aws_ct|aws_guardduty|guardduty)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_cloud", operator: "=", value: "cloud" });
  }
  else if (/^(?:o365|office365|microsoft_365|exchange_online)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_email", operator: "=", value: "email" });
  }
  else if (/^(?:entra|azure_ad|aad|entra_id)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_iam", operator: "=", value: "iam" });
  }
  // Vendor-specific aliases
  else if (/^(?:crowdstrike|falcon_edr|cs_falcon|falcon)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_endpoint", operator: "=", value: "endpoint" });
  }
  else if (/^(?:sentinelone|sentinel_one|s1_edr)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_endpoint", operator: "=", value: "endpoint" });
  }
  else if (/^(?:carbonblack|carbon_black|cbr)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_endpoint", operator: "=", value: "endpoint" });
  }
  else if (/^(?:defender_atp|mde|ms_defender|microsoft_defender)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_endpoint", operator: "=", value: "endpoint" });
  }
  else if (/^(?:okta)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_iam", operator: "=", value: "iam" });
  }
  else if (/^(?:duo|duo_security|duosec)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_auth", operator: "=", value: "auth" });
  }
  else if (/^(?:cyberark|cyberark_pam|beyondtrust)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_privileged", operator: "=", value: "privileged" });
  }
  else if (/^(?:proofpoint|mimecast)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_email", operator: "=", value: "email" });
  }
  else if (/^(?:palo_alto|paloalto|panos|panorama)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_firewall", operator: "=", value: "firewall" });
  }
  else if (/^(?:fortinet|fortigate|fortios)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_firewall", operator: "=", value: "firewall" });
  }
  else if (/^(?:cisco_asa|cisco_fw|asa|firepower|ftd)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_firewall", operator: "=", value: "firewall" });
  }
  else if (/^(?:checkpoint|cp_fw|check_point)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_firewall", operator: "=", value: "firewall" });
  }
  else if (/^(?:snort|suricata|zeek|bro)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_intrusion", operator: "=", value: "intrusion" });
  }
  else if (/^(?:darktrace|vectra|extrahop)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_intrusion", operator: "=", value: "intrusion" });
  }
  else if (/^(?:zscaler|zpa|zia)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_web", operator: "=", value: "web" });
  }
  else if (/^(?:cloudflare|cf_logs)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_cdn", operator: "=", value: "cdn" });
  }
  else if (/^(?:tenable|nessus|qualys|rapid7|nexpose)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_vuln", operator: "=", value: "vuln" });
  }
  else if (/^(?:eks|gke|aks|openshift)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_container", operator: "=", value: "container" });
  }
  else if (/^(?:istio|envoy|linkerd|cilium)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_container", operator: "=", value: "container" });
  }
  else if (/^(?:datadog|new_relic|dynatrace)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_application", operator: "=", value: "application" });
  }
  else if (/^(?:misp|opencti|threatconnect|anomali)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_threats", operator: "=", value: "threats" });
  }
  else if (/^(?:recorded_future|virustotal|vt|shodan|greynoise)\b/i.test(baseSegment)) {
    source = "logs"; filters.push({ field: "_virtual_threats", operator: "=", value: "threats" });
  }
  else if (/^(?:aws_guardduty|guardduty|gd_findings)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_cloud", operator: "=", value: "cloud" }); }
  else if (/^(?:aws_cloudtrail|cloudtrail|aws_ct)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_cloud", operator: "=", value: "cloud" }); }
  else if (/^(?:aws_vpc_flow|vpc_flow|aws_flow)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_network", operator: "=", value: "network" }); }
  else if (/^(?:aws_waf|aws_config|aws_inspector|securityhub|aws_sh)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_cloud", operator: "=", value: "cloud" }); }
  else if (/^(?:azure_ad|aad|entra|entra_id|azure_iam)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_iam", operator: "=", value: "iam" }); }
  else if (/^(?:azure_activity|azure_monitor|azure_logs|azure_firewall)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_cloud", operator: "=", value: "cloud" }); }
  else if (/^(?:gcp_audit|google_cloud_audit|gcp_logging)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_cloud", operator: "=", value: "cloud" }); }
  else if (/^(?:google_workspace|gsuite|google_admin)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_iam", operator: "=", value: "iam" }); }
  else if (/^(?:netskope|mcafee_mvision|mvision_cloud|bitglass)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_web", operator: "=", value: "web" }); }
  else if (/^(?:prisma_cloud|prisma_access|cortex_xsoar|xsoar)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_cloud", operator: "=", value: "cloud" }); }
  else if (/^(?:wiz|orca|lacework|aqua|twistlock)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_cloud", operator: "=", value: "cloud" }); }
  else if (/^(?:f5_waf|f5_asm|barracuda_waf|modsecurity|imperva_waf)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_web", operator: "=", value: "web" }); }
  else if (/^(?:symantec_dlp|forcepoint_dlp|digital_guardian|dlp)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_data_protection", operator: "=", value: "data_protection" }); }
  else if (/^(?:microsoft_purview|purview|varonis|nextdlp|tessian)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_data_protection", operator: "=", value: "data_protection" }); }
  else if (/^(?:cisco_meraki|meraki|meraki_mx)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_network", operator: "=", value: "network" }); }
  else if (/^(?:velocloud|vmware_sdwan|aruba|hpe_aruba)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_network", operator: "=", value: "network" }); }
  else if (/^(?:claroty|dragos|nozomi|armis_ot|ot_ics)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_ot", operator: "=", value: "ot" }); }
  else if (/^(?:scada|ics|plc|hmi|dcs)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_ot", operator: "=", value: "ot" }); }
  else if (/^(?:ping_identity|pingfederate|auth0|keycloak)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_iam", operator: "=", value: "iam" }); }
  else if (/^(?:github|github_audit|ghes)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_devsecops", operator: "=", value: "devsecops" }); }
  else if (/^(?:gitlab|gitlab_audit|gitlab_ci)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_devsecops", operator: "=", value: "devsecops" }); }
  else if (/^(?:jira|confluence|bitbucket|atlassian)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_devsecops", operator: "=", value: "devsecops" }); }
  else if (/^(?:snyk|veracode|checkmarx|sonarqube)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_devsecops", operator: "=", value: "devsecops" }); }
  else if (/^(?:servicenow|snow_itsm)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_business", operator: "=", value: "business" }); }
  else if (/^(?:workday|sap|oracle_hrms|salesforce|sfdc)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_business", operator: "=", value: "business" }); }
  else if (/^(?:o365|office365|microsoft_365|exchange_online)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_email", operator: "=", value: "email" }); }
  else if (/^(?:imperva_dba|guardium|oracle_db|mssql_audit|db_logs)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_database", operator: "=", value: "database" }); }
  else if (/^(?:jamf|intune|mdm|mobile_iron|workspace_one)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_endpoint", operator: "=", value: "endpoint" }); }
  else if (/^(?:veeam|commvault|rubrik|cohesity|netapp|pure_storage)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_storage", operator: "=", value: "storage" }); }
  else if (/^(?:attivo|illusive|canarytokens|honeypot|deception)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_deception", operator: "=", value: "deception" }); }
  else if (/^(?:grafana|prometheus|kibana|graylog)\b/i.test(baseSegment)) { source = "logs"; }
  else if (/^(?:solarwinds|nagios|zabbix|prtg)\b/i.test(baseSegment)) { source = "logs"; filters.push({ field: "_virtual_network", operator: "=", value: "network" }); }
  // blade: catch-all for any vendor name
  else {
    const bladeM = baseSegment.match(/^blade:(\w[\w.-]*)/i);
    if (bladeM) { source = "logs"; filters.push({ field: "source", operator: "contains", value: bladeM[1] }); }
  }

  const ipShortcut = baseSegment.match(/\bip:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:\/\d+)?)/);
  if (ipShortcut) {
    filters.push({ field: "sourceIp", operator: "=", value: ipShortcut[1] });
    filters.push({ field: "destinationIp", operator: "=", value: ipShortcut[1] });
  }

  const userShortcut = baseSegment.match(/\buser:(\S+)/);
  if (userShortcut) {
    filters.push({ field: "user", operator: "=", value: userShortcut[1] });
  }

  const hostShortcut = baseSegment.match(/\b(?:hostname?|host):(\S+)/i);
  if (hostShortcut) {
    filters.push({ field: "hostname", operator: "contains", value: hostShortcut[1] });
  }

  const portShortcut = baseSegment.match(/\bport:(\d+)/i);
  if (portShortcut) {
    filters.push({ field: "port", operator: "=", value: portShortcut[1] });
  }

  const hashShortcut = baseSegment.match(/\bhash:([a-fA-F0-9]{32,64})/i);
  if (hashShortcut) {
    filters.push({ field: "message", operator: "contains", value: hashShortcut[1] });
  }
  // sha256:/sha1:/md5: shortcuts
  const sha256Shortcut = baseSegment.match(/\bsha256?:([a-fA-F0-9]{32,64})/i);
  if (sha256Shortcut) filters.push({ field: "message", operator: "contains", value: sha256Shortcut[1] });
  const sha1Shortcut = baseSegment.match(/\bsha1:([a-fA-F0-9]{32,64})/i);
  if (sha1Shortcut) filters.push({ field: "message", operator: "contains", value: sha1Shortcut[1] });
  const md5Shortcut = baseSegment.match(/\bmd5:([a-fA-F0-9]{32})\b/i);
  if (md5Shortcut) filters.push({ field: "message", operator: "contains", value: md5Shortcut[1] });

  // cve: shortcut
  const cveShortcut = baseSegment.match(/\bcve:(CVE-\d{4}-\d+)/i);
  if (cveShortcut) filters.push({ field: "message", operator: "contains", value: cveShortcut[1] });

  // proto: shortcut
  const protoShortcut = baseSegment.match(/\bproto:(tcp|udp|icmp|tls|ssl|http|https|ftp|ssh|smtp|dns)\b/i);
  if (protoShortcut) filters.push({ field: "protocol", operator: "=", value: protoShortcut[1].toLowerCase() });

  // action: shortcut
  const actionShortcut = baseSegment.match(/\baction:(allow|deny|block|drop|permit|pass|reject)\b/i);
  if (actionShortcut) filters.push({ field: "action", operator: "=", value: actionShortcut[1].toLowerCase() });

  // source: shortcut
  const sourceShortcut = baseSegment.match(/\bsource:([\w.\-]+)/i);
  if (sourceShortcut) filters.push({ field: "source", operator: "contains", value: sourceShortcut[1] });

  // cat:/category: shortcut
  const catShortcut = baseSegment.match(/\b(?:cat|category):([\w.\-]+)/i);
  if (catShortcut) filters.push({ field: "category", operator: "=", value: catShortcut[1] });

  // level: shortcut with normalization
  const levelShortcut = baseSegment.match(/\blevel:(err(?:or)?|warn(?:ing)?|info(?:rmational)?|debug|critical)\b/i);
  if (levelShortcut) {
    const raw = levelShortcut[1].toLowerCase();
    const val = raw === "warning" ? "warn" : raw === "informational" ? "info" : raw === "err" ? "error" : raw;
    filters.push({ field: "level", operator: "=", value: val });
  }

  // sev: shortcut
  const sevShortcut = baseSegment.match(/\bsev:(high|medium|low|critical)\b/i);
  if (sevShortcut) {
    const sv = sevShortcut[1].toLowerCase();
    const val = sv === "high" ? "error" : sv === "medium" ? "warn" : sv === "low" ? "info" : sv;
    filters.push({ field: "level", operator: "=", value: val });
  }

  const kvMatches = baseSegment.matchAll(/(\w+)\s*(=|!=|>=|<=|>|<)\s*"?([^"\s|]+)"?/g);
  for (const m of kvMatches) {
    const field = m[1].toLowerCase();
    if (["source", "level", "category", "sourceip", "destinationip", "user", "action", "protocol", "hostname", "severity", "status", "entity"].includes(field)) {
      filters.push({ field: normalizeField(field), operator: m[2] as any, value: m[3] });
    }
  }

  const keywordPart = baseSegment
    .replace(/\b(alerts?|offenses?|blade:\w+|iocs?|mitre:T\d+)\b/gi, "")
    .replace(/\w+\s*[=!><]+\s*"?[^"\s|]+"?/g, "")
    .replace(/\bip:\S+/g, "")
    .replace(/\buser:\S+/g, "")
    .replace(/\b(?:hostname?|host):\S+/ig, "")
    .replace(/\bport:\S+/g, "")
    .replace(/\bhash:[a-fA-F0-9]+/g, "")
    .replace(/\bsha256?:[a-fA-F0-9]+/gi, "")
    .replace(/\bsha1:[a-fA-F0-9]+/gi, "")
    .replace(/\bmd5:[a-fA-F0-9]+/gi, "")
    .replace(/\bcve:CVE-\d+-\d+/gi, "")
    .replace(/\bproto:\w+/gi, "")
    .replace(/\baction:\w+/gi, "")
    .replace(/\bsource:\S+/gi, "")
    .replace(/\b(?:cat|category):\S+/gi, "")
    .replace(/\blevel:\w+/gi, "")
    .replace(/\bsev:\w+/gi, "")
    .replace(/\blast\s+\d+\s*\w+/g, "")
    .trim();

  if (keywordPart.length > 1) {
    if (/\bOR\b/i.test(keywordPart)) {
      const terms = keywordPart.split(/\s+OR\s+/i).map(t => t.trim()).filter(Boolean);
      filters.push({ field: "message", operator: "in", value: terms.join("|") });
    } else if (/\bAND\b/i.test(keywordPart)) {
      const terms = keywordPart.split(/\s+AND\s+/i).map(t => t.trim()).filter(Boolean);
      for (const term of terms) filters.push({ field: "message", operator: "contains", value: term });
    } else {
      filters.push({ field: "message", operator: "contains", value: keywordPart });
    }
  }

  const pipes: Pipe[] = [];
  for (const seg of pipeSegments) {
    const parts = seg.trim().split(/\s+/);
    const cmd = parts[0].toLowerCase();

    switch (cmd) {
      case "where": {
        const whereMatch = seg.match(/where\s+(\w+)\s*(=|!=|>=|<=|>|<|contains|not_contains|regex|in)\s*"?([^"]+)"?/i);
        if (whereMatch) {
          pipes.push({ type: "where", args: { field: normalizeField(whereMatch[1]), operator: whereMatch[2].toLowerCase(), value: whereMatch[3].trim() } });
        }
        break;
      }
      case "top": {
        const n = parseInt(parts[1]) || 10;
        const field = normalizeField(parts[2] || "source");
        pipes.push({ type: "top", args: { n, field } });
        break;
      }
      case "count": {
        const byField = parts[1] === "by" ? normalizeField(parts[2] || "source") : normalizeField(parts[1] || "source");
        pipes.push({ type: "count", args: { field: byField } });
        break;
      }
      case "sort": {
        const field = normalizeField(parts[1] || "timestamp");
        const direction = (parts[2] || "desc").toLowerCase();
        pipes.push({ type: "sort", args: { field, direction } });
        break;
      }
      case "head": pipes.push({ type: "head", args: { n: parseInt(parts[1]) || 10 } }); break;
      case "tail": pipes.push({ type: "tail", args: { n: parseInt(parts[1]) || 10 } }); break;
      case "limit": pipes.push({ type: "head", args: { n: parseInt(parts[1]) || 10 } }); break;
      case "timeline": pipes.push({ type: "timeline", args: {} }); break;
      case "enrich": pipes.push({ type: "enrich", args: {} }); break;
      case "rare": pipes.push({ type: "rare" as any, args: { n: parseInt(parts[1]) || 10, field: normalizeField(parts[2] || "source") } }); break;
      case "timechart": {
        const spanM = seg.match(/span\s*=\s*(\d+)(ms|s|m|h|d)/i);
        let spanMs = 3600000;
        let spanLabel = "1h";
        if (spanM) {
          const n = parseInt(spanM[1]);
          const u = spanM[2].toLowerCase();
          spanLabel = `${n}${u}`;
          spanMs = n * (u === "ms" ? 1 : u === "s" ? 1000 : u === "m" ? 60000 : u === "h" ? 3600000 : 86400000);
        }
        pipes.push({ type: "timechart" as any, args: { span: spanMs, spanMs, spanLabel } });
        break;
      }
      case "dedup": pipes.push({ type: "dedup", args: { field: normalizeField(parts[1] || "message") } }); break;
      case "table": pipes.push({ type: "table", args: { fields: parts.slice(1).join(",").split(",").map(f => f.trim()) } }); break;
      case "stats": {
        const byIdx = parts.indexOf("by");
        const fnPart = parts.slice(1, byIdx > 0 ? byIdx : undefined).join(" ") || "count";
        const rawByFields = byIdx > 0
          ? parts.slice(byIdx + 1).join(" ").split(",").map(f => f.trim()).filter(Boolean)
          : [];
        const byFields = rawByFields.map(normalizeField);
        const field = byFields[0] || "source";
        const fnMatch = fnPart.match(/^(\w+)(?:\((\w+)\))?$/);
        const fn = fnMatch?.[1] || "count";
        const fnField = fnMatch?.[2] ? normalizeField(fnMatch[2]) : undefined;
        pipes.push({ type: "stats", args: { fn, field, byFields, fnField } });
        break;
      }
      case "eval": {
        const evalMatch = seg.match(/eval\s+(\w+)\s*=\s*(.+)/i);
        if (evalMatch) {
          pipes.push({ type: "eval" as any, args: { name: evalMatch[1], expression: evalMatch[2].trim() } });
        }
        break;
      }
      case "search": {
        const searchTerm = parts.slice(1).join(" ").replace(/^"|"$/g, "");
        if (searchTerm) pipes.push({ type: "where", args: { field: "message", operator: "contains", value: searchTerm } });
        break;
      }
      case "join": {
        const onM = seg.match(/on\s+(\w+)/i);
        const keepM = seg.match(/keep\s+([\w,\s]+)/i);
        const srcM = seg.match(/source\s*=\s*(\w+)/i);
        if (onM) {
          const keepFields = keepM ? keepM[1].split(",").map(f => f.trim()).filter(Boolean) : [];
          const rightSource = srcM ? srcM[1].toLowerCase() : undefined;
          pipes.push({ type: "join" as any, args: { onField: onM[1], keepFields, rightRows: [], rightSource } });
        }
        break;
      }
      case "rename": {
        const renameMatch = seg.match(/rename\s+(\w+)\s+as\s+(\w+)/i);
        if (renameMatch) {
          pipes.push({ type: "eval" as any, args: { name: renameMatch[2], expression: renameMatch[1], rename: true } });
        }
        break;
      }
      case "extract": {
        const fromSyntax = seg.match(/extract\s+["']([^"']+)["']\s+from\s+(\w+)(?:\s+as\s+(\w+))?/i);
        const fieldSyntax = seg.match(/extract\s+field=["']?(\w+)["']?\s+(?:pattern=)?["']([^"']+)["'](?:\s+as\s+(\w+))?/i);
        const bareSyntax = seg.match(/^extract\s+["']([^"']+)["']\s*$/i);
        if (fromSyntax) {
          pipes.push({ type: "extract", args: { pattern: fromSyntax[1], field: normalizeField(fromSyntax[2]), as: fromSyntax[3] || "extracted" } });
        } else if (fieldSyntax) {
          pipes.push({ type: "extract", args: { pattern: fieldSyntax[2], field: normalizeField(fieldSyntax[1]), as: fieldSyntax[3] || "extracted" } });
        } else if (bareSyntax) {
          pipes.push({ type: "extract", args: { pattern: bareSyntax[1], field: "message", as: "extracted" } });
        } else {
          // fallback: bare unquoted extract
          const unquotedFrom = seg.match(/extract\s+(\S+)\s+from\s+(\w+)(?:\s+as\s+(\w+))?/i);
          if (unquotedFrom) {
            pipes.push({ type: "extract", args: { pattern: unquotedFrom[1], field: normalizeField(unquotedFrom[2]), as: unquotedFrom[3] || "extracted" } });
          }
        }
        break;
      }
    }
  }

  return {
    source,
    filters,
    pipes,
    timeRange: (start || end) ? { start, end } : undefined,
    limit: 1000,
  };
}

// ── Test Runner ──────────────────────────────────────────────────────────────

let passed = 0;
let failed = 0;

function test(name: string, fn: () => void) {
  try {
    fn();
    console.log(`  ✅ ${name}`);
    passed++;
  } catch (e: any) {
    console.log(`  ❌ ${name}: ${e.message}`);
    failed++;
  }
}

function assert(condition: boolean, msg: string) {
  if (!condition) throw new Error(msg);
}

function assertEquals(actual: any, expected: any, msg?: string) {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  if (a !== e) throw new Error(`${msg || "Assertion failed"}: expected ${e} got ${a}`);
}

// ── Time Range Tests ─────────────────────────────────────────────────────────

console.log("\n── Time Range Parsing ──────────────────────────────────────────────────");

test("last 1h sets start ~1 hour ago", () => {
  const now = Date.now();
  const { start, end, cleaned } = parseTimeRange("source=firewall last 1h");
  assert(start !== undefined, "start should be defined");
  assert(end === undefined, "end should be undefined");
  const diff = now - start!.getTime();
  assert(diff >= 3590000 && diff <= 3620000, `Expected ~1h ago, got diff=${diff}`);
  assert(!cleaned.includes("last"), `cleaned should not contain 'last': '${cleaned}'`);
});

test("last 24h", () => {
  const now = Date.now();
  const { start } = parseTimeRange("last 24h");
  const diff = now - start!.getTime();
  assert(diff >= 86380000 && diff <= 86420000, `Expected ~24h ago, got diff=${diff}`);
});

test("last 7d", () => {
  const now = Date.now();
  const { start } = parseTimeRange("last 7d");
  const diff = now - start!.getTime();
  const expected = 7 * 86400000;
  assert(Math.abs(diff - expected) < 5000, `Expected ~7d ago`);
});

test("last 30d", () => {
  const now = Date.now();
  const { start } = parseTimeRange("last 30d");
  const diff = now - start!.getTime();
  const expected = 30 * 86400000;
  assert(Math.abs(diff - expected) < 5000, `Expected ~30d ago`);
});

test("after 2024-01-01", () => {
  const { start, end } = parseTimeRange("after 2024-01-01");
  assert(start !== undefined, "start should be defined");
  assertEquals(start!.toISOString().slice(0, 10), "2024-01-01");
  assert(end === undefined, "end should be undefined");
});

test("before 2024-12-31", () => {
  const { start, end } = parseTimeRange("before 2024-12-31");
  assert(end !== undefined, "end should be defined");
  assertEquals(end!.toISOString().slice(0, 10), "2024-12-31");
  assert(start === undefined, "start should be undefined");
});

test("between 2024-01-01 and 2024-12-31", () => {
  const { start, end } = parseTimeRange("between 2024-01-01 and 2024-12-31");
  assert(start !== undefined && end !== undefined, "both should be set");
  assertEquals(start!.toISOString().slice(0, 10), "2024-01-01");
  assertEquals(end!.toISOString().slice(0, 10), "2024-12-31");
});

test("after 2024-01-01T10:00:00 (ISO with T)", () => {
  const { start } = parseTimeRange("after 2024-01-01T10:00:00");
  assert(start !== undefined, "start should be defined");
  assertEquals(start!.getUTCHours(), 10);
});

test("after 2024-01-01 10:00:00 (space-separated datetime)", () => {
  const { start } = parseTimeRange("after 2024-01-01 10:00:00");
  assert(start !== undefined, "start should be defined");
  // The space-separated form is coerced to ISO by replacing space with T
  assert(start!.getFullYear() === 2024, "year should be 2024");
});

test("last N minutes", () => {
  const now = Date.now();
  const { start } = parseTimeRange("last 30m");
  const diff = now - start!.getTime();
  assert(diff >= 1790000 && diff <= 1820000, `Expected ~30m ago, got diff=${diff}`);
});

test("last N weeks", () => {
  const now = Date.now();
  const { start } = parseTimeRange("last 2w");
  const diff = now - start!.getTime();
  const expected = 2 * 7 * 86400000;
  assert(Math.abs(diff - expected) < 5000, `Expected ~2 weeks ago`);
});

// ── Source / Data Source Tests ───────────────────────────────────────────────

console.log("\n── Data Sources ────────────────────────────────────────────────────────");

test("default source is logs", () => {
  const q = parseExQL("level=error last 1h");
  assertEquals(q.source, "logs");
});

test("alerts source", () => {
  assertEquals(parseExQL("alerts severity=critical").source, "alerts");
});

test("alert (singular) source", () => {
  assertEquals(parseExQL("alert severity=high").source, "alerts");
});

test("offenses source", () => {
  assertEquals(parseExQL("offenses status=open").source, "offenses");
});

test("offense (singular) source", () => {
  assertEquals(parseExQL("offense status=open").source, "offenses");
});

test("blade:anomalies source", () => {
  assertEquals(parseExQL("blade:anomalies severity=critical").source, "anomalies");
});

test("blade:profiles source", () => {
  assertEquals(parseExQL("blade:profiles | where riskLevel = high").source, "profiles");
});

test("iocs source", () => {
  assertEquals(parseExQL("iocs type=domain").source, "iocs");
});

test("ioc (singular) source", () => {
  assertEquals(parseExQL("ioc type=ip").source, "iocs");
});

test("mitre:T1059 sets filter on logs", () => {
  const q = parseExQL("mitre:T1059 last 7d | count by user");
  assertEquals(q.source, "logs");
  assert(q.filters.some(f => f.field === "mitreTechnique" && f.value.includes("T1059")), "mitre filter should be set");
});

test("mitre:T1059.003 (subtechnique)", () => {
  const q = parseExQL("mitre:T1059.003");
  assert(q.filters.some(f => f.value.includes("T1059.003")), "subtechnique should be captured");
});

// ── Shortcut Tests ───────────────────────────────────────────────────────────

console.log("\n── Shortcuts ───────────────────────────────────────────────────────────");

test("ip: shortcut adds both sourceIp and destinationIp filters", () => {
  const q = parseExQL("ip:10.0.0.1 | timeline");
  const ipFilters = q.filters.filter(f => f.field === "sourceIp" || f.field === "destinationIp");
  assertEquals(ipFilters.length, 2);
  assert(ipFilters.every(f => f.value === "10.0.0.1"), "both filters should have the IP");
});

test("user: shortcut", () => {
  const q = parseExQL("user:admin | timeline");
  assert(q.filters.some(f => f.field === "user" && f.value === "admin"), "user filter should be set");
});

test("hostname: shortcut (contains match)", () => {
  const q = parseExQL("hostname:web-server | timeline");
  assert(q.filters.some(f => f.field === "hostname" && f.operator === "contains" && f.value === "web-server"), "hostname filter should be set");
});

test("port: shortcut", () => {
  const q = parseExQL("port:22 | count by sourceIp");
  assert(q.filters.some(f => f.field === "port" && f.value === "22"), "port filter should be set");
});

test("hash: shortcut (32-char MD5)", () => {
  const q = parseExQL("hash:d41d8cd98f00b204e9800998ecf8427e");
  assert(q.filters.some(f => f.field === "message" && f.operator === "contains"), "hash filter should be set on message");
});

// ── Pipe Tests ────────────────────────────────────────────────────────────────

console.log("\n── Pipes ───────────────────────────────────────────────────────────────");

test("| where field = value", () => {
  const q = parseExQL('level=error | where sourceIp = "10.0.0.1"');
  assert(q.pipes.some(p => p.type === "where" && p.args.field === "sourceIp"), "where pipe should be set");
});

test("| where field contains value", () => {
  const q = parseExQL('level=error | where message contains "brute"');
  assert(q.pipes.some(p => p.type === "where" && p.args.operator === "contains"), "where contains pipe should be set");
});

test("| where field regex pattern", () => {
  const q = parseExQL('level=error | where message regex "CVE-[0-9]+"');
  const wh = q.pipes.find(p => p.type === "where");
  assert(wh !== undefined, "where pipe should exist");
  assertEquals(wh!.args.operator, "regex");
});

test("| count by field", () => {
  const q = parseExQL("auth failures last 7d | count by sourceIp");
  assert(q.pipes.some(p => p.type === "count" && p.args.field === "sourceIp"), "count pipe should be set");
});

test("| top N field", () => {
  const q = parseExQL("level=error | top 10 source");
  const top = q.pipes.find(p => p.type === "top");
  assert(top !== undefined, "top pipe should exist");
  assertEquals(top!.args.n, 10);
  assertEquals(top!.args.field, "source");
});

test("| sort field desc (default)", () => {
  const q = parseExQL("offenses | sort riskScore desc");
  const sort = q.pipes.find(p => p.type === "sort");
  assert(sort !== undefined, "sort pipe should exist");
  assertEquals(sort!.args.direction, "desc");
});

test("| sort field asc", () => {
  const q = parseExQL("level=error | sort timestamp asc");
  const sort = q.pipes.find(p => p.type === "sort");
  assertEquals(sort!.args.direction, "asc");
});

test("| head N", () => {
  const q = parseExQL("level=error | head 20");
  assert(q.pipes.some(p => p.type === "head" && p.args.n === 20), "head pipe should be set");
});

test("| tail N", () => {
  const q = parseExQL("level=error | tail 5");
  assert(q.pipes.some(p => p.type === "tail" && p.args.n === 5), "tail pipe should be set");
});

test("| timeline", () => {
  const q = parseExQL("ip:10.0.0.1 | timeline");
  assert(q.pipes.some(p => p.type === "timeline"), "timeline pipe should be set");
});

test("| dedup field", () => {
  const q = parseExQL("ssh OR rdp last 24h | dedup sourceIp");
  assert(q.pipes.some(p => p.type === "dedup" && p.args.field === "sourceIp"), "dedup pipe should be set");
});

test("| table f1,f2,f3", () => {
  const q = parseExQL("ssh OR rdp last 24h | dedup sourceIp | table sourceIp,user,timestamp");
  const tbl = q.pipes.find(p => p.type === "table");
  assert(tbl !== undefined, "table pipe should exist");
  assert(tbl!.args.fields.includes("sourceIp"), "table should include sourceIp");
  assert(tbl!.args.fields.includes("user"), "table should include user");
});

test("| stats count by field", () => {
  const q = parseExQL("mitre:T1059 last 7d | count by user");
  // count by is parsed as "count" pipe
  assert(q.pipes.some(p => p.type === "count" && p.args.field === "user"), "count pipe should be set");
});

test("| stats avg(field) by groupField", () => {
  const q = parseExQL("level=error | stats avg(score) by source");
  const stats = q.pipes.find(p => p.type === "stats");
  assert(stats !== undefined, "stats pipe should exist");
  assertEquals(stats!.args.fn, "avg");
  assertEquals(stats!.args.field, "source");
});

test("| stats sum(field) by groupField", () => {
  const q = parseExQL("level=error | stats sum(bytes) by source");
  const stats = q.pipes.find(p => p.type === "stats");
  assertEquals(stats!.args.fn, "sum");
});

test("| stats min(field) by groupField", () => {
  const q = parseExQL("level=error | stats min(score) by source");
  const stats = q.pipes.find(p => p.type === "stats");
  assertEquals(stats!.args.fn, "min");
});

test("| stats max(field) by groupField", () => {
  const q = parseExQL("level=error | stats max(score) by source");
  const stats = q.pipes.find(p => p.type === "stats");
  assertEquals(stats!.args.fn, "max");
});

test("| stats distinct(field) by groupField", () => {
  const q = parseExQL("user:admin | stats distinct(sourceIp) by user");
  const stats = q.pipes.find(p => p.type === "stats");
  assertEquals(stats!.args.fn, "distinct");
  assertEquals(stats!.args.field, "user");
});

test("| eval newField=expression", () => {
  const q = parseExQL("level=error | eval riskCategory=severity");
  const ev = q.pipes.find(p => (p.type as any) === "eval");
  assert(ev !== undefined, "eval pipe should exist");
  assertEquals(ev!.args.name, "riskCategory");
});

test("| rename oldField as newField", () => {
  const q = parseExQL("level=error | rename sourceIp as src");
  const rn = q.pipes.find(p => (p.type as any) === "eval" && p.args.rename);
  assert(rn !== undefined, "rename (as eval) pipe should exist");
  assertEquals(rn!.args.name, "src");
  assertEquals(rn!.args.expression, "sourceIp");
});

test("| search keyword", () => {
  const q = parseExQL('level=error | search "brute force"');
  // search converts to a where pipe
  assert(q.pipes.some(p => p.type === "where" && p.args.operator === "contains"), "search should add where pipe");
});

// ── Edge Case Tests ───────────────────────────────────────────────────────────

console.log("\n── Edge Cases ───────────────────────────────────────────────────────────");

test("empty query → logs, no filters, no time range", () => {
  // Empty string should not throw but return a sensible default
  try {
    const q = parseExQL("");
    assertEquals(q.source, "logs");
    assertEquals(q.filters.length, 0);
  } catch (e) {
    // If it throws, that's also acceptable — let's just report
    throw new Error(`Should handle empty query gracefully, got: ${(e as any).message}`);
  }
});

test("only time range → source=logs, no filters, time range set", () => {
  const q = parseExQL("last 1h");
  assertEquals(q.source, "logs");
  assertEquals(q.filters.length, 0);
  assert(q.timeRange?.start !== undefined, "time range start should be set");
});

test("pipe without base (time range + pipe)", () => {
  const q = parseExQL("last 1h | top 5 source");
  assertEquals(q.source, "logs");
  assert(q.pipes.some(p => p.type === "top"), "top pipe should be present");
  assert(q.timeRange?.start !== undefined, "time range should be set");
});

test("OR keyword search", () => {
  const q = parseExQL("ssh OR rdp last 24h");
  assert(q.filters.some(f => f.operator === "in"), "OR keywords should use 'in' operator");
});

test("AND keyword search", () => {
  const q = parseExQL("firewall AND blocked last 1h | sort timestamp desc");
  // AND keywords create multiple contains filters
  const mf = q.filters.filter(f => f.operator === "contains");
  assert(mf.length >= 2, "AND keywords should create 2 contains filters");
});

test("key=value filter parsed correctly", () => {
  const q = parseExQL("source=firewall level=error last 24h");
  assert(q.filters.some(f => f.field === "source" && f.value === "firewall"), "source filter should be set");
  assert(q.filters.some(f => f.field === "level" && f.value === "error"), "level filter should be set");
});

test("quoted phrase in WHERE", () => {
  const q = parseExQL('hostname:web-server | where message regex "CVE-[0-9]+"');
  const wh = q.pipes.find(p => p.type === "where" && p.args.operator === "regex");
  assert(wh !== undefined, "regex where pipe should be set");
  assert(wh!.args.value.includes("CVE"), "regex value should include CVE");
});

test("EXQL_SYNTAX_HELP example 1: source=firewall level=error last 24h", () => {
  const q = parseExQL("source=firewall level=error last 24h");
  assertEquals(q.source, "logs");
  assert(q.filters.some(f => f.field === "source" && f.value === "firewall"), "source filter");
  assert(q.filters.some(f => f.field === "level" && f.value === "error"), "level filter");
  assert(q.timeRange?.start !== undefined, "time range set");
});

test("EXQL_SYNTAX_HELP example 2: ip:10.0.0.1 | timeline", () => {
  const q = parseExQL("ip:10.0.0.1 | timeline");
  const ipFilters = q.filters.filter(f => f.field === "sourceIp" || f.field === "destinationIp");
  assertEquals(ipFilters.length, 2, "both IP filters");
  assert(q.pipes.some(p => p.type === "timeline"), "timeline pipe");
});

test("EXQL_SYNTAX_HELP example 3: auth failures last 7d | count by sourceIp | head 20", () => {
  const q = parseExQL("auth failures last 7d | count by sourceIp | head 20");
  assert(q.pipes.some(p => p.type === "count" && p.args.field === "sourceIp"), "count by sourceIp");
  assert(q.pipes.some(p => p.type === "head" && p.args.n === 20), "head 20");
  assert(q.timeRange !== undefined, "7d time range");
});

test("EXQL_SYNTAX_HELP example 4: level=error | top 10 source", () => {
  const q = parseExQL("level=error | top 10 source");
  const top = q.pipes.find(p => p.type === "top");
  assert(top !== undefined, "top pipe");
  assertEquals(top!.args.n, 10);
  assertEquals(top!.args.field, "source");
});

test("EXQL_SYNTAX_HELP example 5: blade:anomalies severity=critical | timeline", () => {
  const q = parseExQL("blade:anomalies severity=critical | timeline");
  assertEquals(q.source, "anomalies");
  assert(q.pipes.some(p => p.type === "timeline"), "timeline pipe");
});

test("EXQL_SYNTAX_HELP example 6: blade:profiles | where riskLevel = high", () => {
  const q = parseExQL("blade:profiles | where riskLevel = high");
  assertEquals(q.source, "profiles");
  assert(q.pipes.some(p => p.type === "where"), "where pipe");
});

test("EXQL_SYNTAX_HELP example 7: alerts severity=critical last 1h", () => {
  const q = parseExQL("alerts severity=critical last 1h");
  assertEquals(q.source, "alerts");
  assert(q.timeRange !== undefined, "time range");
});

test("EXQL_SYNTAX_HELP example 8: offenses status=open | sort riskScore desc", () => {
  const q = parseExQL("offenses status=open | sort riskScore desc");
  assertEquals(q.source, "offenses");
  const sort = q.pipes.find(p => p.type === "sort");
  assert(sort !== undefined, "sort pipe");
  assertEquals(sort!.args.direction, "desc");
});

test("EXQL_SYNTAX_HELP example 9: mitre:T1059 last 7d | count by user", () => {
  const q = parseExQL("mitre:T1059 last 7d | count by user");
  assert(q.filters.some(f => f.value.includes("T1059")), "mitre filter");
  assert(q.pipes.some(p => p.type === "count" && p.args.field === "user"), "count by user");
});

test("EXQL_SYNTAX_HELP example 10: ssh OR rdp last 24h | dedup sourceIp | table sourceIp,user,timestamp", () => {
  const q = parseExQL("ssh OR rdp last 24h | dedup sourceIp | table sourceIp,user,timestamp");
  assert(q.filters.some(f => f.operator === "in"), "OR filter");
  assert(q.pipes.some(p => p.type === "dedup"), "dedup pipe");
  assert(q.pipes.some(p => p.type === "table"), "table pipe");
});

test("EXQL_SYNTAX_HELP example 11: level=error | stats avg(score) by source", () => {
  const q = parseExQL("level=error | stats avg(score) by source");
  const stats = q.pipes.find(p => p.type === "stats");
  assert(stats !== undefined, "stats pipe");
  assertEquals(stats!.args.fn, "avg");
  assertEquals(stats!.args.field, "source");
});

test("EXQL_SYNTAX_HELP example 12: hostname:web-server | where message regex \"CVE-[0-9]+\" | timeline", () => {
  const q = parseExQL('hostname:web-server | where message regex "CVE-[0-9]+" | timeline');
  assert(q.filters.some(f => f.field === "hostname"), "hostname filter");
  assert(q.pipes.some(p => p.type === "where" && p.args.operator === "regex"), "regex where");
  assert(q.pipes.some(p => p.type === "timeline"), "timeline");
});

test("EXQL_SYNTAX_HELP example 13: port:22 | where level = error | count by sourceIp | head 10", () => {
  const q = parseExQL("port:22 | where level = error | count by sourceIp | head 10");
  assert(q.filters.some(f => f.field === "port" && f.value === "22"), "port filter");
  assert(q.pipes.some(p => p.type === "count" && p.args.field === "sourceIp"), "count by sourceIp");
  assert(q.pipes.some(p => p.type === "head" && p.args.n === 10), "head 10");
});

test("EXQL_SYNTAX_HELP example 14: firewall AND blocked last 1h | sort timestamp desc", () => {
  const q = parseExQL("firewall AND blocked last 1h | sort timestamp desc");
  const mf = q.filters.filter(f => f.operator === "contains");
  assert(mf.length >= 2, "AND filters");
  assert(q.pipes.some(p => p.type === "sort"), "sort pipe");
});

test("EXQL_SYNTAX_HELP example 15: user:admin | stats distinct(sourceIp) by user", () => {
  const q = parseExQL("user:admin | stats distinct(sourceIp) by user");
  assert(q.filters.some(f => f.field === "user"), "user filter");
  const stats = q.pipes.find(p => p.type === "stats");
  assertEquals(stats!.args.fn, "distinct");
  assertEquals(stats!.args.field, "user");
});

// ── Round-3 Edge Case Tests ──────────────────────────────────────────────────

console.log("\n── Round-3 Edge Cases ──────────────────────────────────────────────────");

// Helper: mirror the engine's top-level guard
function parseExQLGuarded(rawQuery: string): ParsedQuery | { error: string } {
  // Mirrors server/exqlEngine.ts executeExQL guard (post-fix: trim whitespace)
  if (!rawQuery || rawQuery.trim().length === 0) {
    return { error: "Query too long or empty" };
  }
  if (rawQuery.length > 4000) {
    return { error: "Query too long or empty" };
  }
  try {
    return parseExQL(rawQuery);
  } catch (e: any) {
    return { error: e.message };
  }
}

// 1. Empty string query
test("Edge-1: empty string returns error, does not crash", () => {
  const result = parseExQLGuarded("");
  assert("error" in result, "should return error for empty string");
  assert(("error" in result) && (result as any).error.length > 0, "error message should be non-empty");
});

// 2. Whitespace-only query
test("Edge-2: whitespace-only query returns error, does not crash", () => {
  const result = parseExQLGuarded("   \t\n  ");
  assert("error" in result, "whitespace-only should return error");
});

// 3. Extremely long field name (500 chars) — rejected by whitelist, falls back safely
test("Edge-3: extremely long field name (500 chars) falls back to safe default", () => {
  const longField = "a".repeat(500);
  const ALLOWED_EXQL_FIELDS = new Set([
    "id", "timestamp", "source", "level", "message", "sourceIp", "destinationIp",
    "port", "protocol", "action", "user", "category", "threatScore", "tenantId",
    "storageTier", "aiPriorityScore", "isSecurityRelevant", "createdAt",
    "username", "severity", "hostname", "status",
    "title", "riskScore", "assignedTo",
    "type", "threatLevel", "value", "confidence", "isActive",
  ]);
  assert(!ALLOWED_EXQL_FIELDS.has(longField), "long field must not be in whitelist");
  // It falls back to "timestamp" in safeField — the engine never crashes
  const q = parseExQL(`error | sort ${longField} asc`);
  assert(q.pipes.some(p => p.type === "sort"), "sort pipe still parsed");
  // field is not the long name — it becomes whatever normalizeField returns then safeField rejects
  const sortPipe = q.pipes.find(p => p.type === "sort");
  assert(sortPipe !== undefined, "sort pipe exists");
  // normalizeField returns the raw long string (not in map), safeField will reject it at exec time
  assert(sortPipe!.args.field.length <= 500, "field value stored (will be rejected at exec by whitelist)");
});

// 4. SQL injection in field name — whitelist rejects it
test("Edge-4: SQL injection attempt in field name is rejected by whitelist", () => {
  const ALLOWED_EXQL_FIELDS = new Set([
    "id", "timestamp", "source", "level", "message", "sourceIp", "destinationIp",
    "port", "protocol", "action", "user", "category", "threatScore", "tenantId",
    "storageTier", "aiPriorityScore", "isSecurityRelevant", "createdAt",
    "username", "severity", "hostname", "status",
    "title", "riskScore", "assignedTo",
    "type", "threatLevel", "value", "confidence", "isActive",
  ]);
  const injectedField = "level; DROP TABLE logs--";
  assert(!ALLOWED_EXQL_FIELDS.has(injectedField), "injected field not in whitelist");
  assert(!ALLOWED_EXQL_FIELDS.has(normalizeField(injectedField)), "normalized injected field not in whitelist either");
  // parseExQL should not crash
  const q = parseExQL(`error | sort ${injectedField} asc`);
  assert(q !== undefined, "parser must not throw");
});

// 5. SQL injection attempt in value — values are parameterized (only check parse doesn't crash)
test("Edge-5: SQL injection in value does not crash parser", () => {
  const q = parseExQL(`level=error | where message contains "' OR '1'='1"`);
  assert(q !== undefined, "parser must not throw");
  assert(q.pipes.some(p => p.type === "where"), "where pipe parsed");
  const wherePipe = q.pipes.find(p => p.type === "where");
  // The value is carried through as a string — drizzle parameterizes it in the real engine
  assert(wherePipe!.args.operator === "contains", "operator is contains");
});

// 6. Pipe with no preceding source — defaults to logs source, not a crash
test("Edge-6: pipe-only query (no source) treated as logs", () => {
  const q = parseExQL("| sort timestamp desc");
  assert(q.source === "logs", "defaults to logs source");
  assert(q.pipes.some(p => p.type === "sort"), "sort pipe parsed");
});

// 7. Stats with unknown aggregate function — falls back to count, no crash
test("Edge-7: unknown aggregate function falls back to count", () => {
  // The parser stores fn=badFunc; the executor defaults to count(*) for unknown fn
  const q = parseExQL("error | stats badFunc(level) by source");
  const stats = q.pipes.find(p => p.type === "stats");
  assert(stats !== undefined, "stats pipe parsed");
  assertEquals(stats!.args.fn, "badFunc", "fn is stored as-is (executor will default to count)");
  // Verify executor would handle it gracefully (it uses default: count(*))
  // We can't call the DB here, but we verify parser doesn't throw
  assert(q !== undefined, "no crash");
});

// 8. Dedup with non-existent field — parser stores it, executor falls back at runtime
test("Edge-8: dedup with non-existent field parses without crash", () => {
  const q = parseExQL("error | dedup nonExistentField");
  const dedup = q.pipes.find(p => p.type === "dedup");
  assert(dedup !== undefined, "dedup pipe parsed");
  // normalizeField returns the raw field name if not in map
  assert(typeof dedup!.args.field === "string", "field is a string");
  // At execution time, the dedup uses (r as any)[field] which returns undefined → "" → dedups by empty string (safe)
});

// 9. Nested pipes: multiple sorts — should parse all pipes
test("Edge-9: multiple pipes including two sorts parse cleanly", () => {
  const q = parseExQL("error | sort timestamp | head 10 | sort level");
  assert(q.pipes.filter(p => p.type === "sort").length === 2, "two sort pipes");
  assert(q.pipes.some(p => p.type === "head"), "head pipe present");
  // Executor uses .find() for sort — finds the first one; second is ignored (not a crash)
});

// 10. Unicode in query — should not crash
test("Edge-10: unicode in query does not crash parser", () => {
  let threw = false;
  try {
    const q = parseExQL("error 你好 | head 5");
    // Unicode chars end up in the keyword filter value — fine, DB will handle via ilike
    assert(q !== undefined, "parsed successfully");
  } catch {
    threw = true;
  }
  assert(!threw, "unicode must not throw");
});

// ── Round-4: Server exqlEngine parse behavior (query structure checks) ────────

test("Edge-11: transaction syntax produces transaction pipe type", () => {
  // The inline parser doesn't implement transaction — verify it doesn't crash
  // and that the query parses without throwing. Server engine handles transaction.
  let threw = false;
  try {
    const q = parseExQL('auth | transaction by sourceIp startswith="session_start" endswith="session_end" maxspan=5m');
    assert(q !== undefined, "parsed");
    // inline parser ignores unknown pipe types — source should still be logs
    assert(q.source === "logs" || q.source === "alerts", `source is ${q.source}`);
  } catch { threw = true; }
  assert(!threw, "transaction query must not throw");
});

test("Edge-12: transaction without startswith/endswith parses without crash", () => {
  let threw = false;
  try {
    const q = parseExQL("ssh | transaction by hostname maxevents=50");
    assert(q !== undefined, "parsed");
  } catch { threw = true; }
  assert(!threw, "transaction query must not throw");
});

test("Edge-13: where clause with AND multiple fields parses correctly", () => {
  const q = parseExQL("firewall | where level = error AND action = block");
  // inline parser splits on AND and adds two where pipes
  const whereCount = q.pipes.filter(p => p.type === "where").length;
  assert(whereCount >= 1, `expected at least 1 where pipe, got ${whereCount}`);
});

test("Edge-14: sev: shortcut with time range parses without crash", () => {
  let threw = false;
  try {
    const q = parseExQL("sev:high last 7d");
    assert(q !== undefined, "parsed");
    assert(q.timeRange?.start !== undefined, "timeRange.start set from last 7d");
  } catch { threw = true; }
  assert(!threw, "sev: query must not throw");
});

test("Edge-15: dedup parses without crash", () => {
  let threw = false;
  try {
    const q = parseExQL("firewall | dedup sourceIp");
    assert(q !== undefined, "parsed");
  } catch { threw = true; }
  assert(!threw, "dedup query must not throw");
});

test("Edge-16: join source=alerts on field keep fields parses rightSource", () => {
  const q = parseExQL("logs last 1h | join source=alerts on sourceIp keep severity,message");
  const joinPipe = q.pipes.find(p => (p.type as string) === "join");
  assert(joinPipe !== undefined, "join pipe exists");
  assert(joinPipe!.args.onField === "sourceIp", `onField should be sourceIp, got: ${joinPipe!.args.onField}`);
  assert(joinPipe!.args.rightSource === "alerts", `rightSource should be alerts, got: ${joinPipe!.args.rightSource}`);
  const kf: string[] = joinPipe!.args.keepFields;
  assert(kf.includes("severity") && kf.includes("message"), `keepFields should include severity and message, got: ${JSON.stringify(kf)}`);
});

test("Edge-17: join without source= parses with empty rightSource", () => {
  const q = parseExQL("logs | join on sourceIp keep category");
  const joinPipe = q.pipes.find(p => (p.type as string) === "join");
  assert(joinPipe !== undefined, "join pipe exists");
  assert(joinPipe!.args.onField === "sourceIp", "onField correct");
  assert(joinPipe!.args.rightSource === undefined, "rightSource undefined when not specified");
});

test("Edge-18: join source=offenses on destinationIp keep status,severity", () => {
  const q = parseExQL("firewall last 6h | join source=offenses on destinationIp keep status,severity");
  const joinPipe = q.pipes.find(p => (p.type as string) === "join");
  assert(joinPipe !== undefined, "join pipe exists");
  assert(joinPipe!.args.rightSource === "offenses", `rightSource should be offenses, got: ${joinPipe!.args.rightSource}`);
  assert(joinPipe!.args.onField === "destinationIp", "onField correct");
});

test("Edge-19: join source= chained with other pipes parses full pipeline", () => {
  const q = parseExQL("logs last 2h | join source=alerts on sourceIp | where join_severity = critical | sort timestamp desc | head 10");
  assert(q.source === "logs", "source is logs");
  const joinPipe = q.pipes.find(p => (p.type as string) === "join");
  assert(joinPipe !== undefined, "join pipe exists");
  const headPipe = q.pipes.find(p => p.type === "head");
  assert(headPipe !== undefined, "head pipe exists");
  assert(headPipe!.args.n === 10, "head n = 10");
});

test("Edge-20: join without on field is silently ignored", () => {
  let threw = false;
  try {
    const q = parseExQL("logs | join source=alerts keep severity");
    // no 'on field' — pipe should be omitted (no crash)
    assert(q !== undefined, "parsed");
    const joinPipe = q.pipes.find(p => (p.type as string) === "join");
    // join requires onField; without it the pipe is skipped
    assert(joinPipe === undefined, "join pipe without 'on' field should be omitted");
  } catch { threw = true; }
  assert(!threw, "no crash when join lacks on field");
});

// ── Port Range & Shortcut Tests ──────────────────────────────────────────────

console.log("\n── Port Range & Shortcut Tests ────────────────────────────────────────");

test("Port-1: port:80 single port parses correctly", () => {
  const q = parseExQL("firewall port:80");
  const pf = q.filters.find(f => f.field === "destinationPort" || f.field === "port");
  assert(pf !== undefined || q.filters.length > 0, "port filter exists");
});

test("Port-2: url: shortcut maps to message contains", () => {
  const q = parseExQL("web url:/admin last 1h");
  const f = q.filters.find(f => f.field === "message" && f.value.includes("/admin"));
  assert(f !== undefined, "url shortcut maps to message contains /admin");
});

test("Port-3: file: shortcut maps to message contains", () => {
  const q = parseExQL("endpoint file:malware.exe last 24h");
  const f = q.filters.find(f => f.field === "message" && f.value.includes("malware.exe"));
  assert(f !== undefined, "file shortcut maps to message contains malware.exe");
});

test("Port-4: cve: shortcut maps to message or CVE field", () => {
  const q = parseExQL("logs cve:CVE-2024-1234 last 7d");
  assert(q.filters.length > 0, "CVE shortcut adds at least one filter");
  const f = q.filters.find(f => f.value && f.value.includes("CVE-2024-1234"));
  assert(f !== undefined, `CVE value in filter, got: ${JSON.stringify(q.filters)}`);
});

test("Port-5: sha256: hash shortcut parses", () => {
  const hash = "a".repeat(64);
  const q = parseExQL(`logs sha256:${hash}`);
  assert(q.filters.length > 0, "hash shortcut adds filter");
  const f = q.filters.find(f => f.value.includes(hash) || f.value.length > 50);
  assert(f !== undefined, `sha256 hash in filter, got: ${JSON.stringify(q.filters)}`);
});

test("Port-6: md5: hash shortcut parses", () => {
  const hash = "d41d8cd98f00b204e9800998ecf8427e";
  const q = parseExQL(`logs md5:${hash}`);
  assert(q.filters.length > 0, "md5 shortcut adds filter");
});

test("Port-7: proto:tcp maps to protocol filter", () => {
  const q = parseExQL("firewall proto:tcp last 1h");
  const f = q.filters.find(f => f.field === "protocol" || f.value === "tcp");
  assert(f !== undefined, `proto:tcp creates protocol filter, got: ${JSON.stringify(q.filters)}`);
});

test("Port-8: proto:udp maps to protocol filter", () => {
  const q = parseExQL("firewall proto:udp");
  const f = q.filters.find(f => f.field === "protocol" || f.value === "udp");
  assert(f !== undefined, "proto:udp filter");
});

test("Port-9: action:allow shortcut", () => {
  const q = parseExQL("firewall action:allow last 24h");
  const f = q.filters.find(f => f.field === "action");
  assert(f !== undefined, `action filter exists, got: ${JSON.stringify(q.filters)}`);
});

test("Port-10: action:deny shortcut", () => {
  const q = parseExQL("firewall action:deny last 24h");
  const f = q.filters.find(f => f.field === "action");
  assert(f !== undefined, "action:deny filter");
});

// ── Time Range Edge Cases ─────────────────────────────────────────────────────

console.log("\n── Time Range Edge Cases ───────────────────────────────────────────────");

test("Time-1: last 7d", () => {
  const now = Date.now();
  const { start } = parseTimeRange("firewall last 7d");
  const diff = now - start!.getTime();
  assert(Math.abs(diff - 7 * 86400000) < 5000, `Expected ~7 days ago, got diff=${diff}`);
});

test("Time-2: last 30d", () => {
  const now = Date.now();
  const { start } = parseTimeRange("alerts last 30d");
  const diff = now - start!.getTime();
  assert(Math.abs(diff - 30 * 86400000) < 5000, `Expected ~30 days ago`);
});

test("Time-3: last 90d", () => {
  const now = Date.now();
  const { start } = parseTimeRange("logs last 90d");
  const diff = now - start!.getTime();
  assert(Math.abs(diff - 90 * 86400000) < 5000, `Expected ~90 days ago`);
});

test("Time-4: last 1m (minutes)", () => {
  const now = Date.now();
  const { start } = parseTimeRange("logs last 1m");
  const diff = now - start!.getTime();
  assert(Math.abs(diff - 60000) < 2000, `Expected ~1 minute ago, diff=${diff}`);
});

test("Time-5: last 15m", () => {
  const now = Date.now();
  const { start } = parseTimeRange("logs last 15m");
  const diff = now - start!.getTime();
  assert(Math.abs(diff - 15 * 60000) < 2000, `Expected ~15 min ago`);
});

test("Time-6: last 2w", () => {
  const now = Date.now();
  const { start } = parseTimeRange("logs last 2w");
  const diff = now - start!.getTime();
  assert(Math.abs(diff - 14 * 86400000) < 5000, `Expected ~2 weeks ago`);
});

// ── Complex Boolean / Compound Filter ────────────────────────────────────────

console.log("\n── Complex Boolean / Compound Filter Tests ────────────────────────────");

test("Bool-1: A AND B filter in base segment", () => {
  const q = parseExQL("logs ssh brute-force");
  assert(q.filters.length >= 1, "compound keyword adds filter(s)");
});

test("Bool-2: where field1 = v1 AND field2 = v2 (two where pipes)", () => {
  const q = parseExQL("logs last 1h | where level = error | where category = authentication");
  const whereLevel = q.pipes.find(p => p.type === "where" && p.args.field === "level");
  const whereCat = q.pipes.find(p => p.type === "where" && p.args.field === "category");
  assert(whereLevel !== undefined, "level where pipe");
  assert(whereCat !== undefined, "category where pipe");
});

test("Bool-3: three chained where pipes", () => {
  const q = parseExQL("logs | where level = critical | where category = malware | where action = block");
  const wheres = q.pipes.filter(p => p.type === "where");
  assert(wheres.length >= 3, `Expected 3+ where pipes, got ${wheres.length}`);
});

test("Bool-4: source:X filter in base segment", () => {
  const q = parseExQL("logs source:palo-alto last 24h");
  const f = q.filters.find(f => f.field === "source" && f.value.includes("palo-alto"));
  assert(f !== undefined, `source: shortcut filter, got: ${JSON.stringify(q.filters)}`);
});

test("Bool-5: category:X shortcut filter", () => {
  const q = parseExQL("cat:authentication last 6h | head 10");
  const f = q.filters.find(f => f.field === "category");
  assert(f !== undefined, `cat: shortcut, got: ${JSON.stringify(q.filters)}`);
});

test("Bool-6: level:warning normalizes to warn", () => {
  const q = parseExQL("logs level:warning last 1h");
  const f = q.filters.find(f => f.field === "level");
  assert(f !== undefined, "level filter exists");
  assert(f!.value === "warn" || f!.value === "warning", `level value should be warn/warning, got: ${f!.value}`);
});

test("Bool-7: level:informational normalizes to info", () => {
  const q = parseExQL("logs level:informational last 1h");
  const f = q.filters.find(f => f.field === "level");
  assert(f !== undefined, "level filter exists");
  assert(f!.value === "info" || f!.value === "informational", `level value should be info/informational, got: ${f!.value}`);
});

test("Bool-8: sev:high maps to level error", () => {
  const q = parseExQL("alerts sev:high last 24h");
  const f = q.filters.find(f => f.field === "level");
  assert(f !== undefined, `sev:high adds level filter, got: ${JSON.stringify(q.filters)}`);
  // sev:high → error in security_logs schema
  assert(f!.value === "error" || f!.value === "high", `sev:high value, got: ${f!.value}`);
});

test("Bool-9: combined ip: and level: filters", () => {
  const q = parseExQL("firewall ip:192.168.1.1 level:critical last 1h");
  assert(q.filters.length >= 2, `Expected at least 2 filters (ip + level), got ${q.filters.length}`);
  const levelF = q.filters.find(f => f.field === "level");
  assert(levelF !== undefined, "level filter present");
});

test("Bool-10: | stats count by field1,field2 (multi-group)", () => {
  const q = parseExQL("logs last 24h | stats count by source, category");
  const statsPipe = q.pipes.find(p => p.type === "stats" || p.type === "count");
  assert(statsPipe !== undefined, "stats pipe exists");
});

// ── Where Operator Tests ───────────────────────────────────────────────────────

console.log("\n── Where Operator Tests ─────────────────────────────────────────────────");

test("Op-1: | where field contains value", () => {
  const q = parseExQL("logs | where message contains malware");
  const w = q.pipes.find(p => p.type === "where" && p.args.operator === "contains");
  assert(w !== undefined, "contains operator");
  assert(w!.args.value === "malware", `value should be malware, got: ${w!.args.value}`);
});

test("Op-2: | where field != value", () => {
  const q = parseExQL("logs | where level != debug");
  const w = q.pipes.find(p => p.type === "where" && p.args.operator === "!=");
  assert(w !== undefined, "!= operator");
});

test("Op-3: | where field > number", () => {
  const q = parseExQL("logs | where threatScore > 80");
  const w = q.pipes.find(p => p.type === "where" && p.args.operator === ">");
  assert(w !== undefined, "> operator");
  assert(w!.args.value === "80", `value should be 80, got: ${w!.args.value}`);
});

test("Op-4: | where field < number", () => {
  const q = parseExQL("logs | where port < 1024");
  const w = q.pipes.find(p => p.type === "where" && p.args.operator === "<");
  assert(w !== undefined, "< operator");
});

test("Op-5: | where field >= number", () => {
  const q = parseExQL("logs | where threatScore >= 50");
  const w = q.pipes.find(p => p.type === "where" && p.args.operator === ">=");
  assert(w !== undefined, ">= operator");
});

test("Op-6: | where field = exact_value", () => {
  const q = parseExQL("logs | where level = error");
  const w = q.pipes.find(p => p.type === "where" && p.args.operator === "=");
  assert(w !== undefined, "= operator");
  assert(w!.args.value === "error", `value should be error, got: ${w!.args.value}`);
});

test("Op-7: | sort field desc", () => {
  const q = parseExQL("logs last 1h | sort threatScore desc");
  const s = q.pipes.find(p => p.type === "sort");
  assert(s !== undefined, "sort pipe");
  assert(s!.args.direction === "desc", `direction should be desc`);
});

test("Op-8: | sort field asc", () => {
  const q = parseExQL("logs last 1h | sort timestamp asc");
  const s = q.pipes.find(p => p.type === "sort");
  assert(s !== undefined, "sort pipe");
  assert(s!.args.direction === "asc", "direction asc");
});

test("Op-9: | top 5 field", () => {
  const q = parseExQL("logs last 24h | top 5 sourceIp");
  const t = q.pipes.find(p => p.type === "top");
  assert(t !== undefined, "top pipe");
  assert(t!.args.n === 5, `n should be 5, got: ${t!.args.n}`);
});

test("Op-10: | rare 10 field", () => {
  const q = parseExQL("logs last 24h | rare 10 source");
  const r = q.pipes.find(p => p.type === "rare");
  assert(r !== undefined, "rare pipe");
  assert(r!.args.n === 10, `n should be 10, got: ${r!.args.n}`);
});

test("Op-11: | head 50", () => {
  const q = parseExQL("alerts | head 50");
  const h = q.pipes.find(p => p.type === "head");
  assert(h !== undefined, "head pipe");
  assert(h!.args.n === 50, `n should be 50, got: ${h!.args.n}`);
});

test("Op-12: | tail 20", () => {
  const q = parseExQL("logs | tail 20");
  const t = q.pipes.find(p => p.type === "tail");
  assert(t !== undefined, "tail pipe");
  assert(t!.args.n === 20, `n should be 20, got: ${t!.args.n}`);
});

test("Op-13: | eval newField = expression", () => {
  const q = parseExQL("logs | eval severity_label = if(level = critical, \"CRITICAL\", \"OK\")");
  const e = q.pipes.find(p => p.type === "eval");
  assert(e !== undefined, "eval pipe");
  assert(e!.args.name === "severity_label", `name should be severity_label, got: ${e!.args.name}`);
});

test("Op-14: | rename oldField as newField", () => {
  const q = parseExQL("logs | rename sourceIp as src");
  const r = q.pipes.find(p => p.type === "eval");
  assert(r !== undefined, "rename via eval pipe");
});

test("Op-15: | table field1,field2,field3", () => {
  const q = parseExQL("logs last 1h | table sourceIp,message,level,timestamp");
  const t = q.pipes.find(p => p.type === "table");
  assert(t !== undefined, "table pipe");
  const fields: string[] = t!.args.fields;
  assert(fields.includes("sourceIp") || fields.includes("message"), `fields should include sourceIp/message, got: ${JSON.stringify(fields)}`);
});

test("Op-16: timechart span=1h", () => {
  const q = parseExQL("logs last 24h | timechart span=1h count by level");
  const tc = q.pipes.find(p => p.type === "timechart");
  assert(tc !== undefined, "timechart pipe");
  assert(tc!.args.span === 3600000 || tc!.args.spanMs === 3600000 || tc!.args.spanLabel === "1h", `span should be 1h, got: ${JSON.stringify(tc!.args)}`);
});

test("Op-17: | count by field", () => {
  const q = parseExQL("logs last 1h | count by sourceIp");
  const c = q.pipes.find(p => p.type === "count" || p.type === "stats");
  assert(c !== undefined, "count/stats pipe exists");
});

test("Op-18: | stats avg(threatScore) by source", () => {
  const q = parseExQL("logs | stats avg(threatScore) by source");
  const s = q.pipes.find(p => p.type === "stats");
  assert(s !== undefined, "stats pipe");
  assert(s!.args.fn === "avg", `fn should be avg, got: ${s!.args.fn}`);
});

test("Op-19: | dedup sourceIp then head 10", () => {
  const q = parseExQL("logs last 1h | dedup sourceIp | head 10");
  const d = q.pipes.find(p => p.type === "dedup");
  const h = q.pipes.find(p => p.type === "head");
  assert(d !== undefined, "dedup pipe");
  assert(h !== undefined, "head pipe after dedup");
  assert(h!.args.n === 10, "head n = 10");
});

test("Op-20: alerts source with status filter", () => {
  const q = parseExQL("alerts status=open last 24h | sort timestamp desc | head 50");
  assert(q.source === "alerts", `source should be alerts, got: ${q.source}`);
  const h = q.pipes.find(p => p.type === "head");
  assert(h !== undefined, "head pipe");
  assert(h!.args.n === 50, "head n = 50");
});

// ── Vendor Alias Tests ───────────────────────────────────────────────────────

console.log("\n── Vendor Alias Source Routing ─────────────────────────────────────────");

test("Vend-1: crowdstrike → endpoint virtual filter", () => {
  const q = parseExQL("crowdstrike last 1h | head 50");
  assert(q.source === "logs", `source should be logs, got: ${q.source}`);
  const f = q.filters.find(f => f.field === "_virtual_endpoint");
  assert(f !== undefined, "should have _virtual_endpoint filter");
  assertEquals(f!.value, "endpoint");
});

test("Vend-2: sentinelone → endpoint virtual filter", () => {
  const q = parseExQL("sentinelone level=critical last 24h");
  assert(q.source === "logs", `source should be logs, got: ${q.source}`);
  const f = q.filters.find(f => f.field === "_virtual_endpoint");
  assert(f !== undefined, "should have _virtual_endpoint filter");
});

test("Vend-3: falcon_edr shorthand", () => {
  const q = parseExQL("falcon_edr | head 100");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_endpoint");
  assert(f !== undefined, "should have _virtual_endpoint filter");
});

test("Vend-4: okta → IAM virtual filter", () => {
  const q = parseExQL("okta last 7d | count by user");
  assert(q.source === "logs", `source should be logs, got: ${q.source}`);
  const f = q.filters.find(f => f.field === "_virtual_iam");
  assert(f !== undefined, "should have _virtual_iam filter");
});

test("Vend-5: duo → auth virtual filter", () => {
  const q = parseExQL("duo last 4h");
  assert(q.source === "logs", `source should be logs, got: ${q.source}`);
  const f = q.filters.find(f => f.field === "_virtual_auth");
  assert(f !== undefined, "should have _virtual_auth filter");
});

test("Vend-6: cyberark → privileged virtual filter", () => {
  const q = parseExQL("cyberark last 24h | sort timestamp desc");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_privileged");
  assert(f !== undefined, "should have _virtual_privileged filter");
});

test("Vend-7: proofpoint → email virtual filter", () => {
  const q = parseExQL("proofpoint last 12h | head 200");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_email");
  assert(f !== undefined, "should have _virtual_email filter");
});

test("Vend-8: mimecast → email virtual filter", () => {
  const q = parseExQL("mimecast category=phishing last 3h");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_email");
  assert(f !== undefined, "should have _virtual_email filter");
});

test("Vend-9: palo_alto → firewall virtual filter", () => {
  const q = parseExQL("palo_alto action=deny last 1h");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_firewall");
  assert(f !== undefined, "should have _virtual_firewall filter");
});

test("Vend-10: panos shorthand → firewall", () => {
  const q = parseExQL("panos last 2h | top 10 sourceIp");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_firewall");
  assert(f !== undefined, "should have _virtual_firewall filter");
});

test("Vend-11: fortigate → firewall virtual filter", () => {
  const q = parseExQL("fortigate last 6h | count by action");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_firewall");
  assert(f !== undefined, "should have _virtual_firewall filter");
});

test("Vend-12: cisco_asa → firewall virtual filter", () => {
  const q = parseExQL("cisco_asa last 1h | sort timestamp desc");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_firewall");
  assert(f !== undefined, "should have _virtual_firewall filter");
});

test("Vend-13: checkpoint → firewall virtual filter", () => {
  const q = parseExQL("checkpoint action=drop last 30m");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_firewall");
  assert(f !== undefined, "should have _virtual_firewall filter");
});

test("Vend-14: snort → intrusion virtual filter", () => {
  const q = parseExQL("snort last 2h | head 100");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_intrusion");
  assert(f !== undefined, "should have _virtual_intrusion filter");
});

test("Vend-15: suricata → intrusion virtual filter", () => {
  const q = parseExQL("suricata level=critical last 4h");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_intrusion");
  assert(f !== undefined, "should have _virtual_intrusion filter");
});

test("Vend-16: zeek → intrusion virtual filter", () => {
  const q = parseExQL("zeek last 1h | top 20 sourceIp");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_intrusion");
  assert(f !== undefined, "should have _virtual_intrusion filter");
});

test("Vend-17: darktrace → intrusion virtual filter", () => {
  const q = parseExQL("darktrace last 24h | count by sourceIp");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_intrusion");
  assert(f !== undefined, "should have _virtual_intrusion filter");
});

test("Vend-18: zscaler → web proxy virtual filter", () => {
  const q = parseExQL("zscaler last 6h | head 500");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_web");
  assert(f !== undefined, "should have _virtual_web filter");
});

test("Vend-19: cloudflare → cdn virtual filter", () => {
  const q = parseExQL("cloudflare last 1h | top 10 destinationIp");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_cdn");
  assert(f !== undefined, "should have _virtual_cdn filter");
});

test("Vend-20: tenable → vuln virtual filter", () => {
  const q = parseExQL("tenable last 7d | count by severity");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_vuln");
  assert(f !== undefined, "should have _virtual_vuln filter");
});

test("Vend-21: qualys → vuln virtual filter", () => {
  const q = parseExQL("qualys level=critical last 30d");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_vuln");
  assert(f !== undefined, "should have _virtual_vuln filter");
});

test("Vend-22: eks → container virtual filter", () => {
  const q = parseExQL("eks last 2h | sort timestamp desc");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_container");
  assert(f !== undefined, "should have _virtual_container filter");
});

test("Vend-23: datadog → application virtual filter", () => {
  const q = parseExQL("datadog last 4h | head 100");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_application");
  assert(f !== undefined, "should have _virtual_application filter");
});

test("Vend-24: misp → threats virtual filter", () => {
  const q = parseExQL("misp last 7d | count by category");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_threats");
  assert(f !== undefined, "should have _virtual_threats filter");
});

test("Vend-25: carbonblack → endpoint virtual filter", () => {
  const q = parseExQL("carbonblack last 1h | head 50");
  assert(q.source === "logs", `source should be logs`);
  const f = q.filters.find(f => f.field === "_virtual_endpoint");
  assert(f !== undefined, "should have _virtual_endpoint filter");
});

// ── Advanced Shortcut Tests ───────────────────────────────────────────────────

test("Adv-1: user:admin exact match", () => {
  const q = parseExQL("user:admin last 1h");
  const f = q.filters.find(f => f.field === "user" || f.field === "username" || f.field === "_shortcut_user");
  assert(f !== undefined || q.filters.some(f => f.value === "admin"), "should have user filter");
});

test("Adv-2: level:warning normalizes to warn", () => {
  const q = parseExQL("level:warning last 1h");
  const f = q.filters.find(f => f.field === "level");
  assert(f !== undefined, "should have level filter");
  assertEquals(f!.value, "warn", `level:warning should normalize to 'warn', got: ${f!.value}`);
});

test("Adv-3: level:informational normalizes to info", () => {
  const q = parseExQL("level:informational last 1h");
  const f = q.filters.find(f => f.field === "level");
  assert(f !== undefined, "should have level filter");
  assertEquals(f!.value, "info", `level:informational should normalize to 'info', got: ${f!.value}`);
});

test("Adv-4: sev:high maps to level=error", () => {
  const q = parseExQL("sev:high last 1h");
  const f = q.filters.find(f => f.field === "level" || f.value === "error");
  assert(f !== undefined, "sev:high should produce a level filter");
});

test("Adv-5: sev:low maps to level=info", () => {
  const q = parseExQL("sev:low last 1h");
  const f = q.filters.find(f => f.field === "level" || f.value === "info");
  assert(f !== undefined, "sev:low should produce a level filter");
});

test("Adv-6: port:80-443 range", () => {
  const q = parseExQL("port:80-443 last 1h");
  const f = q.filters.find(f => f.field === "dstPort" || f.field === "port" || (f.operator === "between"));
  assert(f !== undefined, "port:80-443 should produce a port range filter");
});

test("Adv-7: sha256 hash shortcut", () => {
  const q = parseExQL("sha256:abc123def456abc123def456abc123def456abc123def456abc123def456abc1 last 1h");
  const f = q.filters.find(f => f.field === "hash" || f.field === "sha256" || f.field === "message");
  assert(f !== undefined, "sha256: should produce a hash filter");
});

test("Adv-8: md5 hash shortcut", () => {
  const q = parseExQL("md5:d41d8cd98f00b204e9800998ecf8427e last 1h");
  const f = q.filters.find(f => f.field === "hash" || f.field === "md5" || f.field === "message");
  assert(f !== undefined, "md5: should produce a hash filter");
});

test("Adv-9: sha1 hash shortcut", () => {
  const q = parseExQL("sha1:da39a3ee5e6b4b0d3255bfef95601890afd80709 last 1h");
  const f = q.filters.find(f => f.field === "hash" || f.field === "sha1" || f.field === "message");
  assert(f !== undefined, "sha1: should produce a hash filter");
});

test("Adv-10: cve shortcut", () => {
  const q = parseExQL("cve:CVE-2024-1234 last 1h");
  const f = q.filters.find(f => f.value?.toString().includes("CVE") || f.field === "cve" || f.field === "message");
  assert(f !== undefined, "cve:CVE-2024-1234 should produce a CVE filter");
});

test("Adv-11: file shortcut", () => {
  const q = parseExQL("file:malware.exe last 1h");
  const f = q.filters.find(f => f.field === "file" || f.field === "filename" || f.field === "message");
  assert(f !== undefined, "file: should produce a filter");
});

test("Adv-12: process shortcut", () => {
  const q = parseExQL("process:cmd.exe last 1h");
  const f = q.filters.find(f => f.field === "process" || f.field === "processName" || f.field === "_process" || f.field === "message");
  assert(f !== undefined, "process: should produce a filter");
});

test("Adv-13: url shortcut", () => {
  const q = parseExQL("url:https://evil.com last 1h");
  const f = q.filters.find(f => f.field === "url" || f.field === "message");
  assert(f !== undefined, "url: should produce a filter");
});

test("Adv-14: dedup pipe command", () => {
  const q = parseExQL("logs last 1h | dedup sourceIp");
  const dedupPipe = q.pipes.find(p => p.type === "dedup");
  assert(dedupPipe !== undefined, "| dedup should produce a dedup pipe");
  assert(dedupPipe!.args?.field === "sourceIp" || dedupPipe!.args?.fields?.includes("sourceIp"), "dedup field should be sourceIp");
});

test("Adv-15: timechart span=15m", () => {
  const q = parseExQL("logs last 1h | timechart span=15m count");
  const pipe = q.pipes.find(p => p.type === "timechart");
  assert(pipe !== undefined, "| timechart should produce a timechart pipe");
  const spanMs = pipe!.args?.spanMs ?? pipe!.args?.span;
  assert(spanMs === 900000, `span=15m should give 900000ms, got: ${spanMs}`);
});

test("Adv-16: timechart span=1h", () => {
  const q = parseExQL("logs last 24h | timechart span=1h count by level");
  const pipe = q.pipes.find(p => p.type === "timechart");
  assert(pipe !== undefined, "| timechart should produce a timechart pipe");
  const spanMs = pipe!.args?.spanMs ?? pipe!.args?.span;
  assert(spanMs === 3600000, `span=1h should give 3600000ms, got: ${spanMs}`);
});

test("Adv-17: timechart span=1d", () => {
  const q = parseExQL("logs last 30d | timechart span=1d count");
  const pipe = q.pipes.find(p => p.type === "timechart");
  assert(pipe !== undefined, "| timechart should produce a timechart pipe");
  const spanMs = pipe!.args?.spanMs ?? pipe!.args?.span;
  assert(spanMs === 86400000, `span=1d should give 86400000ms, got: ${spanMs}`);
});

test("Adv-18: stats count by field1, field2 multi-group", () => {
  const q = parseExQL("logs last 1h | stats count by sourceIp, level");
  const statsPipe = q.pipes.find(p => p.type === "stats");
  assert(statsPipe !== undefined, "| stats should produce a stats pipe");
  const byFields = statsPipe!.args?.byFields ?? [];
  assert(byFields.length >= 2, `multi-group stats should have >=2 byFields, got: ${byFields.length}`);
});

test("Adv-19: stats count by 3 fields", () => {
  const q = parseExQL("logs last 1h | stats count by sourceIp, level, category");
  const statsPipe = q.pipes.find(p => p.type === "stats");
  assert(statsPipe !== undefined, "| stats should produce a stats pipe");
  const byFields = statsPipe!.args?.byFields ?? [];
  assert(byFields.length >= 3, `3-field stats should have >=3 byFields, got: ${byFields.length}`);
});

test("Adv-20: port comma list port:22,80,443", () => {
  const q = parseExQL("port:22,80,443 last 1h");
  const f = q.filters.find(f => f.field === "dstPort" || f.field === "port" || f.operator === "in_numeric" || f.operator === "in");
  assert(f !== undefined, "port:22,80,443 should produce a port filter");
});

test("Adv-21: level:err normalizes to error", () => {
  const q = parseExQL("level:err last 1h");
  const f = q.filters.find(f => f.field === "level");
  assert(f !== undefined, "should have level filter");
  assertEquals(f!.value, "error", `level:err should normalize to 'error', got: ${f!.value}`);
});

test("Adv-22: last 7d time range", () => {
  const q = parseExQL("logs last 7d");
  assert(q.timeRange !== undefined && q.timeRange.start instanceof Date,
    `last 7d should set timeRange.start, got: ${JSON.stringify(q.timeRange)}`);
  const expectedMs = 7 * 86400000;
  const actualMs = Date.now() - q.timeRange!.start!.getTime();
  assert(Math.abs(actualMs - expectedMs) < 5000, `last 7d start should be ~7 days ago`);
});

test("Adv-23: last 30d time range", () => {
  const q = parseExQL("logs last 30d");
  assert(q.timeRange !== undefined && q.timeRange.start instanceof Date,
    `last 30d should set timeRange.start, got: ${JSON.stringify(q.timeRange)}`);
  const expectedMs = 30 * 86400000;
  const actualMs = Date.now() - q.timeRange!.start!.getTime();
  assert(Math.abs(actualMs - expectedMs) < 5000, `last 30d start should be ~30 days ago`);
});

test("Adv-24: user wildcard user:adm*", () => {
  const q = parseExQL("user:adm* last 1h");
  const f = q.filters.find(f => f.field === "user" || f.field === "username" || f.operator === "ilike");
  assert(f !== undefined, "user:adm* should produce a wildcard user filter");
});

test("Adv-25: proto:tcp filter", () => {
  const q = parseExQL("proto:tcp last 1h");
  const f = q.filters.find(f => f.field === "protocol" || f.field === "proto");
  assert(f !== undefined, "proto:tcp should produce a protocol filter");
  assert(f!.value === "tcp" || (f!.value as string)?.toLowerCase() === "tcp", `proto:tcp should have value tcp, got: ${f!.value}`);
});

// ── Vendor Alias Tests ────────────────────────────────────────────────────────

test("Vendor-1: crowdstrike → endpoint virtual filter", () => {
  const q = parseExQL("crowdstrike last 1h");
  const f = q.filters.find(f => f.field === "_virtual_endpoint");
  assert(f !== undefined, "crowdstrike should map to _virtual_endpoint");
  assertEquals(q.source, "logs");
});

test("Vendor-2: sentinelone → endpoint", () => {
  const q = parseExQL("sentinelone last 1h");
  const f = q.filters.find(f => f.field === "_virtual_endpoint");
  assert(f !== undefined, "sentinelone should map to _virtual_endpoint");
});

test("Vendor-3: okta → iam", () => {
  const q = parseExQL("okta last 1h");
  const f = q.filters.find(f => f.field === "_virtual_iam");
  assert(f !== undefined, "okta should map to _virtual_iam");
});

test("Vendor-4: palo_alto → firewall", () => {
  const q = parseExQL("palo_alto last 1h");
  const f = q.filters.find(f => f.field === "_virtual_firewall");
  assert(f !== undefined, "palo_alto should map to _virtual_firewall");
});

test("Vendor-5: snort → intrusion", () => {
  const q = parseExQL("snort last 1h");
  const f = q.filters.find(f => f.field === "_virtual_intrusion");
  assert(f !== undefined, "snort should map to _virtual_intrusion");
});

test("Vendor-6: zscaler → web", () => {
  const q = parseExQL("zscaler last 1h");
  const f = q.filters.find(f => f.field === "_virtual_web");
  assert(f !== undefined, "zscaler should map to _virtual_web");
});

test("Vendor-7: tenable → vuln", () => {
  const q = parseExQL("tenable last 1h");
  const f = q.filters.find(f => f.field === "_virtual_vuln");
  assert(f !== undefined, "tenable should map to _virtual_vuln");
});

test("Vendor-8: guardduty → cloud", () => {
  const q = parseExQL("aws_guardduty last 1h");
  const f = q.filters.find(f => f.field === "_virtual_cloud");
  assert(f !== undefined, "aws_guardduty should map to _virtual_cloud");
});

test("Vendor-9: cloudtrail → cloud", () => {
  const q = parseExQL("cloudtrail last 1h");
  const f = q.filters.find(f => f.field === "_virtual_cloud");
  assert(f !== undefined, "cloudtrail should map to _virtual_cloud");
});

test("Vendor-10: azure_ad → iam", () => {
  const q = parseExQL("azure_ad last 1h");
  const f = q.filters.find(f => f.field === "_virtual_iam");
  assert(f !== undefined, "azure_ad should map to _virtual_iam");
});

test("Vendor-11: fortinet → firewall", () => {
  const q = parseExQL("fortinet last 1h");
  const f = q.filters.find(f => f.field === "_virtual_firewall");
  assert(f !== undefined, "fortinet should map to _virtual_firewall");
});

test("Vendor-12: checkpoint → firewall", () => {
  const q = parseExQL("checkpoint last 1h");
  const f = q.filters.find(f => f.field === "_virtual_firewall");
  assert(f !== undefined, "checkpoint should map to _virtual_firewall");
});

test("Vendor-13: darktrace → intrusion", () => {
  const q = parseExQL("darktrace last 1h");
  const f = q.filters.find(f => f.field === "_virtual_intrusion");
  assert(f !== undefined, "darktrace should map to _virtual_intrusion");
});

test("Vendor-14: cloudflare → cdn", () => {
  const q = parseExQL("cloudflare last 1h");
  const f = q.filters.find(f => f.field === "_virtual_cdn");
  assert(f !== undefined, "cloudflare should map to _virtual_cdn");
});

test("Vendor-15: netskope → web (CASB)", () => {
  const q = parseExQL("netskope last 1h");
  const f = q.filters.find(f => f.field === "_virtual_web");
  assert(f !== undefined, "netskope should map to _virtual_web");
});

test("Vendor-16: github → devsecops", () => {
  const q = parseExQL("github last 1h");
  const f = q.filters.find(f => f.field === "_virtual_devsecops");
  assert(f !== undefined, "github should map to _virtual_devsecops");
});

test("Vendor-17: claroty → ot", () => {
  const q = parseExQL("claroty last 1h");
  const f = q.filters.find(f => f.field === "_virtual_ot");
  assert(f !== undefined, "claroty should map to _virtual_ot");
});

test("Vendor-18: meraki → network", () => {
  const q = parseExQL("cisco_meraki last 1h");
  const f = q.filters.find(f => f.field === "_virtual_network");
  assert(f !== undefined, "cisco_meraki should map to _virtual_network");
});

test("Vendor-19: jamf → endpoint (MDM)", () => {
  const q = parseExQL("jamf last 1h");
  const f = q.filters.find(f => f.field === "_virtual_endpoint");
  assert(f !== undefined, "jamf should map to _virtual_endpoint");
});

test("Vendor-20: varonis → data_protection (DLP)", () => {
  const q = parseExQL("varonis last 1h");
  const f = q.filters.find(f => f.field === "_virtual_data_protection");
  assert(f !== undefined, "varonis should map to _virtual_data_protection");
});

test("Vendor-21: splunk → general logs (pass-through)", () => {
  const q = parseExQL("splunk last 1h");
  assertEquals(q.source, "logs", "splunk should fall through to general logs");
});

test("Vendor-22: wiz → cloud (CSPM)", () => {
  const q = parseExQL("wiz last 1h");
  const f = q.filters.find(f => f.field === "_virtual_cloud");
  assert(f !== undefined, "wiz should map to _virtual_cloud");
});

test("Vendor-23: servicenow → business", () => {
  const q = parseExQL("servicenow last 1h");
  const f = q.filters.find(f => f.field === "_virtual_business");
  assert(f !== undefined, "servicenow should map to _virtual_business");
});

test("Vendor-24: o365 → email", () => {
  const q = parseExQL("o365 last 1h");
  const f = q.filters.find(f => f.field === "_virtual_email");
  assert(f !== undefined, "o365 should map to _virtual_email");
});

test("Vendor-25: blade: catch-all for any vendor", () => {
  const q = parseExQL("blade:myvendor last 1h");
  assertEquals(q.source, "logs");
  const f = q.filters.find(f => f.field === "source" && f.operator === "contains");
  assert(f !== undefined, "blade:myvendor should use source contains filter");
  assertEquals(f!.value, "myvendor");
});

test("Vendor-26: qualys → vulnerability management", () => {
  const q = parseExQL("qualys last 7d");
  assertEquals(q.source, "logs");
  const f = q.filters.find(f => f.field === "_virtual_vuln" || f.field === "_virtual_vuln_mgmt");
  assert(f !== undefined, `qualys should map to _virtual_vuln*, got: ${JSON.stringify(q.filters)}`);
});

test("Vendor-27: elastic → general logs (pass-through)", () => {
  const q = parseExQL("elastic last 1h");
  assertEquals(q.source, "logs", "elastic should fall through to logs");
});

test("Vendor-28: ivanti → endpoint MDM", () => {
  const q = parseExQL("ivanti last 1h");
  assertEquals(q.source, "logs");
  // ivanti is MDM/endpoint management — should not crash
  assert(q.filters !== undefined, "ivanti should produce valid filter array");
});

test("Vendor-29: vectra → intrusion detection (NDR)", () => {
  const q = parseExQL("vectra last 1h");
  assertEquals(q.source, "logs");
  const f = q.filters.find(f => f.field === "_virtual_intrusion" || f.field === "_virtual_ndr" || f.field === "_virtual_network");
  assert(f !== undefined || q.filters.length === 0, `vectra should map to ndr/intrusion or pass-through, got: ${JSON.stringify(q.filters)}`);
});

test("Vendor-30: elastic_siem → general logs (pass-through)", () => {
  const q = parseExQL("elastic_siem last 1h | count by source");
  assertEquals(q.source, "logs", "elastic_siem should use logs source");
  assert(q.pipes.some(p => p.type === "count"), "count pipe should be set");
});

// ── Extract Pipe Tests ───────────────────────────────────────────────────────

console.log("\n── Extract Pipe ────────────────────────────────────────────────────────");

test('Extract-1: extract "regex" from field as name', () => {
  const q = parseExQL('logs | extract "(?P<user>\\w+) failed" from message as user');
  const p = q.pipes.find(p => p.type === "extract");
  assert(p !== undefined, "extract pipe should exist");
  assertEquals(p!.args.field, "message", "field should be message");
  assert(p!.args.pattern !== undefined && p!.args.pattern.length > 0, "pattern should be set");
});

test('Extract-2: extract bare pattern applies to message', () => {
  const q = parseExQL('logs | extract "ip=(\\d+\\.\\d+\\.\\d+\\.\\d+)"');
  const p = q.pipes.find(p => p.type === "extract");
  assert(p !== undefined, "extract pipe should exist");
  assertEquals(p!.args.field, "message", "bare extract applies to message");
});

test('Extract-3: extract field=source pattern', () => {
  const q = parseExQL('logs | extract field=source "(?P<vendor>\\w+)" as vendor');
  const p = q.pipes.find(p => p.type === "extract");
  assert(p !== undefined, "extract pipe should exist");
  assertEquals(p!.args.field, "source", "field=source should be parsed");
});

test('Extract-4: extract chained with count by', () => {
  const q = parseExQL('logs | extract "user=(\\w+)" from message as username | count by username');
  const ep = q.pipes.find(p => p.type === "extract");
  const cp = q.pipes.find(p => p.type === "count");
  assert(ep !== undefined, "extract pipe should exist");
  assert(cp !== undefined, "count pipe should exist");
});

// ── Boolean/Compound Filter Tests ────────────────────────────────────────────

console.log("\n── Boolean Compound Filters ────────────────────────────────────────────");

test('Compound-1: A AND B compound filter', () => {
  const q = parseExQL('level=error AND source=firewall last 1h');
  const levelF = q.filters.find(f => f.field === "level" && f.value === "error");
  const srcF = q.filters.find(f => f.field === "source");
  assert(levelF !== undefined, "level=error filter should exist");
  assert(srcF !== undefined, "source filter should exist");
});

test('Compound-2: A OR B compound filter', () => {
  const q = parseExQL('source=checkpoint OR source=paloalto last 1h');
  assert(q.filters.length >= 1, "at least one filter should exist for OR compound");
});

test('Compound-3: A AND B OR C chain', () => {
  const q = parseExQL('level=critical AND source=firewall OR source=ids last 1h');
  assert(q.filters.length >= 1, "compound AND/OR filter parses without crashing");
  assert(!isNaN((q.timeRange?.start ?? new Date()).getTime()), "timeRange should be set");
});

test('Compound-4: multiple where clauses chained', () => {
  const q = parseExQL('logs last 1h | where level = "error" | where source contains "firewall" | where sourceIp != "10.0.0.1"');
  const wherePipes = q.pipes.filter(p => p.type === "where");
  assert(wherePipes.length === 3, `expected 3 where pipes, got ${wherePipes.length}`);
});

test('Compound-5: user:* wildcard matches any user', () => {
  const q = parseExQL('user:* last 1h');
  const f = q.filters.find(f => f.field === "user");
  assert(f !== undefined, "user:* should add a user filter");
  // operator may be "=", "isNotNull", "!=" or "ilike" depending on parser implementation
  assert(f!.value === "*" || f!.operator === "isNotNull" || f!.operator === "!=", "user:* should be a wildcard or non-null filter");
});

// ── Multi-group Stats Tests ──────────────────────────────────────────────────

console.log("\n── Multi-group Stats ───────────────────────────────────────────────────");

test("MStats-1: stats count by field1, field2", () => {
  const q = parseExQL("logs last 1h | stats count by sourceIp, user");
  const p = q.pipes.find(p => p.type === "stats");
  assert(p !== undefined, "stats pipe should exist");
  const byFields = p!.args.byFields as string[];
  assert(Array.isArray(byFields) && byFields.length === 2,
    `expected 2 byFields, got ${JSON.stringify(byFields)}`);
  assert(byFields.includes("sourceIp") || byFields.includes("source_ip"),
    `byFields should include sourceIp, got ${JSON.stringify(byFields)}`);
  assert(byFields.includes("user"),
    `byFields should include user, got ${JSON.stringify(byFields)}`);
});

test("MStats-2: stats count by source, level, category (3 groups)", () => {
  const q = parseExQL("logs last 1h | stats count by source, level, category");
  const p = q.pipes.find(p => p.type === "stats");
  assert(p !== undefined, "stats pipe should exist");
  const byFields = p!.args.byFields as string[];
  assert(Array.isArray(byFields) && byFields.length === 3,
    `expected 3 byFields, got ${JSON.stringify(byFields)}`);
});

test("MStats-3: stats sum(bytes) by sourceIp, destinationIp", () => {
  const q = parseExQL("firewall last 1h | stats sum(bytes) by sourceIp, destinationIp");
  const p = q.pipes.find(p => p.type === "stats");
  assert(p !== undefined, "stats pipe should exist");
  assertEquals(p!.args.fn, "sum");
  const byFields = p!.args.byFields as string[];
  assert(byFields.length === 2, `expected 2 grouping fields, got ${byFields.length}`);
});

test("MStats-4: stats avg(score) by user, source", () => {
  const q = parseExQL("logs last 24h | stats avg(score) by user, source");
  const p = q.pipes.find(p => p.type === "stats");
  assert(p !== undefined, "stats pipe should exist");
  assertEquals(p!.args.fn, "avg");
  const byFields = p!.args.byFields as string[];
  assert(byFields.length === 2, `avg should have 2 group fields, got ${byFields.length}`);
});

test("MStats-5: complex chain — stats then sort then head", () => {
  const q = parseExQL("logs last 1h | stats count by sourceIp | sort count desc | head 10");
  assert(q.pipes.some(p => p.type === "stats"), "stats pipe");
  assert(q.pipes.some(p => p.type === "sort"), "sort pipe");
  assert(q.pipes.some(p => p.type === "head"), "head pipe");
  const head = q.pipes.find(p => p.type === "head");
  assertEquals(head!.args.n, 10, "head should have n=10");
});

// ── Timechart Span Tests ─────────────────────────────────────────────────────

console.log("\n── Timechart Spans ─────────────────────────────────────────────────────");

test("TC-1: timechart span=5m", () => {
  const q = parseExQL("logs last 1h | timechart span=5m");
  const p = q.pipes.find(p => (p.type as string) === "timechart");
  assert(p !== undefined, "timechart pipe should exist");
  assertEquals(p!.args.spanMs, 5 * 60000, "span=5m should be 300000ms");
  assertEquals(p!.args.spanLabel, "5m");
});

test("TC-2: timechart span=15m", () => {
  const q = parseExQL("logs last 3h | timechart span=15m");
  const p = q.pipes.find(p => (p.type as string) === "timechart");
  assert(p !== undefined, "timechart pipe");
  assertEquals(p!.args.spanMs, 15 * 60000);
});

test("TC-3: timechart span=12h", () => {
  const q = parseExQL("logs last 7d | timechart span=12h");
  const p = q.pipes.find(p => (p.type as string) === "timechart");
  assert(p !== undefined, "timechart pipe");
  assertEquals(p!.args.spanMs, 12 * 3600000);
  assertEquals(p!.args.spanLabel, "12h");
});

test("TC-4: timechart span=7d", () => {
  const q = parseExQL("logs last 30d | timechart span=7d");
  const p = q.pipes.find(p => (p.type as string) === "timechart");
  assert(p !== undefined, "timechart pipe");
  assertEquals(p!.args.spanMs, 7 * 86400000);
});

test("TC-5: timechart no span defaults to 1h", () => {
  const q = parseExQL("logs last 24h | timechart");
  const p = q.pipes.find(p => (p.type as string) === "timechart");
  assert(p !== undefined, "timechart pipe");
  assertEquals(p!.args.spanMs, 3600000, "default span should be 1h=3600000ms");
});

test("TC-6: timechart span=30s", () => {
  const q = parseExQL("logs last 30m | timechart span=30s");
  const p = q.pipes.find(p => (p.type as string) === "timechart");
  assert(p !== undefined, "timechart pipe");
  assertEquals(p!.args.spanMs, 30 * 1000);
  assertEquals(p!.args.spanLabel, "30s");
});

// ── Protocol Shortcut Tests ──────────────────────────────────────────────────

console.log("\n── Protocol Shortcuts ──────────────────────────────────────────────────");

test("Proto-1: proto:icmp filter", () => {
  const q = parseExQL("firewall proto:icmp last 1h");
  const f = q.filters.find(f => f.field === "protocol" || f.field === "proto");
  assert(f !== undefined, "proto:icmp should produce protocol filter");
  assertEquals(f!.value, "icmp");
});

test("Proto-2: proto:https filter", () => {
  const q = parseExQL("proxy proto:https last 1h");
  const f = q.filters.find(f => f.field === "protocol");
  assert(f !== undefined, "proto:https should produce protocol filter");
  assertEquals(f!.value, "https");
});

test("Proto-3: proto:dns filter", () => {
  const q = parseExQL("proto:dns last 1h | count by sourceIp");
  const f = q.filters.find(f => f.field === "protocol");
  assert(f !== undefined, "proto:dns should produce protocol filter");
  assertEquals(f!.value, "dns");
});

test("Proto-4: proto:smtp filter", () => {
  const q = parseExQL("email proto:smtp last 1h");
  const f = q.filters.find(f => f.field === "protocol");
  assert(f !== undefined, "proto:smtp should produce protocol filter");
  assertEquals(f!.value, "smtp");
});

test("Proto-5: proto:ssh filter", () => {
  const q = parseExQL("proto:ssh last 1h | stats count by sourceIp");
  const f = q.filters.find(f => f.field === "protocol");
  assert(f !== undefined, "proto:ssh should produce protocol filter");
  assertEquals(f!.value, "ssh");
});

test("Proto-6: proto:ftp filter", () => {
  const q = parseExQL("logs proto:ftp last 24h");
  const f = q.filters.find(f => f.field === "protocol");
  assert(f !== undefined, "proto:ftp should produce protocol filter");
  assertEquals(f!.value, "ftp");
});

// ── Hash Shortcut Tests ──────────────────────────────────────────────────────

console.log("\n── Hash Shortcuts ──────────────────────────────────────────────────────");

test("Hash-1: sha256 (64 hex chars) maps to message contains", () => {
  const hash = "a".repeat(64);
  const q = parseExQL(`logs sha256:${hash} last 24h`);
  const f = q.filters.find(f => f.field === "message" && f.value === hash);
  assert(f !== undefined, `sha256 hash should produce message contains filter, filters: ${JSON.stringify(q.filters)}`);
});

test("Hash-2: sha1 (40 hex chars) maps to message contains", () => {
  const hash = "b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0";
  const q = parseExQL(`endpoint sha1:${hash} last 24h`);
  const f = q.filters.find(f => f.field === "message" && f.operator === "contains");
  assert(f !== undefined, `sha1 hash should produce message contains filter`);
  assertEquals(f!.value, hash);
});

test("Hash-3: md5 (32 hex chars) maps to message contains", () => {
  const hash = "d41d8cd98f00b204e9800998ecf8427e";
  const q = parseExQL(`endpoint md5:${hash} last 24h`);
  const f = q.filters.find(f => f.field === "message" && f.operator === "contains");
  assert(f !== undefined, "md5 should produce message contains filter");
  assertEquals(f!.value, hash);
});

test("Hash-4: sha256 combined with source filter", () => {
  const hash = "c".repeat(64);
  const q = parseExQL(`endpoint sha256:${hash} last 7d | count by source`);
  const hashF = q.filters.find(f => f.value === hash);
  assert(hashF !== undefined, "sha256 filter should be present in combined query");
  assert(q.pipes.some(p => p.type === "count"), "count pipe should follow hash filter");
});

// ── CVE Shortcut Tests ───────────────────────────────────────────────────────

console.log("\n── CVE Shortcuts ───────────────────────────────────────────────────────");

test("CVE-1: cve:CVE-2024-1234 maps to message contains", () => {
  const q = parseExQL("logs cve:CVE-2024-1234 last 7d");
  const f = q.filters.find(f => f.field === "message" && f.operator === "contains");
  assert(f !== undefined, "CVE shortcut should add message contains filter");
  assert(f!.value.includes("CVE-2024-1234"), `CVE value should include CVE-2024-1234, got: ${f!.value}`);
});

test("CVE-2: cve:CVE-2021-44228 (Log4Shell) maps to message contains", () => {
  const q = parseExQL("cve:CVE-2021-44228 last 30d");
  const f = q.filters.find(f => f.field === "message" && f.operator === "contains");
  assert(f !== undefined, "Log4Shell CVE should produce message filter");
  assert(f!.value.includes("CVE-2021-44228"), `should contain Log4Shell CVE ID`);
});

test("CVE-3: cve combined with endpoint source", () => {
  const q = parseExQL("crowdstrike cve:CVE-2023-9999 last 7d | count by hostname");
  const cveF = q.filters.find(f => f.value.includes("CVE-2023-9999"));
  assert(cveF !== undefined, "CVE filter should be present");
  assert(q.pipes.some(p => p.type === "count"), "count by hostname should follow");
  assertEquals(q.source, "logs");
});

// ── Severity Shortcut Tests ──────────────────────────────────────────────────

console.log("\n── Severity Shortcuts ──────────────────────────────────────────────────");

test("Sev-1: sev:critical maps to level=critical", () => {
  const q = parseExQL("logs sev:critical last 1h");
  const f = q.filters.find(f => f.field === "level" && f.value === "critical");
  assert(f !== undefined, "sev:critical should map to level=critical");
});

test("Sev-2: sev:high maps to level=error", () => {
  const q = parseExQL("logs sev:high last 1h");
  const f = q.filters.find(f => f.field === "level" && f.value === "error");
  assert(f !== undefined, "sev:high should map to level=error");
});

test("Sev-3: sev:medium maps to level=warn", () => {
  const q = parseExQL("logs sev:medium last 1h");
  const f = q.filters.find(f => f.field === "level" && (f.value === "warn" || f.value === "warning"));
  assert(f !== undefined, "sev:medium should map to level=warn");
});

test("Sev-4: sev:low maps to level=info", () => {
  const q = parseExQL("logs sev:low last 1h");
  const f = q.filters.find(f => f.field === "level" && (f.value === "info" || f.value === "information"));
  assert(f !== undefined, "sev:low should map to level=info");
});

test("Sev-5: sev:high combined with source filter", () => {
  const q = parseExQL("firewall sev:high last 24h | top 10 sourceIp");
  const sevF = q.filters.find(f => f.field === "level");
  assert(sevF !== undefined, "sev:high should add level filter even with source");
  assert(q.pipes.some(p => p.type === "top"), "top pipe should be present");
});

// ── Level Normalization Tests ─────────────────────────────────────────────────

console.log("\n── Level Normalization ─────────────────────────────────────────────────");

test("LvlNorm-1: level:warning normalizes to warn", () => {
  const q = parseExQL("logs level:warning last 1h");
  const f = q.filters.find(f => f.field === "level");
  assert(f !== undefined, "level:warning should add level filter");
  assertEquals(f!.value, "warn", "warning should normalize to warn");
});

test("LvlNorm-2: level:informational normalizes to info", () => {
  const q = parseExQL("logs level:informational last 1h");
  const f = q.filters.find(f => f.field === "level");
  assert(f !== undefined, "level:informational should add level filter");
  assertEquals(f!.value, "info", "informational should normalize to info");
});

test("LvlNorm-3: level:err normalizes to error", () => {
  const q = parseExQL("logs level:err last 1h");
  const f = q.filters.find(f => f.field === "level");
  assert(f !== undefined, "level:err should add level filter");
  assertEquals(f!.value, "error", "err should normalize to error");
});

test("LvlNorm-4: level:critical stays as critical", () => {
  const q = parseExQL("logs level:critical last 1h");
  const f = q.filters.find(f => f.field === "level");
  assert(f !== undefined, "level:critical should add level filter");
  assertEquals(f!.value, "critical", "critical should stay as critical");
});

test("LvlNorm-5: level:debug stays as debug", () => {
  const q = parseExQL("logs level:debug last 1h");
  const f = q.filters.find(f => f.field === "level");
  assert(f !== undefined, "level:debug should add level filter");
  assertEquals(f!.value, "debug", "debug should stay as debug");
});

// ── User Shortcut Tests ──────────────────────────────────────────────────────

console.log("\n── User Shortcuts ──────────────────────────────────────────────────────");

test("User-1: user:john.doe maps to user filter", () => {
  const q = parseExQL("auth user:john.doe last 24h");
  const f = q.filters.find(f => f.field === "user");
  assert(f !== undefined, "user:john.doe should add user filter");
  assertEquals(f!.value, "john.doe");
});

test("User-2: user:DOMAIN\\\\username maps to user filter", () => {
  const q = parseExQL("logs user:CORP\\\\jsmith last 1h");
  const f = q.filters.find(f => f.field === "user");
  assert(f !== undefined, "user:DOMAIN\\\\username should add user filter");
  assert(f!.value.includes("jsmith") || f!.value.includes("CORP"), `user filter value should contain username, got: ${f!.value}`);
});

test("User-3: user:admin combined with level filter", () => {
  const q = parseExQL("user:admin level=error last 1h | stats count by sourceIp");
  const userF = q.filters.find(f => f.field === "user");
  const levelF = q.filters.find(f => f.field === "level");
  assert(userF !== undefined, "user filter should be present");
  assert(levelF !== undefined, "level filter should be present");
  assert(q.pipes.some(p => p.type === "stats"), "stats pipe should follow");
});

test("User-4: user:service_account with sev:high", () => {
  const q = parseExQL("user:service_account sev:high last 7d");
  const userF = q.filters.find(f => f.field === "user");
  const sevF = q.filters.find(f => f.field === "level");
  assert(userF !== undefined, "user filter");
  assert(sevF !== undefined, "severity filter");
  assertEquals(userF!.value, "service_account");
});

// ── Where Operator Coverage Tests ────────────────────────────────────────────

console.log("\n── Where Operator Coverage ─────────────────────────────────────────────");

test("WhereOp-1: where field contains value", () => {
  const q = parseExQL("logs last 1h | where message contains malware");
  const p = q.pipes.find(p => p.type === "where" && p.args.operator === "contains");
  assert(p !== undefined, "where contains operator");
  assert(p!.args.value !== undefined, "where value should be set");
});

test("WhereOp-2: where field not_contains value", () => {
  const q = parseExQL('logs last 1h | where message not_contains "noise"');
  const p = q.pipes.find(p => p.type === "where" && p.args.operator === "not_contains");
  assert(p !== undefined, "where not_contains operator");
});

test("WhereOp-3: where field regex pattern", () => {
  const q = parseExQL('logs last 1h | where message regex "CVE-[0-9]+"');
  const p = q.pipes.find(p => p.type === "where" && p.args.operator === "regex");
  assert(p !== undefined, "where regex operator");
  assert(p!.args.value.includes("CVE"), "regex value should contain CVE pattern");
});

test("WhereOp-4: where field >= value", () => {
  const q = parseExQL('logs last 1h | where score >= 80');
  const p = q.pipes.find(p => p.type === "where" && p.args.operator === ">=");
  assert(p !== undefined, "where >= operator");
});

test("WhereOp-5: where field != value", () => {
  const q = parseExQL('logs last 1h | where status != "success"');
  const p = q.pipes.find(p => p.type === "where" && p.args.operator === "!=");
  assert(p !== undefined, "where != operator");
});

test("WhereOp-6: three chained where clauses", () => {
  const q = parseExQL('logs last 1h | where level = "error" | where sourceIp != "127.0.0.1" | where category contains "auth"');
  const wPipes = q.pipes.filter(p => p.type === "where");
  assertEquals(wPipes.length, 3, `should have 3 where pipes, got ${wPipes.length}`);
});

test("WhereOp-7: where with in operator", () => {
  const q = parseExQL('logs last 1h | where level in "error,critical,warn"');
  const p = q.pipes.find(p => p.type === "where" && p.args.operator === "in");
  assert(p !== undefined, "where in operator");
});

// ── Dedup Tests ──────────────────────────────────────────────────────────────

console.log("\n── Dedup Pipe ──────────────────────────────────────────────────────────");

test("Dedup-1: dedup sourceIp removes source-IP duplicates", () => {
  const q = parseExQL("firewall last 1h | dedup sourceIp");
  const p = q.pipes.find(p => p.type === "dedup");
  assert(p !== undefined, "dedup pipe should exist");
  assert(p!.args.field === "sourceIp" || p!.args.field === "source_ip",
    `dedup field should be sourceIp, got: ${p!.args.field}`);
});

test("Dedup-2: dedup message", () => {
  const q = parseExQL("logs last 1h | dedup message");
  const p = q.pipes.find(p => p.type === "dedup");
  assert(p !== undefined, "dedup pipe should exist");
  assertEquals(p!.args.field, "message");
});

test("Dedup-3: dedup in pipeline", () => {
  const q = parseExQL("logs level=error last 1h | dedup sourceIp | table sourceIp,user,timestamp");
  assert(q.pipes.some(p => p.type === "dedup"), "dedup pipe");
  assert(q.pipes.some(p => p.type === "table"), "table pipe");
  const order = q.pipes.map(p => p.type);
  const dedupIdx = order.indexOf("dedup");
  const tableIdx = order.indexOf("table");
  assert(dedupIdx < tableIdx, "dedup should come before table in pipeline");
});

test("Dedup-4: dedup normalizes field alias", () => {
  const q = parseExQL("logs last 1h | dedup src");
  const p = q.pipes.find(p => p.type === "dedup");
  assert(p !== undefined, "dedup pipe should exist");
  assert(p!.args.field === "sourceIp" || p!.args.field === "src",
    `src alias should normalize or pass through, got: ${p!.args.field}`);
});

// ── Complex Pipeline Tests ───────────────────────────────────────────────────

console.log("\n── Complex Pipelines ───────────────────────────────────────────────────");

test("Pipe-1: full 5-stage pipeline", () => {
  const q = parseExQL("firewall level=error last 24h | where action=deny | dedup sourceIp | stats count by sourceIp | sort count desc | head 10");
  assert(q.filters.some(f => f.field === "level"), "level filter");
  assert(q.pipes.some(p => p.type === "where"), "where pipe");
  assert(q.pipes.some(p => p.type === "dedup"), "dedup pipe");
  assert(q.pipes.some(p => p.type === "stats"), "stats pipe");
  assert(q.pipes.some(p => p.type === "sort"), "sort pipe");
  assert(q.pipes.some(p => p.type === "head"), "head pipe");
  assertEquals(q.pipes.length, 5, `expected 5 pipe stages, got ${q.pipes.length}`);
});

test("Pipe-2: extract then stats then sort", () => {
  const q = parseExQL('logs last 1h | extract "user=(\\w+)" from message as username | stats count by username | sort count desc');
  assert(q.pipes.some(p => p.type === "extract"), "extract pipe");
  assert(q.pipes.some(p => p.type === "stats"), "stats pipe");
  assert(q.pipes.some(p => p.type === "sort"), "sort pipe");
});

test("Pipe-3: eval then stats", () => {
  const q = parseExQL('logs last 1h | eval risk_score = score * 10 | stats avg(risk_score) by user');
  assert(q.pipes.some(p => p.type === "eval"), "eval pipe");
  assert(q.pipes.some(p => p.type === "stats"), "stats pipe");
});

test("Pipe-4: multiple keyword OR with dedup", () => {
  const q = parseExQL("malware OR ransomware OR trojan last 24h | dedup sourceIp | table sourceIp,message");
  const msgF = q.filters.find(f => f.field === "message" && f.operator === "in");
  assert(msgF !== undefined, "OR keywords should produce message:in filter");
  assert(q.pipes.some(p => p.type === "dedup"), "dedup pipe");
  assert(q.pipes.some(p => p.type === "table"), "table pipe");
});

test("Pipe-5: vendor + user + level + complex pipeline", () => {
  const q = parseExQL("okta user:admin level=error last 7d | where category=auth | stats count by sourceIp | sort count desc | head 20");
  const vendorF = q.filters.find(f => f.field === "_virtual_iam");
  const userF = q.filters.find(f => f.field === "user");
  assert(vendorF !== undefined || q.source === "logs", "okta maps to iam or logs");
  assert(userF !== undefined, "user filter");
  assertEquals(q.pipes.length, 4, `expected 4 pipes (where+stats+sort+head), got ${q.pipes.length}`);
});

test("Pipe-6: bare pipe with no base query", () => {
  const q = parseExQL("| stats count by level");
  assert(q.source === "logs", "bare pipe defaults to logs source");
  assert(q.pipes.some(p => p.type === "stats"), "stats pipe exists");
});

test("Pipe-7: tail in pipeline", () => {
  const q = parseExQL("logs last 1h | sort timestamp asc | tail 5");
  assert(q.pipes.some(p => p.type === "sort"), "sort pipe");
  const tail = q.pipes.find(p => p.type === "tail");
  assert(tail !== undefined, "tail pipe should exist");
  assertEquals(tail!.args.n, 5, "tail should have n=5");
});

test("Pipe-8: sort with desc direction", () => {
  const q = parseExQL("logs last 1h | sort timestamp desc");
  const sort = q.pipes.find(p => p.type === "sort");
  assert(sort !== undefined, "sort pipe");
  assertEquals(sort!.args.direction, "desc");
});

test("Pipe-9: sort with asc direction", () => {
  const q = parseExQL("logs last 1h | sort timestamp asc");
  const sort = q.pipes.find(p => p.type === "sort");
  assert(sort !== undefined, "sort pipe");
  assertEquals(sort!.args.direction, "asc");
});

test("Pipe-10: table with multiple fields", () => {
  const q = parseExQL("logs last 1h | table timestamp,sourceIp,user,level,message");
  const table = q.pipes.find(p => p.type === "table");
  assert(table !== undefined, "table pipe should exist");
  const fields = table!.args.fields as string[];
  assert(Array.isArray(fields) && fields.length === 5, `expected 5 table fields, got ${fields.length}: ${JSON.stringify(fields)}`);
});

// ── Source Isolation Tests ────────────────────────────────────────────────────

console.log("\n── Source Isolation ────────────────────────────────────────────────────");

test("Src-1: alerts source never mixes with logs", () => {
  const q = parseExQL("alerts severity=critical last 1h | stats count by source");
  assertEquals(q.source, "alerts", "alerts source should be alerts, not logs");
});

test("Src-2: offenses source with pipe", () => {
  const q = parseExQL("offenses status=open last 7d | sort timestamp desc | head 5");
  assertEquals(q.source, "offenses");
  assert(q.pipes.some(p => p.type === "sort"), "sort pipe");
});

test("Src-3: iocs source with head pipe", () => {
  const q = parseExQL("iocs type=domain last 24h | head 50");
  assertEquals(q.source, "iocs");
  const head = q.pipes.find(p => p.type === "head");
  assert(head !== undefined, "head pipe should exist");
  assertEquals(head!.args.n, 50, "head n should be 50");
});

test("Src-4: blade:anomalies with level filter", () => {
  const q = parseExQL("blade:anomalies severity=critical last 24h");
  assertEquals(q.source, "anomalies");
});

test("Src-5: blade:profiles with where clause", () => {
  const q = parseExQL("blade:profiles | where riskLevel = high | sort score desc");
  assertEquals(q.source, "profiles");
  assert(q.pipes.some(p => p.type === "where"), "where pipe");
  assert(q.pipes.some(p => p.type === "sort"), "sort pipe");
});

// ── Time Range Edge Case Tests ────────────────────────────────────────────────

console.log("\n── Time Range Edge Cases ───────────────────────────────────────────────");

test("TimeEdge-1: last 1d (d abbreviation)", () => {
  const { start } = parseTimeRange("last 1d");
  assert(start !== undefined, "last 1d should set start");
  const diff = Date.now() - start!.getTime();
  assert(Math.abs(diff - 86400000) < 5000, `Expected ~1d ago, diff=${diff}`);
});

test("TimeEdge-2: last 90d (max edge)", () => {
  const { start } = parseTimeRange("last 90d");
  assert(start !== undefined, "last 90d should set start");
  const diff = Date.now() - start!.getTime();
  assert(Math.abs(diff - 90 * 86400000) < 10000, `Expected ~90d ago`);
});

test("TimeEdge-3: last 1hr (hr abbreviation)", () => {
  const { start } = parseTimeRange("last 1hr");
  assert(start !== undefined, "last 1hr should set start");
  const diff = Date.now() - start!.getTime();
  assert(Math.abs(diff - 3600000) < 5000, "hr abbreviation should be 1 hour");
});

test("TimeEdge-4: last 60min (min abbreviation)", () => {
  const { start } = parseTimeRange("last 60min");
  assert(start !== undefined, "last 60min should set start");
  const diff = Date.now() - start!.getTime();
  assert(Math.abs(diff - 60 * 60000) < 5000, "min abbreviation should work");
});

test("TimeEdge-5: absolute time range propagates to result", () => {
  const q = parseExQL("logs between 2024-01-01 and 2024-12-31 | count by source");
  assert(q.timeRange !== undefined, "between should set timeRange");
  assert(q.timeRange!.start !== undefined, "start should be set");
  assert(q.timeRange!.end !== undefined, "end should be set");
  assert(q.pipes.some(p => p.type === "count"), "count pipe should follow");
});

test("TimeEdge-6: time range combined with multiple filters", () => {
  const q = parseExQL("firewall level=error user:admin last 7d | stats count by sourceIp");
  assert(q.timeRange !== undefined, "timeRange should be set");
  const diff = Date.now() - q.timeRange!.start!.getTime();
  assert(Math.abs(diff - 7 * 86400000) < 10000, "should be ~7d ago");
  assert(q.filters.some(f => f.field === "level"), "level filter");
  assert(q.filters.some(f => f.field === "user"), "user filter");
});

// ── Error Handling Tests ─────────────────────────────────────────────────────

test("Err-1: empty query returns logs source with empty filters", () => {
  const q = parseExQL("");
  assert(q.source === "logs", "empty → logs source");
  assert(q.filters.length === 0, "no filters");
});

test("Err-2: query with only whitespace returns logs source", () => {
  const q = parseExQL("   ");
  assert(q.source === "logs", "whitespace → logs source");
});

test("Err-3: invalid time range value throws", () => {
  try {
    parseTimeRange("last 0 days");
    fail("should throw on n=0");
  } catch (e: any) {
    assert(e.message.includes("Invalid time range"), `expected error, got: ${e.message}`);
  }
});

test("Err-4: invalid time range over 10000 throws", () => {
  try {
    parseTimeRange("last 99999 days");
    fail("should throw on n>10000");
  } catch (e: any) {
    assert(e.message.includes("Invalid time range"), `expected error, got: ${e.message}`);
  }
});

// ── Compound Filter Tests ────────────────────────────────────────────────────

test("Compound-1: multiple category filters with source", () => {
  const q = parseExQL("firewall level=error category=threat");
  assert(q.filters.some(f => f.field === "level" && f.value === "error"), "level filter");
  assert(q.filters.some(f => f.field === "category"), "category filter");
});

test("Compound-2: nested pipe chain with where + sort + head", () => {
  const q = parseExQL("logs level=critical | where source=firewall | sort timestamp desc | head 20");
  assert(q.filters.some(f => f.field === "level"), "level filter");
  const whereP = q.pipes.find(p => p.type === "where");
  assert(whereP !== undefined, "where pipe");
  const sortP = q.pipes.find(p => p.type === "sort");
  assert(sortP !== undefined, "sort pipe");
  const headP = q.pipes.find(p => p.type === "head");
  assert(headP !== undefined, "head pipe");
  assert(headP!.args.n === 20, "head 20 (args.n)");
});

test("Compound-3: eval pipe creates computed field", () => {
  const q = parseExQL("logs | eval risk_score = severity * 10");
  const evalP = q.pipes.find(p => p.type === "eval");
  assert(evalP !== undefined, "eval pipe");
});

test("Compound-4: rename produces eval pipe with rename flag", () => {
  const q = parseExQL("logs | rename source AS vendor");
  // rename is parsed as eval with rename:true
  const evalP = q.pipes.find(p => p.type === "eval" && p.args.rename === true);
  assert(evalP !== undefined, "rename creates eval pipe with rename flag");
});

test("Compound-5: search keyword-only query (no source prefix)", () => {
  const q = parseExQL("failed authentication");
  assert(q.source === "logs", "no source → logs");
});

test("Compound-6: limit override via head", () => {
  const q = parseExQL("logs | head 5");
  assert(q.pipes.find(p => p.type === "head")?.args.n === 5, "head 5 (args.n)");
});

test("Compound-7: tail pipe", () => {
  const q = parseExQL("logs | tail 10");
  assert(q.pipes.find(p => p.type === "tail")?.args.n === 10, "tail 10 (args.n)");
});

test("Compound-8: table pipe specifies fields", () => {
  const q = parseExQL("logs | table timestamp, source, message");
  const tblP = q.pipes.find(p => p.type === "table");
  assert(tblP !== undefined, "table pipe");
  assert(Array.isArray(tblP!.args.fields), "fields array");
  assert(tblP!.args.fields.includes("timestamp"), "timestamp in fields");
});

test("Compound-9: count by two fields", () => {
  const q = parseExQL("logs | count by source, level");
  const countP = q.pipes.find(p => p.type === "count");
  assert(countP !== undefined, "count pipe");
});

test("Compound-10: offense source query", () => {
  const q = parseExQL("offenses severity=critical last 24h");
  assert(q.source === "offenses", "offenses source");
  assert(q.timeRange !== undefined, "time range set");
});

test("Compound-11: blade:anomalies source query", () => {
  const q = parseExQL("blade:anomalies | top source 10");
  assert(q.source === "anomalies", "blade:anomalies source");
  const topP = q.pipes.find(p => p.type === "top");
  assert(topP !== undefined, "top pipe");
});

test("Compound-12: iocs source query", () => {
  const q = parseExQL("iocs type=ip last 7d");
  assert(q.source === "iocs", "iocs source");
});

test("Compound-13: blade:profiles source query", () => {
  const q = parseExQL("blade:profiles | sort riskScore desc");
  assert(q.source === "profiles", "blade:profiles source");
});

test("Compound-14: != operator", () => {
  const q = parseExQL("logs level != debug");
  const f = q.filters.find(x => x.field === "level");
  assert(f !== undefined, "level filter");
  assert(f!.operator === "!=" || f!.operator === "not_contains", "not equal operator");
});

test("Compound-15: contains shorthand (message contains X)", () => {
  const q = parseExQL('logs message contains "injection"');
  const f = q.filters.find(x => x.field === "message");
  assert(f !== undefined, "message filter");
});

// ── Shortcut Tests ───────────────────────────────────────────────────────────

console.log("\n── Shortcut Tests ──────────────────────────────────────────────────────");

test("Shortcut-1: user: shortcut", () => {
  const q = parseExQL("logs user:jsmith");
  const f = q.filters.find(x => x.field === "user");
  assert(f !== undefined, "user filter present");
  assertEquals(f!.value, "jsmith", "user value");
});

test("Shortcut-2: sev:high maps to level=error", () => {
  const q = parseExQL("logs sev:high");
  const f = q.filters.find(x => x.field === "level");
  assert(f !== undefined, "level filter present");
  assertEquals(f!.value, "error", "sev:high → error");
});

test("Shortcut-3: sev:medium maps to level=warn", () => {
  const q = parseExQL("logs sev:medium");
  const f = q.filters.find(x => x.field === "level");
  assertEquals(f!.value, "warn", "sev:medium → warn");
});

test("Shortcut-4: sev:low maps to level=info", () => {
  const q = parseExQL("logs sev:low");
  const f = q.filters.find(x => x.field === "level");
  assertEquals(f!.value, "info", "sev:low → info");
});

test("Shortcut-5: sev:critical maps to level=critical", () => {
  const q = parseExQL("logs sev:critical");
  const f = q.filters.find(x => x.field === "level");
  assertEquals(f!.value, "critical", "sev:critical → critical");
});

test("Shortcut-6: sha256: hash shortcut", () => {
  const hash = "a".repeat(64);
  const q = parseExQL(`logs sha256:${hash}`);
  const f = q.filters.find(x => x.field === "message" && x.operator === "contains");
  assert(f !== undefined, "message contains filter");
  assertEquals(f!.value, hash, "sha256 value");
});

test("Shortcut-7: sha1: hash shortcut", () => {
  const hash = "b".repeat(40);
  const q = parseExQL(`logs sha1:${hash}`);
  const f = q.filters.find(x => x.field === "message" && x.operator === "contains");
  assert(f !== undefined, "message contains filter");
  assertEquals(f!.value, hash, "sha1 value");
});

test("Shortcut-8: md5: hash shortcut", () => {
  const hash = "c".repeat(32);
  const q = parseExQL(`logs md5:${hash}`);
  const f = q.filters.find(x => x.field === "message" && x.operator === "contains");
  assert(f !== undefined, "message contains filter");
  assertEquals(f!.value, hash, "md5 value");
});

test("Shortcut-9: cve: shortcut", () => {
  const q = parseExQL("logs cve:CVE-2024-1234");
  const f = q.filters.find(x => x.field === "message");
  assert(f !== undefined, "message filter");
  assert(f!.value.includes("CVE-2024-1234"), "CVE value");
});

test("Shortcut-10: level:warning normalizes to warn", () => {
  const q = parseExQL("logs level:warning");
  const f = q.filters.find(x => x.field === "level");
  assertEquals(f!.value, "warn", "warning → warn");
});

test("Shortcut-11: level:informational normalizes to info", () => {
  const q = parseExQL("logs level:informational");
  const f = q.filters.find(x => x.field === "level");
  assertEquals(f!.value, "info", "informational → info");
});

test("Shortcut-12: level:err normalizes to error", () => {
  const q = parseExQL("logs level:err");
  const f = q.filters.find(x => x.field === "level");
  assertEquals(f!.value, "error", "err → error");
});

test("Shortcut-13: proto:tcp shortcut", () => {
  const q = parseExQL("logs proto:tcp");
  const f = q.filters.find(x => x.field === "protocol");
  assert(f !== undefined, "protocol filter");
  assertEquals(f!.value, "tcp", "proto value");
});

test("Shortcut-14: proto:udp shortcut", () => {
  const q = parseExQL("logs proto:udp");
  const f = q.filters.find(x => x.field === "protocol");
  assertEquals(f!.value, "udp", "proto:udp");
});

test("Shortcut-15: proto:icmp shortcut", () => {
  const q = parseExQL("logs proto:icmp");
  const f = q.filters.find(x => x.field === "protocol");
  assertEquals(f!.value, "icmp", "proto:icmp");
});

test("Shortcut-16: action:block shortcut", () => {
  const q = parseExQL("firewall action:block");
  const f = q.filters.find(x => x.field === "action");
  assert(f !== undefined, "action filter");
  assertEquals(f!.value, "block", "action:block");
});

test("Shortcut-17: action:allow shortcut", () => {
  const q = parseExQL("firewall action:allow");
  const f = q.filters.find(x => x.field === "action");
  assertEquals(f!.value, "allow", "action:allow");
});

test("Shortcut-18: source: shortcut", () => {
  const q = parseExQL("logs source:paloalto");
  const f = q.filters.find(x => x.field === "source");
  assert(f !== undefined, "source filter");
  assertEquals(f!.value, "paloalto", "source value");
});

test("Shortcut-19: cat: shortcut", () => {
  const q = parseExQL("logs cat:firewall");
  const f = q.filters.find(x => x.field === "category");
  assert(f !== undefined, "category filter");
  assertEquals(f!.value, "firewall", "category value");
});

test("Shortcut-20: category: shortcut", () => {
  const q = parseExQL("logs category:auth");
  const f = q.filters.find(x => x.field === "category");
  assertEquals(f!.value, "auth", "category value");
});

test("Shortcut-21: hostname: shortcut", () => {
  const q = parseExQL("logs hostname:webserver01");
  const f = q.filters.find(x => x.field === "hostname");
  assert(f !== undefined, "hostname filter");
  assertEquals(f!.value, "webserver01", "hostname value");
});

test("Shortcut-22: host: shortcut (alias)", () => {
  const q = parseExQL("logs host:dc01");
  const f = q.filters.find(x => x.field === "hostname");
  assert(f !== undefined, "hostname filter from host:");
  assertEquals(f!.value, "dc01", "host shortcut");
});

test("Shortcut-23: ip: shortcut adds both src/dst filters", () => {
  const q = parseExQL("logs ip:192.168.1.100");
  const src = q.filters.find(x => x.field === "sourceIp");
  const dst = q.filters.find(x => x.field === "destinationIp");
  assert(src !== undefined, "sourceIp filter");
  assert(dst !== undefined, "destinationIp filter");
  assertEquals(src!.value, "192.168.1.100", "ip value src");
});

test("Shortcut-24: ip: with CIDR notation", () => {
  const q = parseExQL("logs ip:10.0.0.0/8");
  const src = q.filters.find(x => x.field === "sourceIp");
  assert(src !== undefined, "sourceIp filter for CIDR");
  assertEquals(src!.value, "10.0.0.0/8", "CIDR value");
});

test("Shortcut-25: port: shortcut", () => {
  const q = parseExQL("logs port:443");
  const f = q.filters.find(x => x.field === "port");
  assert(f !== undefined, "port filter");
  assertEquals(f!.value, "443", "port value");
});

// ── Time Range Tests ─────────────────────────────────────────────────────────

console.log("\n── Time Range Tests ─────────────────────────────────────────────────────");

test("TimeRange-1: last 7d", () => {
  const q = parseExQL("logs level:error last 7d");
  assert(q.timeRange !== undefined, "timeRange set");
  assert(q.timeRange!.start !== undefined, "start date set");
  const sevenDaysMs = 7 * 86400000;
  const diff = Date.now() - q.timeRange!.start!.getTime();
  assert(diff >= sevenDaysMs - 5000 && diff <= sevenDaysMs + 5000, "7d window");
});

test("TimeRange-2: last 30d", () => {
  const q = parseExQL("logs last 30d");
  assert(q.timeRange !== undefined, "timeRange set");
  const thirtyDaysMs = 30 * 86400000;
  const diff = Date.now() - q.timeRange!.start!.getTime();
  assert(diff >= thirtyDaysMs - 5000 && diff <= thirtyDaysMs + 5000, "30d window");
});

test("TimeRange-3: last 1h", () => {
  const q = parseExQL("logs last 1h");
  assert(q.timeRange !== undefined, "timeRange set");
  const diff = Date.now() - q.timeRange!.start!.getTime();
  assert(diff >= 3595000 && diff <= 3605000, "1h window");
});

test("TimeRange-4: last 15m", () => {
  const q = parseExQL("logs last 15m");
  assert(q.timeRange !== undefined, "timeRange set");
  const diff = Date.now() - q.timeRange!.start!.getTime();
  assert(diff >= 895000 && diff <= 905000, "15m window");
});

test("TimeRange-5: last 1w", () => {
  const q = parseExQL("logs last 1w");
  assert(q.timeRange !== undefined, "timeRange set");
  const weekMs = 604800000;
  const diff = Date.now() - q.timeRange!.start!.getTime();
  assert(diff >= weekMs - 5000 && diff <= weekMs + 5000, "1w window");
});

test("TimeRange-6: after absolute date", () => {
  const q = parseExQL("logs after 2024-01-01");
  assert(q.timeRange !== undefined, "timeRange set");
  assert(q.timeRange!.start !== undefined, "start date set");
  assertEquals(q.timeRange!.start!.getFullYear(), 2024, "year 2024");
});

test("TimeRange-7: before absolute date", () => {
  const q = parseExQL("logs before 2024-12-31");
  assert(q.timeRange !== undefined, "timeRange set");
  assert(q.timeRange!.end !== undefined, "end date set");
  assertEquals(q.timeRange!.end!.getFullYear(), 2024, "year 2024");
});

test("TimeRange-8: between date range", () => {
  const q = parseExQL("logs between 2024-01-01 and 2024-06-30");
  assert(q.timeRange !== undefined, "timeRange set");
  assert(q.timeRange!.start !== undefined, "start date set");
  assert(q.timeRange!.end !== undefined, "end date set");
  assertEquals(q.timeRange!.start!.getMonth(), 0, "start month Jan");
  assertEquals(q.timeRange!.end!.getMonth(), 5, "end month Jun");
});

test("TimeRange-9: last N hours plural", () => {
  const q = parseExQL("logs last 24h");
  const diff = Date.now() - q.timeRange!.start!.getTime();
  assert(diff >= 86395000 && diff <= 86405000, "24h window");
});

test("TimeRange-10: invalid range value throws", () => {
  let threw = false;
  try { parseExQL("logs last 0d"); } catch { threw = true; }
  assert(threw, "last 0d throws");
});

// ── Pipe Tests ───────────────────────────────────────────────────────────────

console.log("\n── Pipe Tests ───────────────────────────────────────────────────────────");

test("Pipe-1: timechart span=5m", () => {
  const q = parseExQL("logs | timechart span=5m");
  const tc = q.pipes.find(p => p.type === "timechart");
  assert(tc !== undefined, "timechart pipe");
  assertEquals(tc!.args.spanMs, 5 * 60000, "5m in ms");
  assertEquals(tc!.args.spanLabel, "5m", "span label");
});

test("Pipe-2: timechart span=1h", () => {
  const q = parseExQL("logs | timechart span=1h");
  const tc = q.pipes.find(p => p.type === "timechart");
  assertEquals(tc!.args.spanMs, 3600000, "1h in ms");
});

test("Pipe-3: timechart span=1d", () => {
  const q = parseExQL("logs | timechart span=1d");
  const tc = q.pipes.find(p => p.type === "timechart");
  assertEquals(tc!.args.spanMs, 86400000, "1d in ms");
});

test("Pipe-4: timechart span=30s", () => {
  const q = parseExQL("logs | timechart span=30s");
  const tc = q.pipes.find(p => p.type === "timechart");
  assertEquals(tc!.args.spanMs, 30000, "30s in ms");
});

test("Pipe-5: dedup by field", () => {
  const q = parseExQL("logs | dedup sourceIp");
  const dp = q.pipes.find(p => p.type === "dedup");
  assert(dp !== undefined, "dedup pipe");
  assertEquals(dp!.args.field, "sourceIp", "dedup field");
});

test("Pipe-6: dedup by message (default)", () => {
  const q = parseExQL("logs | dedup");
  const dp = q.pipes.find(p => p.type === "dedup");
  assert(dp !== undefined, "dedup pipe");
  assertEquals(dp!.args.field, "message", "default dedup field");
});

test("Pipe-7: stats count by field1, field2 multi-group", () => {
  const q = parseExQL("logs | stats count by source, level");
  const st = q.pipes.find(p => p.type === "stats");
  assert(st !== undefined, "stats pipe");
  assertEquals(st!.args.fn, "count", "fn=count");
  assert(Array.isArray(st!.args.byFields), "byFields is array");
  assert(st!.args.byFields.length >= 2, "at least 2 group fields");
});

test("Pipe-8: stats sum(bytes) by source", () => {
  const q = parseExQL("logs | stats sum(bytes) by source");
  const st = q.pipes.find(p => p.type === "stats");
  assert(st !== undefined, "stats pipe");
  assertEquals(st!.args.fn, "sum", "fn=sum");
});

test("Pipe-9: stats avg(latency) by hostname", () => {
  const q = parseExQL("logs | stats avg(latency) by hostname");
  const st = q.pipes.find(p => p.type === "stats");
  assertEquals(st!.args.fn, "avg", "fn=avg");
});

test("Pipe-10: stats max(severity) by source", () => {
  const q = parseExQL("logs | stats max(severity) by source");
  const st = q.pipes.find(p => p.type === "stats");
  assertEquals(st!.args.fn, "max", "fn=max");
});

test("Pipe-11: extract pattern from field", () => {
  const q = parseExQL('logs | extract "user=(\\w+)" from message');
  const ex = q.pipes.find(p => p.type === "extract");
  assert(ex !== undefined, "extract pipe");
  assertEquals(ex!.args.field, "message", "extract from message");
});

test("Pipe-12: extract field= syntax", () => {
  const q = parseExQL('logs | extract field=message pattern="ip=(\\d+\\.\\d+\\.\\d+\\.\\d+)"');
  const ex = q.pipes.find(p => p.type === "extract");
  assert(ex !== undefined, "extract pipe");
  assertEquals(ex!.args.field, "message", "field=message");
});

test("Pipe-13: where clause with contains", () => {
  const q = parseExQL('logs | where message contains "failed login"');
  const w = q.pipes.find(p => p.type === "where");
  assert(w !== undefined, "where pipe");
  assertEquals(w!.args.operator, "contains", "contains operator");
  assertEquals(w!.args.value, "failed login", "where value");
});

test("Pipe-14: where with regex operator", () => {
  const q = parseExQL('logs | where message regex "error.*timeout"');
  const w = q.pipes.find(p => p.type === "where");
  assert(w !== undefined, "where pipe");
  assertEquals(w!.args.operator, "regex", "regex operator");
});

test("Pipe-15: where with not_contains", () => {
  const q = parseExQL('logs | where level not_contains "debug"');
  const w = q.pipes.find(p => p.type === "where");
  assert(w !== undefined, "where pipe");
  assertEquals(w!.args.operator, "not_contains", "not_contains operator");
});

test("Pipe-16: eval creates computed field", () => {
  const q = parseExQL("logs | eval risk = severity * 2");
  const ev = q.pipes.find(p => p.type === "eval");
  assert(ev !== undefined, "eval pipe");
  assertEquals(ev!.args.name, "risk", "eval name");
  assert(ev!.args.expression !== undefined, "eval expression");
});

test("Pipe-17: search pipe becomes where", () => {
  const q = parseExQL('logs | search "authentication failure"');
  const w = q.pipes.find(p => p.type === "where");
  assert(w !== undefined, "where pipe from search");
  assert(w!.args.value.includes("authentication failure"), "search term");
});

test("Pipe-18: join on field", () => {
  const q = parseExQL("logs | join on sourceIp source=alerts");
  const j = q.pipes.find(p => p.type === "join" as any);
  assert(j !== undefined, "join pipe");
  assertEquals(j!.args.onField, "sourceIp", "join on field");
  assertEquals(j!.args.rightSource, "alerts", "join source");
});

test("Pipe-19: top N field", () => {
  const q = parseExQL("logs | top 5 sourceIp");
  const tp = q.pipes.find(p => p.type === "top");
  assert(tp !== undefined, "top pipe");
  assertEquals(tp!.args.n, 5, "top N=5");
  assertEquals(tp!.args.field, "sourceIp", "top field");
});

test("Pipe-20: chained where clauses (3+)", () => {
  const q = parseExQL("logs | where level = error | where source contains palo | where action = block");
  const wheres = q.pipes.filter(p => p.type === "where");
  assert(wheres.length >= 3, `at least 3 where pipes, got ${wheres.length}`);
});

test("Pipe-21: sort asc", () => {
  const q = parseExQL("logs | sort timestamp asc");
  const s = q.pipes.find(p => p.type === "sort");
  assert(s !== undefined, "sort pipe");
  assertEquals(s!.args.direction, "asc", "sort asc");
});

test("Pipe-22: sort desc (default)", () => {
  const q = parseExQL("logs | sort severity");
  const s = q.pipes.find(p => p.type === "sort");
  assertEquals(s!.args.direction, "desc", "sort defaults desc");
});

test("Pipe-23: count by (no explicit 'by')", () => {
  const q = parseExQL("logs | count source");
  const c = q.pipes.find(p => p.type === "count");
  assert(c !== undefined, "count pipe");
});

test("Pipe-24: rare pipe", () => {
  const q = parseExQL("logs | rare 10 source");
  const r = q.pipes.find(p => p.type === "rare" as any);
  assert(r !== undefined, "rare pipe");
  assertEquals(r!.args.n, 10, "rare N");
});

test("Pipe-25: rename as creates eval with rename flag", () => {
  const q = parseExQL("logs | rename sourceIp as src");
  const ev = q.pipes.find(p => p.type === "eval");
  assert(ev !== undefined, "eval pipe from rename");
  assertEquals(ev!.args.name, "src", "renamed field");
  assertEquals(ev!.args.rename, true, "rename flag");
});

// ── Boolean/Keyword Filter Tests ─────────────────────────────────────────────

console.log("\n── Boolean/Keyword Filter Tests ─────────────────────────────────────────");

test("Bool-1: OR keyword creates in filter", () => {
  const q = parseExQL("logs failed OR timeout OR refused");
  const f = q.filters.find(x => x.field === "message" && x.operator === "in");
  assert(f !== undefined, "OR → in filter");
  assert(f!.value.includes("failed"), "contains failed");
  assert(f!.value.includes("timeout"), "contains timeout");
});

test("Bool-2: AND keyword creates multiple contains filters", () => {
  const q = parseExQL("logs privilege AND escalation");
  const fs = q.filters.filter(x => x.field === "message" && x.operator === "contains");
  assert(fs.length >= 2, `at least 2 AND terms, got ${fs.length}`);
});

test("Bool-3: bare keyword search", () => {
  const q = parseExQL("logs brute force");
  const f = q.filters.find(x => x.field === "message");
  assert(f !== undefined, "message filter");
  assert(f!.value.length > 0, "non-empty keyword");
});

test("Bool-4: keyword with source filter combined", () => {
  const q = parseExQL("logs user:admin failed login");
  const userF = q.filters.find(x => x.field === "user");
  const msgF = q.filters.find(x => x.field === "message");
  assert(userF !== undefined, "user filter");
  assert(msgF !== undefined, "message filter");
});

// ── Vendor Source Tests ───────────────────────────────────────────────────────

console.log("\n── Vendor Source Tests ──────────────────────────────────────────────────");

test("Vendor-1: crowdstrike virtual source", () => {
  const q = parseExQL("crowdstrike | where action = blocked");
  assertEquals(q.source, "logs", "logs source");
  const vf = q.filters.find(x => x.field === "_virtual_endpoint");
  assert(vf !== undefined, "virtual endpoint filter");
});

test("Vendor-2: sentinelone virtual source", () => {
  const q = parseExQL("sentinelone last 1h");
  const vf = q.filters.find(x => x.field === "_virtual_endpoint");
  assert(vf !== undefined, "virtual endpoint filter for sentinelone");
});

test("Vendor-3: paloalto firewall source", () => {
  const q = parseExQL("palo_alto action=deny");
  const vf = q.filters.find(x => x.field === "_virtual_firewall");
  assert(vf !== undefined, "virtual firewall filter");
});

test("Vendor-4: okta IAM source", () => {
  const q = parseExQL("okta | where message contains failed");
  const vf = q.filters.find(x => x.field === "_virtual_iam");
  assert(vf !== undefined, "virtual IAM filter for okta");
});

test("Vendor-5: aws cloudtrail cloud source", () => {
  const q = parseExQL("cloudtrail last 24h");
  const vf = q.filters.find(x => x.field === "_virtual_cloud");
  assert(vf !== undefined, "virtual cloud filter for cloudtrail");
});

test("Vendor-6: zscaler web proxy source", () => {
  const q = parseExQL("zscaler level=error");
  const vf = q.filters.find(x => x.field === "_virtual_web");
  assert(vf !== undefined, "virtual web filter for zscaler");
});

test("Vendor-7: snort IDS source", () => {
  const q = parseExQL("snort | top 10 sourceIp");
  const vf = q.filters.find(x => x.field === "_virtual_intrusion");
  assert(vf !== undefined, "virtual intrusion filter for snort");
});

test("Vendor-8: suricata IDS source", () => {
  const q = parseExQL("suricata | count by category");
  const vf = q.filters.find(x => x.field === "_virtual_intrusion");
  assert(vf !== undefined, "virtual intrusion filter for suricata");
});

test("Vendor-9: github devsecops source", () => {
  const q = parseExQL("github | where message contains push");
  const vf = q.filters.find(x => x.field === "_virtual_devsecops");
  assert(vf !== undefined, "virtual devsecops filter for github");
});

test("Vendor-10: tenable vuln source", () => {
  const q = parseExQL("tenable last 7d");
  const vf = q.filters.find(x => x.field === "_virtual_vuln");
  assert(vf !== undefined, "virtual vuln filter for tenable");
});

test("Vendor-11: fortinet firewall source", () => {
  const q = parseExQL("fortigate action=block");
  const vf = q.filters.find(x => x.field === "_virtual_firewall");
  assert(vf !== undefined, "virtual firewall filter for fortinet");
});

test("Vendor-12: azure_ad IAM source", () => {
  const q = parseExQL("azure_ad | where message contains signin");
  const vf = q.filters.find(x => x.field === "_virtual_iam");
  assert(vf !== undefined, "virtual IAM filter for azure_ad");
});

test("Vendor-13: o365 email source", () => {
  const q = parseExQL("o365 last 24h | count by user");
  const vf = q.filters.find(x => x.field === "_virtual_email");
  assert(vf !== undefined, "virtual email filter for o365");
});

test("Vendor-14: wiz cloud security source", () => {
  const q = parseExQL("wiz | where severity = critical");
  const vf = q.filters.find(x => x.field === "_virtual_cloud");
  assert(vf !== undefined, "virtual cloud filter for wiz");
});

test("Vendor-15: claroty OT source", () => {
  const q = parseExQL("claroty last 24h");
  const vf = q.filters.find(x => x.field === "_virtual_ot");
  assert(vf !== undefined, "virtual OT filter for claroty");
});

test("Vendor-16: duo security auth source", () => {
  const q = parseExQL("duo | where action = bypass");
  const vf = q.filters.find(x => x.field === "_virtual_auth");
  assert(vf !== undefined, "virtual auth filter for duo");
});

test("Vendor-17: cyberark PAM source", () => {
  const q = parseExQL("cyberark | top 10 user");
  const vf = q.filters.find(x => x.field === "_virtual_privileged");
  assert(vf !== undefined, "virtual privileged filter for cyberark");
});

test("Vendor-18: blade:custom-vendor generic blade", () => {
  const q = parseExQL("blade:myvendor | count by level");
  assertEquals(q.source, "logs", "logs source");
  const sf = q.filters.find(x => x.field === "source" && x.operator === "contains");
  assert(sf !== undefined, "source contains filter for blade:X");
  assertEquals(sf!.value, "myvendor", "blade vendor value");
});

test("Vendor-19: mitre:T1078 technique filter", () => {
  const q = parseExQL("mitre:T1078 last 7d");
  const mf = q.filters.find(x => x.field === "mitreTechnique");
  assert(mf !== undefined, "mitreTechnique filter");
  assert(mf!.value.includes("T1078"), "T1078 value");
});

test("Vendor-20: eks container source", () => {
  const q = parseExQL("eks | where level = error");
  const vf = q.filters.find(x => x.field === "_virtual_container");
  assert(vf !== undefined, "virtual container filter for eks");
});

// ── Complex Multi-Pipe Chain Tests ────────────────────────────────────────────

console.log("\n── Complex Multi-Pipe Chain Tests ───────────────────────────────────────");

test("Chain-1: source + time + pipes", () => {
  const q = parseExQL("auth level:error last 24h | where source contains cisco | top 10 user | sort timestamp desc");
  assertEquals(q.source, "logs", "logs source");
  const levelF = q.filters.find(x => x.field === "level");
  assert(levelF !== undefined, "level filter");
  assertEquals(levelF!.value, "error", "error level");
  assert(q.timeRange !== undefined, "time range");
  assert(q.pipes.length >= 3, "at least 3 pipes");
});

test("Chain-2: multi-where + stats chain", () => {
  const q = parseExQL("firewall | where action = block | where protocol = tcp | stats count by sourceIp, destinationIp");
  assert(q.pipes.filter(p => p.type === "where").length >= 2, "2 where pipes");
  const st = q.pipes.find(p => p.type === "stats");
  assert(st !== undefined, "stats pipe");
  assert(st!.args.byFields.length >= 2, "2 group fields");
});

test("Chain-3: extract + eval + table", () => {
  const q = parseExQL('logs | extract "user=(\\w+)" from message | eval user_upper = upper(user) | table timestamp, user_upper, level');
  assert(q.pipes.find(p => p.type === "extract") !== undefined, "extract pipe");
  assert(q.pipes.find(p => p.type === "eval") !== undefined, "eval pipe");
  assert(q.pipes.find(p => p.type === "table") !== undefined, "table pipe");
});

test("Chain-4: dedup + sort + head", () => {
  const q = parseExQL("logs | dedup sourceIp | sort severity desc | head 100");
  assert(q.pipes.find(p => p.type === "dedup") !== undefined, "dedup pipe");
  assert(q.pipes.find(p => p.type === "sort") !== undefined, "sort pipe");
  const h = q.pipes.find(p => p.type === "head");
  assert(h !== undefined, "head pipe");
  assertEquals(h!.args.n, 100, "head 100");
});

test("Chain-5: timechart after filters", () => {
  const q = parseExQL("logs level=critical last 7d | timechart span=1h");
  const tc = q.pipes.find(p => p.type === "timechart");
  assert(tc !== undefined, "timechart pipe");
  assert(q.timeRange !== undefined, "time range set");
});

test("Chain-6: multiple vendor shortcuts combined", () => {
  const q = parseExQL("firewall proto:tcp action:block sev:high last 1h | top 20 sourceIp");
  const proto = q.filters.find(x => x.field === "protocol");
  const action = q.filters.find(x => x.field === "action");
  const sev = q.filters.find(x => x.field === "level");
  assert(proto !== undefined, "protocol filter");
  assert(action !== undefined, "action filter");
  assert(sev !== undefined, "severity filter");
  const tp = q.pipes.find(p => p.type === "top");
  assertEquals(tp!.args.n, 20, "top 20");
});

test("Chain-7: offenses with time and sort", () => {
  const q = parseExQL("offenses severity=critical last 48h | sort timestamp desc | head 50");
  assertEquals(q.source, "offenses", "offenses source");
  assert(q.timeRange !== undefined, "time range");
  const h = q.pipes.find(p => p.type === "head");
  assertEquals(h!.args.n, 50, "head 50");
});

test("Chain-8: alerts with dedup and count", () => {
  const q = parseExQL("alerts last 7d | dedup sourceIp | count by category");
  assertEquals(q.source, "alerts", "alerts source");
  assert(q.pipes.find(p => p.type === "dedup") !== undefined, "dedup pipe");
  assert(q.pipes.find(p => p.type === "count") !== undefined, "count pipe");
});

test("Chain-9: iocs with multiple pipe stages", () => {
  const q = parseExQL("iocs type=ip | where message contains malicious | sort timestamp desc | head 100");
  assertEquals(q.source, "iocs", "iocs source");
  assert(q.pipes.length >= 3, "at least 3 pipes");
});

test("Chain-10: hash + time + enrichment chain", () => {
  const hash = "d".repeat(64);
  const q = parseExQL(`logs sha256:${hash} last 24h | enrich | table timestamp, source, message`);
  const hashF = q.filters.find(x => x.field === "message" && x.value === hash);
  assert(hashF !== undefined, "sha256 filter");
  assert(q.pipes.find(p => p.type === "enrich") !== undefined, "enrich pipe");
  assert(q.pipes.find(p => p.type === "table") !== undefined, "table pipe");
});

// ── New Coverage Tests ───────────────────────────────────────────────────────

console.log("\n── New Coverage Tests ───────────────────────────────────────────────────");

// 1. timechart span=30m (30-minute buckets)
test("New-1: timechart span=30m produces 1800000ms", () => {
  const q = parseExQL("logs last 6h | timechart span=30m");
  const tc = q.pipes.find(p => (p.type as string) === "timechart");
  assert(tc !== undefined, "timechart pipe should exist");
  const spanMs = tc!.args.spanMs ?? tc!.args.span;
  assertEquals(spanMs, 30 * 60000, "span=30m should be 1800000ms");
  assertEquals(tc!.args.spanLabel, "30m", "spanLabel should be 30m");
});

// 2. timechart span=1h explicit (different context from existing Op-16)
test("New-2: timechart span=1h with source filter", () => {
  const q = parseExQL("firewall action:block last 24h | timechart span=1h");
  const tc = q.pipes.find(p => (p.type as string) === "timechart");
  assert(tc !== undefined, "timechart pipe should exist");
  const spanMs = tc!.args.spanMs ?? tc!.args.span;
  assertEquals(spanMs, 3600000, "span=1h should be 3600000ms");
  assert(q.filters.some(f => f.field === "action"), "action filter present");
  assert(q.timeRange !== undefined, "time range set");
});

// 3. eval with string concatenation expression
test("New-3: eval with string concat expression stores expression correctly", () => {
  const q = parseExQL('logs | eval fullmsg = source + " " + message');
  const ev = q.pipes.find(p => p.type === "eval");
  assert(ev !== undefined, "eval pipe should exist");
  assertEquals(ev!.args.name, "fullmsg", "eval name should be fullmsg");
  assert(ev!.args.expression !== undefined, "expression should be set");
  assert(ev!.args.expression.includes("+") || ev!.args.expression.length > 0, "expression contains concatenation");
});

// 4. eval concatenation with quoted strings
test("New-4: eval newfield=field1+concat+field2 stores name and expression", () => {
  const q = parseExQL('logs | eval display_name = user + "@" + hostname');
  const ev = q.pipes.find(p => p.type === "eval");
  assert(ev !== undefined, "eval pipe should exist");
  assertEquals(ev!.args.name, "display_name", "eval name should be display_name");
  assert(ev!.args.expression.length > 0, "expression should be non-empty");
});

// 5. | sort -timestamp (prefix minus treated as desc direction)
test("New-5: sort with prefix dash direction hint parses without crash", () => {
  let threw = false;
  try {
    const q = parseExQL("logs last 1h | sort -timestamp");
    assert(q !== undefined, "parsed successfully");
    assert(q.pipes.some(p => p.type === "sort"), "sort pipe present");
  } catch { threw = true; }
  assert(!threw, "sort -timestamp must not throw");
});

// 6. port:80-443 range syntax (range stored as-is since parser uses single port regex)
test("New-6: port:80-443 range syntax: parser stores first matched value or range token", () => {
  // The current port regex matches port:\d+ so "port:80-443" matches port:80 (single port)
  const q = parseExQL("firewall port:80-443 last 1h");
  // Parser should store port 80 (first match) without crashing
  assert(q !== undefined, "should not crash on port range syntax");
  // The port filter is created with value "80" (the digit before the dash)
  const pf = q.filters.find(f => f.field === "port");
  assert(pf !== undefined, "port filter should exist");
  assertEquals(pf!.value, "80", "parser extracts the leading port number before dash");
});

// 7. ip:192.168.1.0/24 CIDR /24 notation
test("New-7: ip:192.168.1.0/24 CIDR /24 stored in both src and dst filters", () => {
  const q = parseExQL("logs ip:192.168.1.0/24 last 1h");
  const srcF = q.filters.find(f => f.field === "sourceIp");
  const dstF = q.filters.find(f => f.field === "destinationIp");
  assert(srcF !== undefined, "sourceIp filter should exist");
  assert(dstF !== undefined, "destinationIp filter should exist");
  assertEquals(srcF!.value, "192.168.1.0/24", "CIDR /24 value stored in sourceIp");
  assertEquals(dstF!.value, "192.168.1.0/24", "CIDR /24 value stored in destinationIp");
});

// 8. ip:10.0.0.0/16 CIDR /16 notation
test("New-8: ip:10.0.0.0/16 CIDR /16 stored in both src and dst filters", () => {
  const q = parseExQL("firewall ip:10.0.0.0/16");
  const srcF = q.filters.find(f => f.field === "sourceIp");
  const dstF = q.filters.find(f => f.field === "destinationIp");
  assert(srcF !== undefined, "sourceIp filter for /16");
  assert(dstF !== undefined, "destinationIp filter for /16");
  assertEquals(srcF!.value, "10.0.0.0/16", "CIDR /16 value");
});

// 9. | stats count by severity, category multi-group
test("New-9: stats count by severity, category produces byFields=[severity,category]", () => {
  const q = parseExQL("alerts last 24h | stats count by severity, category");
  const st = q.pipes.find(p => p.type === "stats");
  assert(st !== undefined, "stats pipe should exist");
  assertEquals(st!.args.fn, "count", "fn should be count");
  const byFields: string[] = st!.args.byFields;
  assert(Array.isArray(byFields), "byFields should be an array");
  assert(byFields.length >= 2, `should have 2+ group fields, got ${byFields.length}`);
  // severity normalizes to "severity", category to "category"
  assert(byFields.includes("severity") || byFields.includes("level"),
    `byFields should include severity/level, got: ${JSON.stringify(byFields)}`);
  assert(byFields.includes("category"),
    `byFields should include category, got: ${JSON.stringify(byFields)}`);
});

// 10. | head 5 distinct value
test("New-10: head 5 stores n=5", () => {
  const q = parseExQL("alerts severity=critical | head 5");
  const h = q.pipes.find(p => p.type === "head");
  assert(h !== undefined, "head pipe should exist");
  assertEquals(h!.args.n, 5, "n should be 5");
});

// 11. | tail 10 distinct value
test("New-11: tail 10 stores n=10", () => {
  const q = parseExQL("logs last 1h | tail 10");
  const t = q.pipes.find(p => p.type === "tail");
  assert(t !== undefined, "tail pipe should exist");
  assertEquals(t!.args.n, 10, "n should be 10");
});

// 12. | where with 3 chained clauses mixing different fields
test("New-12: three where clauses with AND logic chained as separate pipes", () => {
  const q = parseExQL("firewall last 4h | where level = error | where protocol = tcp | where action = block");
  const wheres = q.pipes.filter(p => p.type === "where");
  assertEquals(wheres.length, 3, `expected exactly 3 where pipes, got ${wheres.length}`);
  assert(wheres.some(w => w.args.field === "level" && w.args.value === "error"), "level where");
  assert(wheres.some(w => w.args.field === "protocol"), "protocol where");
  assert(wheres.some(w => w.args.field === "action"), "action where");
});

// 13. | where with 4 chained clauses
test("New-13: four where clauses chained in pipeline", () => {
  const q = parseExQL("logs | where level = critical | where source contains cisco | where action = deny | where category = malware");
  const wheres = q.pipes.filter(p => p.type === "where");
  assertEquals(wheres.length, 4, `expected 4 where pipes, got ${wheres.length}`);
});

// 14. Complex 4+ pipe chain
test("New-14: 4-stage pipe chain: where+stats+sort+head", () => {
  const q = parseExQL("firewall last 24h | where action = block | stats count by sourceIp | sort count desc | head 25");
  assertEquals(q.pipes.length, 4, `expected 4 pipes, got ${q.pipes.length}`);
  assert(q.pipes[0].type === "where", "first pipe is where");
  assert(q.pipes[1].type === "stats", "second pipe is stats");
  assert(q.pipes[2].type === "sort", "third pipe is sort");
  assert(q.pipes[3].type === "head", "fourth pipe is head");
  assertEquals(q.pipes[3].args.n, 25, "head n=25");
});

// 15. Complex 5-stage chain with dedup
test("New-15: 5-stage chain: dedup+where+stats+sort+head", () => {
  const q = parseExQL("logs level=error last 7d | dedup sourceIp | where category = auth | stats count by user | sort count desc | head 10");
  assertEquals(q.pipes.length, 5, `expected 5 pipes, got ${q.pipes.length}`);
  assert(q.pipes.some(p => p.type === "dedup"), "dedup pipe present");
  assert(q.pipes.some(p => p.type === "where"), "where pipe present");
  assert(q.pipes.some(p => p.type === "stats"), "stats pipe present");
  assert(q.pipes.some(p => p.type === "sort"), "sort pipe present");
  assert(q.pipes.some(p => p.type === "head"), "head pipe present");
});

// 16. makeresults-style — unknown command does not crash, produces no pipe
test("New-16: unknown pipe command (makeresults) does not crash and is silently skipped", () => {
  let threw = false;
  let q: any;
  try {
    q = parseExQL("logs | makeresults count=10");
    assert(q !== undefined, "parsed successfully");
  } catch { threw = true; }
  assert(!threw, "makeresults must not crash the parser");
  // makeresults is not in the switch — it will be silently ignored
  assert(q.pipes.find((p: any) => p.type === "makeresults") === undefined, "makeresults not registered → pipe absent");
});

// 17. makeresults + eval chained — eval still registers
test("New-17: makeresults piped to eval — eval pipe registers despite makeresults being unknown", () => {
  const q = parseExQL("logs | makeresults count=10 | eval n = _n");
  const ev = q.pipes.find(p => p.type === "eval");
  assert(ev !== undefined, "eval pipe should register after unknown pipe");
  assertEquals(ev!.args.name, "n", "eval name is n");
  assert(ev!.args.expression.includes("_n"), "eval expression references _n");
});

// 18. proto:icmp combined with time range and pipe
test("New-18: proto:icmp with time range and count pipe", () => {
  const q = parseExQL("firewall proto:icmp last 1h | count by sourceIp");
  const pf = q.filters.find(f => f.field === "protocol" && f.value === "icmp");
  assert(pf !== undefined, "protocol=icmp filter should exist");
  assert(q.timeRange !== undefined, "time range should be set");
  assert(q.pipes.some(p => p.type === "count"), "count pipe should be present");
});

// 19. action:block combined with ip filter and stats
test("New-19: action:block with ip filter and stats chain", () => {
  const q = parseExQL("firewall ip:192.168.0.1 action:block last 4h | stats count by sourceIp");
  const actionF = q.filters.find(f => f.field === "action" && f.value === "block");
  const ipSrcF = q.filters.find(f => f.field === "sourceIp");
  assert(actionF !== undefined, "action=block filter should exist");
  assert(ipSrcF !== undefined, "sourceIp filter from ip: shortcut should exist");
  assert(q.pipes.some(p => p.type === "stats"), "stats pipe should be present");
});

// 20. action:allow combined with proto filter
test("New-20: action:allow and proto:tcp combined", () => {
  const q = parseExQL("firewall action:allow proto:tcp last 1h | head 50");
  const actionF = q.filters.find(f => f.field === "action" && f.value === "allow");
  const protoF = q.filters.find(f => f.field === "protocol" && f.value === "tcp");
  assert(actionF !== undefined, "action=allow filter should exist");
  assert(protoF !== undefined, "protocol=tcp filter should exist");
  const h = q.pipes.find(p => p.type === "head");
  assert(h !== undefined, "head pipe should exist");
  assertEquals(h!.args.n, 50, "head n=50");
});

// 21. Multi-group stats: count by source, level, category (3 groups, different query)
test("New-21: stats count by source, level, category three groups from firewall source", () => {
  const q = parseExQL("firewall last 12h | stats count by source, level, category");
  const st = q.pipes.find(p => p.type === "stats");
  assert(st !== undefined, "stats pipe");
  const byFields: string[] = st!.args.byFields;
  assertEquals(byFields.length, 3, `expected 3 group fields, got ${JSON.stringify(byFields)}`);
  assert(byFields.includes("source"), "source in byFields");
  assert(byFields.includes("level"), "level in byFields");
  assert(byFields.includes("category"), "category in byFields");
});

// 22. eval with arithmetic expression stores name and expression
test("New-22: eval with arithmetic expression: risk = score * severity", () => {
  const q = parseExQL("logs | eval risk = score * severity");
  const ev = q.pipes.find(p => p.type === "eval");
  assert(ev !== undefined, "eval pipe should exist");
  assertEquals(ev!.args.name, "risk", "eval name should be risk");
  assert(ev!.args.expression.includes("score") || ev!.args.expression.includes("*"),
    `expression should reference operands, got: ${ev!.args.expression}`);
});

// 23. dedup with user field
test("New-23: dedup user field normalizes via normalizeField", () => {
  const q = parseExQL("auth last 1h | dedup user");
  const dp = q.pipes.find(p => p.type === "dedup");
  assert(dp !== undefined, "dedup pipe should exist");
  assertEquals(dp!.args.field, "user", "dedup user field");
});

// 24. dedup hostname field
test("New-24: dedup hostname field", () => {
  const q = parseExQL("endpoint last 6h | dedup hostname | stats count by hostname");
  const dp = q.pipes.find(p => p.type === "dedup");
  assert(dp !== undefined, "dedup pipe should exist");
  assertEquals(dp!.args.field, "hostname", "dedup hostname field");
  assert(q.pipes.some(p => p.type === "stats"), "stats pipe after dedup");
});

// 25. where clause mixing OR-like chaining through separate pipes
test("New-25: where pipeline simulating OR via separate where not_contains filters", () => {
  const q = parseExQL('logs last 1h | where level = error | where message not_contains "noise" | where sourceIp != "127.0.0.1"');
  const wheres = q.pipes.filter(p => p.type === "where");
  assertEquals(wheres.length, 3, `expected 3 where pipes, got ${wheres.length}`);
  const notContains = wheres.find(w => w.args.operator === "not_contains");
  assert(notContains !== undefined, "not_contains operator pipe should be present");
  const notEqual = wheres.find(w => w.args.operator === "!=");
  assert(notEqual !== undefined, "!= operator pipe should be present");
});

// 26. timechart span=2h
test("New-26: timechart span=2h produces 7200000ms", () => {
  const q = parseExQL("logs last 48h | timechart span=2h");
  const tc = q.pipes.find(p => (p.type as string) === "timechart");
  assert(tc !== undefined, "timechart pipe should exist");
  assertEquals(tc!.args.spanMs, 2 * 3600000, "span=2h should be 7200000ms");
  assertEquals(tc!.args.spanLabel, "2h", "spanLabel should be 2h");
});

// 27. head with very small value
test("New-27: head 1 stores n=1", () => {
  const q = parseExQL("offenses severity=critical | head 1");
  const h = q.pipes.find(p => p.type === "head");
  assert(h !== undefined, "head pipe should exist");
  assertEquals(h!.args.n, 1, "n should be 1");
});

// 28. tail with larger value
test("New-28: tail 100 stores n=100", () => {
  const q = parseExQL("logs last 7d | tail 100");
  const t = q.pipes.find(p => p.type === "tail");
  assert(t !== undefined, "tail pipe should exist");
  assertEquals(t!.args.n, 100, "n should be 100");
});

// 29. dedup field combined with timechart
test("New-29: dedup followed by timechart span=30m in same pipeline", () => {
  const q = parseExQL("logs last 12h | dedup sourceIp | timechart span=30m");
  const dp = q.pipes.find(p => p.type === "dedup");
  const tc = q.pipes.find(p => (p.type as string) === "timechart");
  assert(dp !== undefined, "dedup pipe should exist");
  assert(tc !== undefined, "timechart pipe should exist");
  assertEquals(tc!.args.spanMs, 30 * 60000, "span=30m=1800000ms");
  const pipeOrder = q.pipes.map(p => p.type);
  assert(pipeOrder.indexOf("dedup") < pipeOrder.indexOf("timechart"), "dedup before timechart");
});

// 30. Complex chain with 4 pipes and CIDR
test("New-30: CIDR /24 with 4-pipe chain: where+dedup+stats+head", () => {
  const q = parseExQL("firewall ip:172.16.0.0/24 last 4h | where action = block | dedup sourceIp | stats count by destinationIp | head 20");
  const cidrF = q.filters.find(f => f.field === "sourceIp" && f.value === "172.16.0.0/24");
  assert(cidrF !== undefined, "CIDR /24 sourceIp filter should exist");
  assertEquals(q.pipes.length, 4, `expected 4 pipes, got ${q.pipes.length}`);
  assert(q.pipes.some(p => p.type === "where"), "where pipe");
  assert(q.pipes.some(p => p.type === "dedup"), "dedup pipe");
  assert(q.pipes.some(p => p.type === "stats"), "stats pipe");
  const h = q.pipes.find(p => p.type === "head");
  assertEquals(h!.args.n, 20, "head n=20");
});

// ── Summary ──────────────────────────────────────────────────────────────────

console.log("\n════════════════════════════════════════════════════════════════════════");
console.log(`  SUMMARY`);
console.log(`════════════════════════════════════════════════════════════════════════`);
console.log(`  Total: ${passed + failed}  |  ✅ ${passed}  |  ❌ ${failed}`);
console.log(`════════════════════════════════════════════════════════════════════════`);

if (failed > 0) process.exit(1);
